package smsc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sms"
)

// Share is how the SMS servers of a cluster hold the queue together. A
// message waiting for a handset is copied to the other SMS servers as it
// is taken and as it changes, sealed with a key only they have, so that
// when the node holding it stops another one delivers it; a handset that
// registers or frees its memory at one node wakes the messages every node
// holds for it; and a handset's delivery report, which reaches whichever
// node serves its requests, is passed to the node that sent the message.
//
// Delivery is at least once: a node that stops between a handset's report
// and its record of it leaves a message another node sends again.
type Share struct {
	// Self is this node's name.
	Self string
	// Put publishes a message as it is stored or changes; Delete when it
	// is finished here.
	Put    func(id string, sealed []byte, expires time.Time)
	Delete func(id string)
	// State is what the cluster knows of a message: the node that last
	// wrote it, whether it was finished (deleted), and whether it is
	// known at all.
	State func(id string) (node string, deleted, known bool)
	// Done publishes a finished message's summary (no text, no numbers).
	Done func(s Summary)
	// Wake tells the other nodes a handset can take messages again.
	Wake func(number string, smma bool)
	// Report passes on a handset's report that matches nothing sent from
	// here; true when another node was waiting for it.
	Report func(number string, rp []byte) bool
}

type shared struct {
	Share
	aead cipher.AEAD
}

// ShareHoldoff is how long messages found on disk at start wait before
// the first attempt when the queue is shared: time for the cluster to say
// what became of them while this node was away.
var ShareHoldoff = 15 * time.Second

func (sh *shared) seal(b []byte) []byte {
	nonce := make([]byte, sh.aead.NonceSize())
	_, _ = rand.Read(nonce)
	return sh.aead.Seal(nonce, nonce, b, nil)
}

func (sh *shared) open(b []byte) ([]byte, error) {
	n := sh.aead.NonceSize()
	if len(b) < n {
		return nil, errors.New("sealed message too short")
	}
	return sh.aead.Open(nil, b[:n], b[n:], nil)
}

// ShareQueue starts sharing the queue. key (32 bytes) is the same on
// every SMS server of the cluster. Call it before Start.
func (s *SMSC) ShareQueue(sh Share, key []byte) error {
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	s.share.Store(&shared{Share: sh, aead: aead})
	// What this node held when it stopped may have been delivered by
	// another node since: nothing goes out until the cluster has been
	// heard (reconcile).
	hold := time.Now().Add(ShareHoldoff)
	s.q.mu.Lock()
	found := make([]string, 0, len(s.q.msgs))
	for id, m := range s.q.msgs {
		found = append(found, id)
		m.startupUntil = hold
		m.reconciling = true
		if m.Next.Before(hold) {
			m.Next = hold
		}
	}
	s.q.mu.Unlock()
	time.AfterFunc(ShareHoldoff-ShareHoldoff/10, func() { s.reconcile(found) })
	return nil
}

// reconcile settles, once after a start, what this node found on its disk
// (found) against what the cluster knows: a message another node finished
// or took over is dropped here, and one the cluster has never seen is
// published. Messages taken since the start are not its business: they
// are published as they are stored.
func (s *SMSC) reconcile(found []string) {
	sh := s.share.Load()
	if sh == nil {
		return
	}
	s.q.mu.Lock()
	held := make([]*qmsg, 0, len(found))
	for _, id := range found {
		if m := s.q.msgs[id]; m != nil && m.reconciling {
			held = append(held, m)
		}
	}
	s.q.mu.Unlock()
	for _, m := range held {
		node, deleted, known := sh.State(m.ID)
		switch {
		case known && (deleted || node != sh.Self):
			s.Release(m.ID)
		case !known:
			_ = s.q.save(m)
		}
		s.q.mu.Lock()
		if s.q.msgs[m.ID] == m {
			m.reconciling = false
		}
		s.q.mu.Unlock()
	}
	if len(held) > 0 {
		s.q.kick()
	}
}

// Release drops a message this node holds without finishing it: another
// node delivered it or took it over. It reports whether one was held.
func (s *SMSC) Release(id string) bool {
	s.q.mu.Lock()
	_, ok := s.q.msgs[id]
	delete(s.q.msgs, id)
	s.q.mu.Unlock()
	if ok {
		_ = os.Remove(s.q.path(id))
		s.count("mt", "released")
	}
	return ok
}

// Adopt takes over a message from a node that stopped: it is delivered
// from here from now on.
func (s *SMSC) Adopt(sealed []byte) error {
	sh := s.share.Load()
	if sh == nil {
		return errors.New("the queue is not shared")
	}
	b, err := sh.open(sealed)
	if err != nil {
		return err
	}
	var m qmsg
	if err := json.Unmarshal(b, &m); err != nil || m.ID == "" {
		return errors.New("unreadable message")
	}
	s.q.mu.Lock()
	_, held := s.q.msgs[m.ID]
	s.q.mu.Unlock()
	if held {
		return nil
	}
	m.Next = time.Now()
	if err := s.q.add(&m); err != nil {
		return err
	}
	s.count("mt", "adopted")
	s.Log.Info("SMS: took over a waiting message from a node that stopped")
	return nil
}

// Woken is another node's word that a handset registered (or, with smma,
// freed its memory): its messages held here are tried now.
func (s *SMSC) Woken(number string, smma bool) { s.q.wake(number, smma) }

// Finished records the summary of a message another node finished, so
// that its state can be asked for here too.
func (s *SMSC) Finished(sum Summary) {
	s.q.mu.Lock()
	if _, held := s.q.msgs[sum.ID]; !held {
		s.q.done[sum.ID] = sum
	}
	s.q.mu.Unlock()
}

// Reported takes a handset's report another node received; true when it
// matches a message sent from here.
func (s *SMSC) Reported(number string, body []byte) bool {
	rp, err := sms.ParseRP(body)
	if err != nil || (rp.Type != sms.RPAckMS && rp.Type != sms.RPErrorMS) {
		return false
	}
	return s.reportLocal(number, rp)
}

// woke wakes a handset's messages here and tells the other nodes.
func (s *SMSC) woke(number string, smma bool) {
	s.q.wake(number, smma)
	if sh := s.share.Load(); sh != nil && sh.Wake != nil {
		sh.Wake(number, smma)
	}
}
