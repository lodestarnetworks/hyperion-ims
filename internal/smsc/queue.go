package smsc

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sms"
)

// qmsg is a message waiting for delivery to a handset of this network:
// one SMS-DELIVER (or SMS-STATUS-REPORT) per part, built when it was
// taken, so the time stamp is the service centre's.
type qmsg struct {
	ID   string `json:"id"`
	To   string `json:"to"`
	From string `json:"from"`
	// SC is the RP originator when no service centre is configured and
	// the sender has no number (a status report: its message's recipient).
	SC         string    `json:"sc,omitempty"`
	Parts      []qpart   `json:"parts"`
	Report     *qreport  `json:"report,omitempty"`
	Callback   string    `json:"callback,omitempty"`
	Created    time.Time `json:"created"`
	Expires    time.Time `json:"expires"`
	Next       time.Time `json:"next"`
	Attempts   int       `json:"attempts"`
	MemoryFull bool      `json:"memory_full,omitempty"`
	LastError  string    `json:"last_error,omitempty"`
	// woke is when the handset last registered or freed memory: during
	// an attempt, the next one goes at once rather than after a wait.
	// quick counts the attempts made shortly after it (wakeRetries).
	woke  time.Time
	quick int
	// A late REGISTER or SMMA may advance Next while the previous owner
	// rejoins. Neither a wake nor expiration authorizes work on a disk
	// copy until the startup hold and ownership reconciliation finish.
	// These fields are local to this process and protected by q.mu.
	startupUntil time.Time
	reconciling  bool
}

// A handset that has only just registered may not be reachable yet: the
// S-CSCF tells the SMS server (third-party registration) as it answers
// the REGISTER, and a message sent at once can reach the P-CSCF before
// that answer does, so that the P-CSCF does not know the handset yet and
// refuses it (480). For wakeWindow after a registration a failed attempt
// is followed by another after these waits, not at the next retry time.
var wakeRetries = []time.Duration{300 * time.Millisecond, time.Second, 3 * time.Second}

const wakeWindow = 15 * time.Second

type qpart struct {
	TPDU []byte `json:"tpdu"`
	Done bool   `json:"done,omitempty"`
}

// qreport is the status report a sender asked for (TP-SRR).
type qreport struct {
	To        string `json:"to"`
	MR        byte   `json:"mr"`
	Recipient string `json:"recipient"`
}

// Summary is what is told about a message: never its text or numbers.
type Summary struct {
	ID        string    `json:"id"`
	State     string    `json:"state"` // queued, delivered, failed, expired
	Parts     int       `json:"parts"`
	Delivered int       `json:"delivered_parts"`
	Attempts  int       `json:"attempts"`
	Error     string    `json:"error,omitempty"`
	Created   time.Time `json:"created"`
	Updated   time.Time `json:"updated"`
}

type queue struct {
	dir    string
	aead   cipher.AEAD
	s      *SMSC
	mu     sync.Mutex
	msgs   map[string]*qmsg
	busy   map[string]bool // destination -> a delivery under way
	done   map[string]Summary
	wakeCh chan struct{}

	delivered, failed, expired atomic.Uint64
}

const fileExt = ".msg"

// readKey loads a 32-byte AES key (raw or 64 hex digits); none for "".
func readKey(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("sms.queue.key_file: %w", err)
	}
	if t := strings.TrimSpace(string(b)); len(t) == 64 {
		if k, err := hex.DecodeString(t); err == nil {
			return k, nil
		}
	}
	if len(b) != 32 {
		return nil, errors.New("sms.queue.key_file must hold 32 bytes, or 64 hex digits")
	}
	return b, nil
}

func openQueue(dir string, key []byte, s *SMSC) (*queue, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	q := &queue{dir: dir, s: s, msgs: map[string]*qmsg{}, busy: map[string]bool{}, done: map[string]Summary{}, wakeCh: make(chan struct{}, 1)}
	if key != nil {
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		if q.aead, err = cipher.NewGCM(block); err != nil {
			return nil, err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), fileExt) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err == nil {
			b, err = q.open(b)
		}
		var m qmsg
		if err == nil {
			err = json.Unmarshal(b, &m)
		}
		if err != nil || m.ID == "" {
			s.Log.Error("SMS queue: a stored message is unreadable and was set aside", "file", e.Name(), "err", err)
			_ = os.Rename(filepath.Join(dir, e.Name()), filepath.Join(dir, e.Name()+".unreadable"))
			continue
		}
		m.Next = now
		q.msgs[m.ID] = &m
	}
	return q, nil
}

func (q *queue) seal(b []byte) []byte {
	if q.aead == nil {
		return b
	}
	nonce := make([]byte, q.aead.NonceSize())
	_, _ = rand.Read(nonce)
	return q.aead.Seal(nonce, nonce, b, []byte("hyperion-sms-v1"))
}

func (q *queue) open(b []byte) ([]byte, error) {
	if q.aead == nil {
		if len(b) > 0 && b[0] != '{' {
			return nil, errors.New("sealed, and no sms.queue.key_file is set")
		}
		return b, nil
	}
	n := q.aead.NonceSize()
	if len(b) < n {
		return nil, errors.New("short file")
	}
	return q.aead.Open(nil, b[:n], b[n:], []byte("hyperion-sms-v1"))
}

func (q *queue) path(id string) string { return filepath.Join(q.dir, id+fileExt) }

// save writes a message (atomically, readable by this user only). The
// caller must not hold q.mu.
func (q *queue) save(m *qmsg) error {
	q.mu.Lock()
	held := q.msgs[m.ID] == m
	b, err := json.Marshal(m)
	q.mu.Unlock()
	if err != nil {
		return err
	}
	if !held {
		return nil // released while an attempt was under way: another node has it
	}
	tmp := q.path(m.ID) + ".tmp"
	if err := os.WriteFile(tmp, q.seal(b), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, q.path(m.ID)); err != nil {
		return err
	}
	if sh := q.s.share.Load(); sh != nil {
		sh.Put(m.ID, sh.seal(b), m.Expires)
	}
	return nil
}

func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randByte() byte {
	n, _ := rand.Int(rand.Reader, big.NewInt(256))
	return byte(n.Int64())
}

// add stores and queues a message.
func (q *queue) add(m *qmsg) error {
	q.mu.Lock()
	q.msgs[m.ID] = m
	q.mu.Unlock()
	if err := q.save(m); err != nil {
		q.mu.Lock()
		delete(q.msgs, m.ID)
		q.mu.Unlock()
		return err
	}
	q.kick()
	return nil
}

func (q *queue) kick() {
	select {
	case q.wakeCh <- struct{}{}:
	default:
	}
}

// fromSubmit queues a handset's message for a handset of this network:
// the SMS-DELIVER carries the sender's user data as it came (its coding,
// and its header with any concatenation), stamped now.
func (q *queue) fromSubmit(k *compiled, m *mo) error {
	now := time.Now()
	ud := m.sub.UD
	if n := udOctets(m.sub.UDL, m.sub.DCS); n <= len(ud) {
		ud = ud[:n]
	}
	d := &sms.Deliver{OA: sms.Number(m.in.number), StatusReport: m.sub.StatusReport, UDHI: m.sub.UDHI, PID: m.sub.PID, DCS: m.sub.DCS,
		SCTS: now.UTC(), UDL: m.sub.UDL, UD: append([]byte(nil), ud...)}
	valid := m.sub.Validity(now)
	if valid <= 0 {
		valid = k.cfg.Queue.Validity.Duration
	}
	msg := &qmsg{ID: newID(), To: m.to, From: m.in.number, Parts: []qpart{{TPDU: d.Bytes()}}, Created: now, Expires: now.Add(valid), Next: now}
	if m.sub.StatusReport {
		msg.Report = &qreport{To: m.in.number, MR: m.sub.MR, Recipient: m.to}
	}
	return q.add(msg)
}

func udOctets(udl int, dcs byte) int {
	if sms.ParseDCS(dcs).Alphabet == sms.AlphabetGSM7 {
		return (udl*7 + 7) / 8
	}
	return udl
}

// fromAPI queues a text sent through the message API, split into parts.
func (q *queue) fromAPI(k *compiled, from, to, text, callback string) (string, int, error) {
	parts, err := sms.Split(text, randByte(), k.cfg.Queue.MaxParts)
	if err != nil {
		return "", 0, err
	}
	now := time.Now()
	oa := sms.Number(from)
	msg := &qmsg{ID: newID(), To: to, From: from, Callback: callback, Created: now, Expires: now.Add(k.cfg.Queue.Validity.Duration), Next: now}
	for _, p := range parts {
		msg.Parts = append(msg.Parts, qpart{TPDU: sms.NewDeliver(oa, 0, p, now.UTC()).Bytes()})
	}
	return msg.ID, len(parts), q.add(msg)
}

// wake tries a number's messages now: it registered (smma false), or
// told the network it has memory again (smma true).
func (q *queue) wake(number string, smma bool) {
	now := time.Now()
	q.mu.Lock()
	n := 0
	for _, m := range q.msgs {
		if m.To != number {
			continue
		}
		if smma {
			m.MemoryFull = false
		}
		if !m.MemoryFull {
			m.Next, m.woke, m.quick = now, now, 0
			n++
		}
	}
	q.mu.Unlock()
	if n > 0 {
		q.kick()
	}
}

// run delivers due messages, one at a time to each handset, in order.
func (q *queue) run(stop <-chan struct{}) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
		case <-q.wakeCh:
		}
		now := time.Now()
		q.mu.Lock()
		var due []*qmsg
		for _, m := range q.msgs {
			if m.reconciling || now.Before(m.startupUntil) {
				continue
			}
			if !q.busy[m.To] && (!m.Next.After(now) || now.After(m.Expires)) {
				due = append(due, m)
			}
		}
		// Oldest first, one per handset.
		for i := 1; i < len(due); i++ {
			for j := i; j > 0 && due[j].Created.Before(due[j-1].Created); j-- {
				due[j], due[j-1] = due[j-1], due[j]
			}
		}
		var start []*qmsg
		for _, m := range due {
			if !q.busy[m.To] {
				q.busy[m.To] = true
				start = append(start, m)
			}
		}
		q.mu.Unlock()
		for _, m := range start {
			go q.deliver(m, stop)
		}
	}
}

type outcome int

const (
	partDelivered outcome = iota
	partRetry
	partFailed
)

func (q *queue) deliver(m *qmsg, stop <-chan struct{}) {
	release := func() {
		q.mu.Lock()
		delete(q.busy, m.To)
		q.mu.Unlock()
		q.kick()
	}
	if time.Now().After(m.Expires) {
		q.finish(m, "expired", "validity period over")
		release()
		return
	}
	k := q.s.conf.Load()
	q.mu.Lock()
	m.Attempts++
	started := time.Now()
	q.mu.Unlock()
	for i := range m.Parts {
		if m.Parts[i].Done {
			continue
		}
		res, why, memFull := q.sendPart(k, m, i, stop)
		switch res {
		case partDelivered:
			q.mu.Lock()
			m.Parts[i].Done = true
			q.mu.Unlock()
			_ = q.save(m)
			continue
		case partRetry:
			q.mu.Lock()
			wait := k.cfg.Queue.Retry[min(m.Attempts, len(k.cfg.Queue.Retry))-1].Duration
			switch {
			case memFull:
			case m.woke.After(started):
				wait = 0 // the handset came back during this attempt
			case !m.woke.IsZero() && time.Since(m.woke) < wakeWindow && m.quick < len(wakeRetries):
				// It has only just registered: shortly, not at the next
				// retry time, and without counting against the schedule.
				wait = wakeRetries[m.quick]
				m.quick++
				m.Attempts--
			}
			m.Next, m.LastError, m.MemoryFull = time.Now().Add(wait), why, memFull
			q.mu.Unlock()
			_ = q.save(m)
			q.s.count("mt", "retry")
		case partFailed:
			q.finish(m, "failed", why)
		}
		release()
		return
	}
	q.finish(m, "delivered", "")
	release()
}

// sendPart sends one part and waits for the handset's report.
func (q *queue) sendPart(k *compiled, m *qmsg, i int, stop <-chan struct{}) (outcome, string, bool) {
	ref, ok := q.s.corr.free(m.To, 0, 255, int(randByte()))
	if !ok {
		return partRetry, "no free RP reference", false
	}
	p := &pending{kind: kindLocal, report: make(chan *sms.RP, 1)}
	key := corrKey(m.To, ref)
	if !q.s.corr.claim(key, p) {
		return partRetry, "RP reference taken", false
	}
	defer q.s.corr.drop(key, p)
	ruri := k.handsetURI(m.To)
	from := k.fromURI() // a status report comes from the service centre
	if m.From != "" {
		from = k.senderURI(m.From)
	}
	sc := k.serviceCentre(m.From)
	if k.cfg.ServiceCentre == "" && m.SC != "" {
		sc = sms.Number(m.SC)
	}
	msg := q.s.newMessage(k, ruri, from, ruri, sms.DataToMS(ref, sc, m.Parts[i].TPDU))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	dst, err := q.s.target(ctx, k)
	cancel()
	if err != nil {
		return partRetry, "no route to the S-CSCF", false
	}
	code, _ := q.s.send(msg, dst)
	q.mu.Lock()
	justWoke := !m.woke.IsZero() && time.Since(m.woke) < wakeWindow
	q.mu.Unlock()
	switch {
	case code >= 200 && code < 300:
	case (code == 403 || code == 404) && justWoke:
		// It registered a moment ago, and the message can overtake the
		// answer to its REGISTER on the way (an edge at another site, a
		// reordered datagram): a handset or P-CSCF that does not know of
		// the registration yet refuses it. Not "no such subscriber".
		return partRetry, fmt.Sprintf("SIP %d just after registering", code), false
	case code == 403 || code == 404 || code == 410 || code == 484 || code == 604:
		return partFailed, fmt.Sprintf("not a subscriber here (SIP %d)", code), false
	default:
		return partRetry, fmt.Sprintf("SIP %d", code), false
	}
	select {
	case rp := <-p.report:
		if rp.Type == sms.RPAckMS {
			q.s.count("mt", "delivered")
			return partDelivered, "", false
		}
		rep := sms.ParseDeliverReport(rp.UserData, true)
		if rp.Cause == sms.CauseMemoryExceeded || rep.FCS == sms.FCSMemoryExceeded {
			return partRetry, "handset memory full", true
		}
		if sms.TemporaryCause(rp.Cause) {
			return partRetry, fmt.Sprintf("handset RP-Cause %d", rp.Cause), false
		}
		return partFailed, fmt.Sprintf("handset refused (RP-Cause %d)", rp.Cause), false
	case <-time.After(k.cfg.Queue.ReportTimeout.Duration):
		return partRetry, "no report from the handset", false
	case <-stop:
		return partRetry, "stopping", false
	}
}

// finish ends a message: removed from disk, remembered as a summary for a
// day, its sender told if they asked (a status report, or the API's
// callback).
func (q *queue) finish(m *qmsg, state, why string) {
	now := time.Now()
	q.mu.Lock()
	if q.msgs[m.ID] != m {
		q.mu.Unlock()
		return // released while an attempt was under way: another node has it
	}
	delete(q.msgs, m.ID)
	sum := Summary{ID: m.ID, State: state, Parts: len(m.Parts), Attempts: m.Attempts, Error: why, Created: m.Created, Updated: now}
	for _, p := range m.Parts {
		if p.Done {
			sum.Delivered++
		}
	}
	q.done[m.ID] = sum
	q.mu.Unlock()
	_ = os.Remove(q.path(m.ID))
	if sh := q.s.share.Load(); sh != nil {
		sh.Delete(m.ID)
		if sh.Done != nil {
			sh.Done(sum)
		}
	}
	switch state {
	case "delivered":
		q.delivered.Add(1)
	case "expired":
		q.expired.Add(1)
	default:
		q.failed.Add(1)
	}
	q.s.count("mt", state)
	if r := m.Report; r != nil {
		st := byte(sms.StatusDelivered)
		switch state {
		case "expired":
			st = sms.StatusExpired
		case "failed":
			st = sms.StatusFailed
		}
		sr := &sms.StatusReport{MR: r.MR, RA: sms.Number(r.Recipient), SCTS: m.Created.UTC(), DT: now.UTC(), Status: st}
		rep := &qmsg{ID: newID(), To: r.To, SC: r.Recipient, Parts: []qpart{{TPDU: sr.Bytes()}}, Created: now, Expires: now.Add(24 * time.Hour), Next: now}
		if err := q.add(rep); err != nil {
			q.s.Log.Error("SMS: a status report could not be queued", "err", err)
		}
	}
	if m.Callback != "" {
		body, _ := json.Marshal(map[string]string{"id": m.ID, "state": state, "error": why})
		go func() {
			if code, err := q.s.post(m.Callback, "application/json", "", body, 5*time.Second); err != nil || code/100 != 2 {
				q.s.Log.Info("SMS API: the status callback was not taken", "status", code)
			}
		}()
	}
}

// summary is a message's state, if known.
func (q *queue) summary(id string) (Summary, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if m, ok := q.msgs[id]; ok {
		s := Summary{ID: m.ID, State: "queued", Parts: len(m.Parts), Attempts: m.Attempts, Error: m.LastError, Created: m.Created, Updated: time.Now()}
		for _, p := range m.Parts {
			if p.Done {
				s.Delivered++
			}
		}
		return s, true
	}
	if s, ok := q.done[id]; ok {
		return s, true
	}
	// Waiting at another node of the cluster.
	if sh := q.s.share.Load(); sh != nil && sh.State != nil {
		if node, deleted, known := sh.State(id); known && !deleted && node != sh.Self {
			return Summary{ID: id, State: "queued", Updated: time.Now()}, true
		}
	}
	return Summary{}, false
}

// forget drops summaries older than a day.
func (q *queue) forget(now time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for id, s := range q.done {
		if now.Sub(s.Updated) > 24*time.Hour {
			delete(q.done, id)
		}
	}
}

func (q *queue) depth() (queued, sending int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.msgs), len(q.busy)
}
