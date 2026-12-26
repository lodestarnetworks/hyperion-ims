package smsc

import (
	"container/heap"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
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
	// tried is when its last attempt began; goingOn, that a part of it was
	// delivered and the next part goes on with the same attempt.
	tried   time.Time
	goingOn bool
	// own counts the attempts that failed on the message's own account
	// while the handset was there to take it; aside, that it was set aside
	// for them (setAside). group is the concatenated message it is a part
	// of, once known (concat).
	own            int
	aside, grouped bool
	group          string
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
	dir  string
	aead cipher.AEAD
	s    *SMSC
	mu   sync.Mutex
	msgs map[string]*qmsg
	// dests is the messages by destination, and sched the destinations
	// with work to come, earliest first. active counts those a worker has
	// with a sending slot, waiting those whose worker waits for the handset
	// without one (await).
	dests           map[string]*qdest
	sched           schedule
	active, waiting int
	// senders counts the messages waiting by sender; unknown is the
	// numbers the network said have no subscriber, until when; alarmed is
	// when the queue was last found full, and waitWarned when the waiting
	// limit was last logged as reached (await).
	senders             map[string]int
	unknown             map[string]time.Time
	alarmed, waitWarned time.Time
	done                map[string]Summary
	wakeCh              chan struct{}

	delivered, failed, expired atomic.Uint64
}

// qdest is the messages waiting for one handset, oldest first. They go one
// at a time and in order: the first that is free to go (not held at
// start) is tried, and the others wait behind it. So a backlog costs the
// scheduler one entry however long it is, and a handset that is away is
// tried once a retry, not once a message. A message that keeps failing
// on its own account is set aside (setAside) and tried on its own
// schedule, so that it does not hold up the rest.
type qdest struct {
	number string
	msgs   []*qmsg
	// busy: a worker has it, and it is out of the schedule until the
	// worker is done and plans it again. waiting: the worker has given up
	// its sending slot while it waits for the handset (await).
	busy, waiting bool
	// asides counts its messages set aside.
	asides int
	// at is when it next has work (zero: none); index is its place in the
	// schedule (-1: not there).
	at    time.Time
	index int
	// arrived is when a message for it was last taken.
	arrived time.Time
}

// head is the destination's first message free to go in its order (nil
// for none). It is the one to try next while none is set aside.
func (d *qdest) head(now time.Time) *qmsg {
	for _, m := range d.msgs {
		if !m.aside && m.free(now) {
			return m
		}
	}
	return nil
}

// free is whether a message may go: it is not held at start, nor over.
func (m *qmsg) free(now time.Time) bool {
	return !m.reconciling && !now.Before(m.startupUntil) && now.Before(m.Expires)
}

// next is the destination's message to try next and when (nil for none):
// the first free to go in its order, or one set aside whose own retry
// falls due sooner. While a message is set aside, the parts of a
// concatenated message still go in the order they came: none goes while
// an earlier one waits, as a handset waits only so long for a missing
// part before it shows what it has.
func (d *qdest) next(now time.Time, first time.Duration) (*qmsg, time.Time) {
	if d.asides == 0 {
		if head := d.head(now); head != nil {
			return head, d.due(head, first)
		}
		return nil, time.Time{}
	}
	var best *qmsg
	var at time.Time
	inOrder := false
	var waiting map[string]bool // concatenated messages with a part waiting
	for _, m := range d.msgs {
		g := m.concat()
		free := m.free(now) && !waiting[g]
		if g != "" {
			if waiting == nil {
				waiting = map[string]bool{}
			}
			waiting[g] = true
		}
		switch {
		case !free:
		case m.aside:
			if best == nil || m.Next.Before(at) {
				best, at = m, m.Next
			}
		case !inOrder:
			inOrder = true
			if t := d.due(m, first); best == nil || t.Before(at) {
				best, at = m, t
			}
		}
	}
	return best, at
}

// due is when the destination's first message is to be tried: when its
// retry is due or, when another message has come for the handset since
// the last attempt, as soon as the first retry interval allows (a new
// message was tried at once when each had its own schedule).
func (d *qdest) due(head *qmsg, first time.Duration) time.Time {
	if head.MemoryFull || !d.arrived.After(head.tried) {
		return head.Next
	}
	return earliest(head.Next, later(d.arrived, head.tried.Add(first)))
}

// plan is when the destination next has work (zero for none): its next
// message is due, a held one is freed, or one expires.
func (d *qdest) plan(now time.Time, first time.Duration) time.Time {
	_, at := d.next(now, first)
	for _, m := range d.msgs {
		switch {
		case m.reconciling:
		case now.Before(m.startupUntil):
			at = earliest(at, m.startupUntil)
		default:
			at = earliest(at, m.Expires)
		}
	}
	return at
}

// earliest is the earlier of two times, zero standing for none.
func earliest(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// concat is the concatenated message a message is a part of ("" for
// none): a handset's long message comes as one message a part, each with
// the sender's reference in its header (TS 23.040 §9.2.3.24.1). It is
// read once; the caller holds q.mu.
func (m *qmsg) concat() string {
	if !m.grouped && len(m.Parts) == 1 {
		if d, err := sms.ParseDeliver(m.Parts[0].TPDU); err == nil {
			if h, err := d.Header(); err == nil {
				if c, ok := h.Concat(); ok {
					m.group = fmt.Sprintf("%s/%t/%d/%d", m.From, c.Wide, c.Ref, c.Parts)
				}
			}
		}
	}
	m.grouped = true
	return m.group
}

// A message that fails asideAfter times on its own account while its
// handset is there to take it (taken without a report, or refused for
// what it is) is set aside: tried on its own schedule from then on, it no
// longer holds up the later messages for the handset. A handset that is
// away holds them all up, as before.
const asideAfter = 2

// setAside takes a message out of its destination's order; the caller
// holds q.mu.
func (q *queue) setAside(m *qmsg) {
	if m.aside || q.msgs[m.ID] != m {
		return
	}
	m.aside = true
	if d := q.dests[m.To]; d != nil {
		d.asides++
	}
}

// schedule is a min-heap of destinations by when they next have work.
type schedule []*qdest

func (h schedule) Len() int           { return len(h) }
func (h schedule) Less(i, j int) bool { return h[i].at.Before(h[j].at) }
func (h schedule) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}

func (h *schedule) Push(x any) {
	d := x.(*qdest)
	d.index = len(*h)
	*h = append(*h, d)
}

func (h *schedule) Pop() any {
	old := *h
	d := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	d.index = -1
	return d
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
	q := &queue{dir: dir, s: s, msgs: map[string]*qmsg{}, dests: map[string]*qdest{}, senders: map[string]int{},
		unknown: map[string]time.Time{}, done: map[string]Summary{}, wakeCh: make(chan struct{}, 1)}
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
	var found []*qmsg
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
		found = append(found, &m)
	}
	// What was waiting is due again, spread over up to half a minute (2 ms
	// a message) rather than sent all in the same instant after a restart.
	now := time.Now()
	spread := min(30*time.Second, time.Duration(len(found))*2*time.Millisecond)
	for _, m := range found {
		m.Next = now
		if spread > 0 {
			m.Next = now.Add(mrand.N(spread))
		}
		q.normalise(m)
		q.capValidity(m)
		q.msgs[m.ID] = m
		if m.From != "" {
			q.senders[m.From]++
		}
		d := q.dests[m.To]
		if d == nil {
			d = &qdest{number: m.To, index: -1}
			q.dests[m.To] = d
		}
		d.msgs = append(d.msgs, m)
	}
	for _, d := range q.dests {
		slices.SortStableFunc(d.msgs, func(a, b *qmsg) int { return a.Created.Compare(b.Created) })
		q.touch(d, now)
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

// add stores and queues a message, whatever the caps.
func (q *queue) add(m *qmsg) error { return q.admit(m, caps{}) }

// normalise puts a stored message under the number the network knows its
// handset by (destination). One an earlier version took for a number as
// the handset wrote it ("07...", "0044...") waits under that, where the
// handset's registration does not wake it and it goes to sip:+07...; so
// do those a node running that version hands over. Its status report
// names the recipient as the sender wrote it, as it did.
func (q *queue) normalise(m *qmsg) {
	if k := q.s.conf.Load(); k != nil && digits(m.To) {
		m.To = k.numbering.nums.E164(m.To)
	}
}

// capValidity keeps a message from waiting longer than
// sms.queue.max_validity from when it was taken (one stored or sent by a
// node before there was a cap).
func (q *queue) capValidity(m *qmsg) {
	k := q.s.conf.Load()
	if k == nil {
		return
	}
	if most := k.cfg.Queue.MaxValidityOrDefault(); most > 0 {
		if last := m.Created.Add(most); m.Expires.After(last) {
			m.Expires = last
		}
	}
}

// insert indexes a message; the caller holds q.mu. A destination's
// messages stay oldest first: a new one goes last, at no cost beyond its
// own times; one from disk or another node goes in its place.
func (q *queue) insert(m *qmsg, now time.Time) {
	switch old := q.msgs[m.ID]; {
	case old == m:
		return
	case old != nil:
		q.remove(old)
	}
	q.msgs[m.ID] = m
	if m.From != "" {
		q.senders[m.From]++
	}
	d := q.dests[m.To]
	if d == nil {
		d = &qdest{number: m.To, index: -1}
		q.dests[m.To] = d
	}
	i := len(d.msgs)
	for i > 0 && m.Created.Before(d.msgs[i-1].Created) {
		i--
	}
	d.msgs = slices.Insert(d.msgs, i, m)
	d.arrived = now
	if d.busy {
		return // its worker plans it when done
	}
	if i < len(d.msgs)-1 || d.asides > 0 {
		q.touch(d, now)
		return
	}
	var t time.Time
	switch {
	case m.reconciling:
	case now.Before(m.startupUntil):
		t = m.startupUntil
	default:
		t = m.Expires
	}
	if head := d.head(now); head != nil {
		t = earliest(t, d.due(head, q.firstRetry()))
	}
	if !t.IsZero() && (d.at.IsZero() || t.Before(d.at)) {
		d.at = t
		q.place(d)
	}
}

// remove drops a message from the indexes; the caller holds q.mu.
func (q *queue) remove(m *qmsg) {
	delete(q.msgs, m.ID)
	if m.From != "" {
		if q.senders[m.From]--; q.senders[m.From] <= 0 {
			delete(q.senders, m.From)
		}
	}
	d := q.dests[m.To]
	if d == nil {
		return
	}
	if i := slices.Index(d.msgs, m); i >= 0 {
		d.msgs = slices.Delete(d.msgs, i, i+1)
		if m.aside {
			d.asides--
		}
	}
	q.touch(d, time.Now())
}

// touch plans a destination afresh, at a cost in its own messages only;
// the caller holds q.mu.
func (q *queue) touch(d *qdest, now time.Time) {
	if d.busy {
		return // its worker plans it when done
	}
	if len(d.msgs) == 0 {
		q.unschedule(d)
		if q.dests[d.number] == d {
			delete(q.dests, d.number)
		}
		return
	}
	d.at = d.plan(now, q.firstRetry())
	q.place(d)
}

// place puts a destination in the schedule at d.at, or out of it.
func (q *queue) place(d *qdest) {
	switch {
	case d.at.IsZero():
		q.unschedule(d)
	case d.index >= 0:
		heap.Fix(&q.sched, d.index)
	default:
		heap.Push(&q.sched, d)
	}
}

func (q *queue) unschedule(d *qdest) {
	if d.index >= 0 {
		heap.Remove(&q.sched, d.index)
	}
}

// hold keeps every message held now from going before until and, with
// reconcile, until the cluster has said what became of it (settle). It
// returns their IDs.
func (q *queue) hold(until time.Time, reconcile bool) []string {
	q.mu.Lock()
	defer q.mu.Unlock()
	ids := make([]string, 0, len(q.msgs))
	for id, m := range q.msgs {
		ids = append(ids, id)
		m.startupUntil = until
		if reconcile {
			m.reconciling = true
		}
		if m.Next.Before(until) {
			m.Next = until
		}
	}
	now := time.Now()
	for _, d := range q.dests {
		q.touch(d, now)
	}
	return ids
}

// settle ends the reconciliation of a message found on disk: this node
// still has it to deliver.
func (q *queue) settle(m *qmsg) {
	q.mu.Lock()
	if q.msgs[m.ID] == m {
		m.reconciling = false
		if d := q.dests[m.To]; d != nil {
			q.touch(d, time.Now())
		}
	}
	q.mu.Unlock()
}

// drop removes a message without finishing it; false if none was held.
func (q *queue) drop(id string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	m, ok := q.msgs[id]
	if ok {
		q.remove(m)
	}
	return ok
}

// firstRetry is the first retry interval.
func (q *queue) firstRetry() time.Duration {
	if k := q.s.conf.Load(); k != nil && len(k.cfg.Queue.Retry) > 0 {
		return k.cfg.Queue.Retry[0].Duration
	}
	return 30 * time.Second
}

// sendingLimit is how many destinations workers may have at once with a
// sending slot.
func (q *queue) sendingLimit() int {
	n := 100
	if k := q.s.conf.Load(); k != nil && k.cfg.Queue.MaxSending != 0 {
		n = k.cfg.Queue.MaxSending
	}
	if n < 0 {
		return math.MaxInt
	}
	return n
}

// A worker waiting for a handset costs the network nothing and the server
// a goroutine and a timer, so it gives up its sending slot to another
// destination once its MESSAGE has been taken (it waits for the handset's
// report), or has gone sendHold without an answer: the transaction runs
// its full course (RFC 3261 §17.1.2), but a handset that is away holds up
// the others for no longer than that. Up to waitingFactor times
// sms.queue.max_sending destinations may wait so; past that a worker keeps
// its slot while it waits, and the queue starts fewer new deliveries until
// the waits end.
var sendHold = 4 * time.Second

const waitingFactor = 10

// waitingLimit is how many destinations may wait for their handsets
// without a sending slot.
func (q *queue) waitingLimit() int {
	n := q.sendingLimit()
	if n > math.MaxInt/waitingFactor {
		return math.MaxInt
	}
	return n * waitingFactor
}

// await gives up the sending slot of the worker delivering a message, if
// the waiting limit allows; the worker keeps the message's destination.
// Past the limit the worker keeps its slot, and the queue starts fewer
// deliveries until the waits end: that is counted each time
// (mt/waiting_full) and logged at most every ten minutes, so that the
// operator can see why. Called for a message nobody's worker has, it does
// nothing.
func (q *queue) await(m *qmsg) {
	now := time.Now()
	q.mu.Lock()
	d := q.dests[m.To]
	slot := d != nil && d.busy && !d.waiting
	limit := q.waitingLimit()
	freed := slot && q.waiting < limit
	if freed {
		d.waiting = true
		q.active--
		q.waiting++
	}
	warn := slot && !freed && now.Sub(q.waitWarned) >= 10*time.Minute
	if warn {
		q.waitWarned = now
	}
	q.mu.Unlock()
	switch {
	case freed:
		q.kick()
	case slot:
		if warn {
			q.s.Log.Warn("SMS queue: the limit on handsets waiting for an answer or a report without a sending slot (ten times sms.queue.max_sending) is reached; others keep their slots while they wait, and fewer deliveries start until the waits end",
				"waiting", limit)
		}
		q.s.count("mt", "waiting_full")
	}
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
	msg := &qmsg{ID: newID(), To: m.dest, From: m.in.number, Parts: []qpart{{TPDU: d.Bytes()}}, Created: now, Expires: now.Add(valid), Next: now}
	q.capValidity(msg)
	if m.sub.StatusReport {
		msg.Report = &qreport{To: m.in.number, MR: m.sub.MR, Recipient: m.dest}
	}
	return q.admit(msg, capsOf(k, true))
}

func udOctets(udl int, dcs byte) int {
	if sms.ParseDCS(dcs).Alphabet == sms.AlphabetGSM7 {
		return (udl*7 + 7) / 8
	}
	return udl
}

// fromAPI queues a text sent through the message API, split into parts.
func (q *queue) fromAPI(k *compiled, from, to, text, callback string) (string, int, error) {
	return q.fromText(k, from, to, text, callback, capsOf(k, false))
}

// fromNetwork queues a text from the network itself (Notice). A handset's
// share of the queue (sms.queue.max_per_destination) does not bound it:
// what others send a handset must not keep out its voicemail notices.
// The queue's total does.
func (q *queue) fromNetwork(k *compiled, from, to, text string) error {
	c := capsOf(k, false)
	c.destination = 0
	_, _, err := q.fromText(k, from, to, text, "", c)
	return err
}

// fromText queues a text, split into parts, if the caps leave room.
func (q *queue) fromText(k *compiled, from, to, text, callback string, c caps) (string, int, error) {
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
	return msg.ID, len(parts), q.admit(msg, c)
}

// wake tries a number's messages now: it registered (smma false), or
// told the network it has memory again (smma true).
func (q *queue) wake(number string, smma bool) {
	now := time.Now()
	q.mu.Lock()
	delete(q.unknown, number) // it is someone's after all
	n := 0
	if d := q.dests[number]; d != nil {
		for _, m := range d.msgs {
			if smma {
				m.MemoryFull = false
			}
			if !m.MemoryFull {
				m.Next, m.woke, m.quick = now, now, 0
				n++
			}
		}
		if n > 0 {
			q.touch(d, now)
		}
	}
	q.mu.Unlock()
	if n > 0 {
		q.kick()
	}
}

// run hands destinations to workers as their work falls due, earliest
// first and as many at a time as sms.queue.max_sending allows (a worker
// waiting for its handset gives up its slot: await). A pass costs
// O(log n) for each destination it starts: nothing is scanned or sorted
// under the lock.
func (q *queue) run(stop <-chan struct{}) {
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for {
		now := time.Now()
		var start []*qdest
		q.mu.Lock()
		limit := q.sendingLimit()
		for len(q.sched) > 0 && q.active < limit && !q.sched[0].at.After(now) {
			d := heap.Pop(&q.sched).(*qdest)
			d.busy = true
			q.active++
			start = append(start, d)
		}
		wait := time.Second
		if len(q.sched) > 0 && q.active < limit {
			wait = min(wait, q.sched[0].at.Sub(now))
		}
		q.mu.Unlock()
		for _, d := range start {
			go q.work(d, stop)
		}
		timer.Reset(wait)
		select {
		case <-stop:
			return
		case <-timer.C:
		case <-q.wakeCh:
		}
	}
}

// work does what has fallen due for a destination: it finishes the
// messages that have expired and tries the next one (next) if it is due.
func (q *queue) work(d *qdest, stop <-chan struct{}) {
	defer q.release(d)
	defer safe.Recover(q.s.Log, "SMS queue")
	now := time.Now()
	first := q.firstRetry()
	q.mu.Lock()
	var expired []*qmsg
	for _, m := range d.msgs {
		if !m.reconciling && !now.Before(m.startupUntil) && !now.Before(m.Expires) {
			expired = append(expired, m)
		}
	}
	m, at := d.next(now, first)
	if at.After(now) {
		m = nil
	}
	q.mu.Unlock()
	for _, m := range expired {
		q.finish(m, "expired", "validity period over")
	}
	if m != nil {
		q.deliver(m, stop)
	}
}

// release takes a destination back from its worker and plans it again.
func (q *queue) release(d *qdest) {
	q.mu.Lock()
	d.busy = false
	if d.waiting {
		d.waiting = false
		q.waiting--
	} else {
		q.active--
	}
	q.touch(d, time.Now())
	q.mu.Unlock()
	q.kick()
}

type outcome int

const (
	partDelivered outcome = iota
	partRetry
	partFailed
)

// deliver makes an attempt at a message, whose destination the caller has:
// it sends the first part not yet delivered and waits for the handset's
// report. One part goes each time the destination's turn comes, so that
// none goes without a sending slot; the parts still go in order, and a
// message one of whose parts was delivered is due again at once, to go on
// with the same attempt.
func (q *queue) deliver(m *qmsg, stop <-chan struct{}) {
	if !time.Now().Before(m.Expires) {
		q.finish(m, "expired", "validity period over")
		return
	}
	k := q.s.conf.Load()
	q.mu.Lock()
	i := slices.IndexFunc(m.Parts, func(p qpart) bool { return !p.Done })
	if !m.goingOn {
		m.Attempts++
		m.tried = time.Now()
	}
	m.goingOn = false
	started := m.tried
	q.mu.Unlock()
	if i < 0 {
		q.finish(m, "delivered", "")
		return
	}
	t := q.sendPart(k, m, i, stop)
	switch t.res {
	case partDelivered:
		q.mu.Lock()
		m.Parts[i].Done = true
		more := slices.ContainsFunc(m.Parts, func(p qpart) bool { return !p.Done })
		if more {
			m.goingOn, m.Next = true, time.Now()
		}
		q.mu.Unlock()
		if !more {
			q.finish(m, "delivered", "")
			return
		}
		_ = q.save(m)
	case partRetry:
		q.mu.Lock()
		wait := k.cfg.Queue.Retry[min(m.Attempts, len(k.cfg.Queue.Retry))-1].Duration
		switch {
		case t.memFull:
		case m.woke.After(started):
			wait = 0 // the handset came back during this attempt
		case !m.woke.IsZero() && time.Since(m.woke) < wakeWindow && m.quick < len(wakeRetries):
			// It has only just registered: shortly, not at the next
			// retry time, and without counting against the schedule.
			wait = wakeRetries[m.quick]
			m.quick++
			m.Attempts--
		}
		m.Next, m.LastError, m.MemoryFull = time.Now().Add(wait), t.why, t.memFull
		if t.own {
			if m.own++; m.own >= asideAfter {
				q.setAside(m)
			}
		}
		q.mu.Unlock()
		_ = q.save(m)
		q.s.count("mt", "retry")
	case partFailed:
		q.finish(m, "failed", t.why)
	}
}

// try is how an attempt at one part went: why, if it was not delivered;
// whether the handset said its memory is full; and whether the failure is
// the message's own, the handset being there to take others (own).
type try struct {
	res          outcome
	why          string
	memFull, own bool
}

// noRoute is transmit's status when there was no route to the S-CSCF and
// nothing was sent.
const noRoute = -1

// transmit sends a MESSAGE to a handset through the S-CSCF and gives the
// final status.
func (q *queue) transmit(k *compiled, msg *sip.Message) int {
	if q.s.sendHook != nil {
		return q.s.sendHook(msg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	dst, err := q.s.target(ctx, k)
	cancel()
	if err != nil {
		return noRoute
	}
	code, _ := q.s.send(msg, dst)
	return code
}

// sendPart sends one part and waits for the handset's report. The
// worker's sending slot goes to another destination while it waits
// (await): once the MESSAGE is taken, or once it has gone sendHold
// without an answer.
func (q *queue) sendPart(k *compiled, m *qmsg, i int, stop <-chan struct{}) try {
	ref, ok := q.s.corr.free(m.To, 0, 255, int(randByte()))
	if !ok {
		return try{res: partRetry, why: "no free RP reference"}
	}
	p := &pending{kind: kindLocal, report: make(chan *sms.RP, 1)}
	key := corrKey(m.To, ref)
	if !q.s.corr.claim(key, p) {
		return try{res: partRetry, why: "RP reference taken"}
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
	answer := make(chan int, 1)
	go func() {
		code := 503
		safe.Run(q.s.Log, "SMS queue", func() { code = q.transmit(k, msg) })
		answer <- code
	}()
	var code int
	hold := time.NewTimer(sendHold)
	select {
	case code = <-answer:
	case <-hold.C:
		q.await(m)
		select {
		case code = <-answer:
		case <-stop:
			return try{res: partRetry, why: "stopping"}
		}
	case <-stop:
		hold.Stop()
		return try{res: partRetry, why: "stopping"}
	}
	hold.Stop()
	q.mu.Lock()
	justWoke := !m.woke.IsZero() && time.Since(m.woke) < wakeWindow
	q.mu.Unlock()
	switch {
	case code == noRoute:
		return try{res: partRetry, why: "no route to the S-CSCF"}
	case code >= 200 && code < 300:
	case (code == 403 || code == 404) && justWoke:
		// It registered a moment ago, and the message can overtake the
		// answer to its REGISTER on the way (an edge at another site, a
		// reordered datagram): a handset or P-CSCF that does not know of
		// the registration yet refuses it. Not "no such subscriber".
		return try{res: partRetry, why: fmt.Sprintf("SIP %d just after registering", code)}
	case code == 404 || code == 410 || code == 484 || code == 604:
		q.noteUnknown(m.To)
		return try{res: partFailed, why: fmt.Sprintf("not a subscriber here (SIP %d)", code)}
	case code == 403:
		return try{res: partFailed, why: "not a subscriber here (SIP 403)"}
	case code == 415 || code == 488 || code == 606:
		// The destination cannot take an SMS at all (RFC 3261 §21.4.13,
		// §21.4.26, §21.6.4): asking again changes nothing.
		return try{res: partFailed, why: fmt.Sprintf("the destination does not take SMS (SIP %d)", code)}
	case code == 400 || code == 413 || code == 501:
		// The same request would be refused again (RFC 3261 §21.4, and
		// §21.4.1, §21.4.11, §21.5.2): malformed for a node on the way, too
		// large for it, or a method it does not implement.
		return try{res: partFailed, why: fmt.Sprintf("the destination refused the message (SIP %d)", code)}
	case code == 408 || code == 480 || code == 486 || code == 503 || code == 504 || code == 600:
		// The handset is away, busy or out of reach (RFC 3261 §21.4.9,
		// §21.4.18, §21.4.24, §21.5.4, §21.5.5, §21.6.1): so it is for its
		// other messages, which wait behind this one.
		return try{res: partRetry, why: fmt.Sprintf("SIP %d", code)}
	default:
		return try{res: partRetry, why: fmt.Sprintf("SIP %d", code), own: true}
	}
	// Taken: the handset's report may be a while yet.
	q.await(m)
	select {
	case rp := <-p.report:
		if rp.Type == sms.RPAckMS {
			q.s.count("mt", "delivered")
			return try{res: partDelivered}
		}
		rep := sms.ParseDeliverReport(rp.UserData, true)
		if rp.Cause == sms.CauseMemoryExceeded || rep.FCS == sms.FCSMemoryExceeded {
			return try{res: partRetry, why: "handset memory full", memFull: true}
		}
		if sms.TemporaryCause(rp.Cause) {
			// Out of order, or the network out of order or congested
			// (TS 24.011 §8.2.5.4), is the handset's state, not the
			// message's: its other messages wait behind this one.
			own := rp.Cause != sms.CauseDestinationDown && rp.Cause != sms.CauseNetworkOutOfOrder && rp.Cause != sms.CauseCongestion
			return try{res: partRetry, why: fmt.Sprintf("handset RP-Cause %d", rp.Cause), own: own}
		}
		return try{res: partFailed, why: fmt.Sprintf("handset refused (RP-Cause %d)", rp.Cause)}
	case <-time.After(k.cfg.Queue.ReportTimeout.Duration):
		return try{res: partRetry, why: "no report from the handset", own: true}
	case <-stop:
		return try{res: partRetry, why: "stopping"}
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
	q.remove(m)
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

// forget drops summaries older than a day, and numbers no longer known
// to have no subscriber.
func (q *queue) forget(now time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for id, s := range q.done {
		if now.Sub(s.Updated) > 24*time.Hour {
			delete(q.done, id)
		}
	}
	for n, until := range q.unknown {
		if !now.Before(until) {
			delete(q.unknown, n)
		}
	}
}

// depth is how many messages wait, and how many handsets are being sent
// to, whether or not their workers have a sending slot.
func (q *queue) depth() (queued, sending int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.msgs), q.active + q.waiting
}
