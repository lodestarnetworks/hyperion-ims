// Package calls tracks call legs from INVITE to BYE, owns the resources
// attached to them (media anchors, Rx and Ro sessions) and writes call detail
// records. Cleanup runs exactly once whichever way a call ends: BYE, failure,
// CANCEL, a PCRF abort or the stale-call sweep, so no media or policy
// session can outlive its call.
package calls

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Call is one call leg as seen by a function.
type Call struct {
	Key      string    `json:"key"`
	CallID   string    `json:"call_id"`
	Function string    `json:"function"`
	Leg      string    `json:"leg"` // orig | term | inbound | outbound
	Caller   string    `json:"caller"`
	Callee   string    `json:"callee"`
	Trunk    string    `json:"trunk,omitempty"`
	State    string    `json:"state"` // setup | early | answered | ended | failed
	Created  time.Time `json:"created"`
	Answered time.Time `json:"answered,omitempty"`
	Ended    time.Time `json:"ended,omitempty"`
	Code     int       `json:"code,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	EndedBy  string    `json:"ended_by,omitempty"`
	Media    string    `json:"media,omitempty"`
	Rx       bool      `json:"rx,omitempty"`
	// Policy results for this leg, separate from SIP status and media flow.
	// Only fixed states or numeric policy answers are stored. A pending
	// result at hangup means no answer was observed before the CDR closed.
	RxInitial string `json:"rx_initial,omitempty"`
	RxUpdate  string `json:"rx_update,omitempty"`
	// Rang: the leg rang (180 or 183) before it was answered or failed.
	// Not part of the record.
	Rang    bool `json:"-"`
	Charged bool `json:"charged,omitempty"`
	// Emergency marks an emergency call.
	Emergency bool   `json:"emergency,omitempty"`
	FromTag   string `json:"from_tag,omitempty"`
	ToTag     string `json:"to_tag,omitempty"`
	UE        string `json:"ue,omitempty"`
	// ICID is the IMS charging identifier (P-Charging-Vector).
	ICID     string  `json:"icid,omitempty"`
	Duration float64 `json:"duration_seconds"`
	// MediaStats is what the media anchor relayed for this leg.
	MediaStats *media.Stats `json:"media_stats,omitempty"`
	cleanups   []func(c *Call)
	done       bool
	Data       map[string]any `json:"-"`
}

// Table holds live calls and recent records.
type Table struct {
	mu        sync.Mutex
	live      map[string]*Call
	recent    []Call
	next      int
	full      bool
	dir       string
	cdr       *cdrWriter
	answered  int
	finishing int // End calls collecting final media and policy statistics
	closing   bool
	OnEnd     func(c Call)
	// OnAnswer is called once when a leg is first answered.
	OnAnswer func(c Call)
	// Observe, when set, is told once of each step in a leg's life:
	// "started", "ringing" (the first 180 or 183), "answered", and at the
	// end "ended" (it had been answered) or "failed". It is called outside
	// the table's lock, with a copy that holds no dialog or media state.
	Observe func(event string, c Call)
}

// NewTable keeps n recent records and writes CDRs under dir (empty: none).
func NewTable(n int, dir string) *Table {
	if n <= 0 {
		n = 5000
	}
	t := &Table{live: map[string]*Call{}, recent: make([]Call, n), dir: dir}
	if dir != "" {
		t.cdr = newCDRWriter(cdrCapacity, func(day string) (cdrFile, error) { return openCDR(dir, day) })
	}
	return t
}

// Key builds a leg key. Functions in one process share the table, so the
// function is part of the key.
func Key(function, callID, leg string) string { return function + "|" + callID + "|" + leg }

// Start registers a call leg (or returns the existing one).
func (t *Table) Start(c *Call) *Call {
	t.mu.Lock()
	if old, ok := t.live[c.Key]; ok {
		t.mu.Unlock()
		return old
	}
	if c.Created.IsZero() {
		c.Created = time.Now().UTC()
	}
	// A leg carried on from another node arrives with its state: it began
	// there, and is not a new call here.
	fresh := c.State == "" || c.State == "setup"
	if c.State == "" {
		c.State = "setup"
	}
	// Trunk legs may supply plain telephone numbers instead of URIs.
	c.Caller = sip.UKNumber(sip.PlusIdentity(c.Caller))
	c.Callee = sip.UKNumber(sip.PlusIdentity(c.Callee))
	if c.Data == nil {
		c.Data = map[string]any{}
	}
	t.live[c.Key] = c
	if c.State == "answered" {
		t.answered++
	}
	snap := *c
	snap.Data, snap.cleanups = nil, nil
	t.mu.Unlock()
	if fresh && t.Observe != nil {
		t.Observe("started", snap)
	}
	return c
}

// Get returns a live call. Use Update or AttachResource for mutations,
// including state changes; the returned pointer is not a locked snapshot.
func (t *Table) Get(key string) (*Call, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	c, ok := t.live[key]
	return c, ok
}

// Update runs f on a live call under the table lock.
func (t *Table) Update(key string, f func(c *Call)) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	c, ok := t.live[key]
	if ok {
		t.mutate(c, f)
	}
	return ok
}

// All live state transitions, including application callbacks, pass through
// here under the table lock. Replicated legs can also arrive answered.
func (t *Table) mutate(c *Call, f func(*Call)) {
	before := c.State == "answered"
	f(c)
	if after := c.State == "answered"; before != after {
		if after {
			t.answered++
		} else {
			t.answered--
		}
	}
}

// Value returns one item of a live call's Data under the table lock. Data
// is written by Update from other goroutines (Rx and Ro answers arrive
// while in-dialog requests are processed), so it must never be read
// through a *Call without the lock.
func (t *Table) Value(key, name string) any {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c, ok := t.live[key]; ok {
		return c.Data[name]
	}
	return nil
}

// AnsweredAt returns when a live leg was answered (zero while it is still
// being set up) and whether the leg is live.
func (t *Table) AnsweredAt(key string) (time.Time, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c, ok := t.live[key]; ok {
		return c.Answered, true
	}
	return time.Time{}, false
}

// AttachResource associates a successful asynchronous allocation and its
// cleanup with exactly the leg which requested it. On false the caller must
// release the resource itself. The commit callback runs under the table lock.
func (t *Table) AttachResource(key string, owner *Call, commit, release func(*Call)) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.live[key]
	if c == nil || c != owner || c.done {
		return false
	}
	t.mutate(c, commit)
	c.cleanups = append(c.cleanups, release)
	return true
}

// OnCleanup adds a resource release function to a call.
func (t *Table) OnCleanup(key string, f func(c *Call)) bool {
	t.mu.Lock()
	c, ok := t.live[key]
	if ok && !c.done {
		c.cleanups = append(c.cleanups, f)
		t.mu.Unlock()
		return true
	}
	t.mu.Unlock()
	if ok {
		f(c)
	}
	return ok
}

// Early marks a call as having early media / ringing.
func (t *Table) Early(key string) {
	first := false
	var snap Call
	t.Update(key, func(c *Call) {
		if c.State == "setup" {
			c.State = "early"
			c.Rang = true
			first, snap = true, *c
			snap.Data, snap.cleanups = nil, nil
		}
	})
	if first && t.Observe != nil {
		t.Observe("ringing", snap)
	}
}

// Answer marks a call answered.
func (t *Table) Answer(key, toTag string) {
	first := false
	var snap Call
	t.Update(key, func(c *Call) {
		if c.Answered.IsZero() {
			c.Answered = time.Now().UTC()
			c.State = "answered"
			c.ToTag = toTag
			first, snap = true, *c
			snap.Data, snap.cleanups = nil, nil
		}
	})
	if first && t.Observe != nil {
		t.Observe("answered", snap)
	}
	if first && t.OnAnswer != nil {
		t.OnAnswer(snap)
	}
}

// End finishes a call leg, releases its resources once and records it.
func (t *Table) End(key string, code int, reason, by string) (Call, bool) {
	return t.end(key, nil, code, reason, by)
}

// EndOwned is End for exactly the leg owner (as Get returned it): when the
// key is another leg's by now, one started again with the same key after
// owner ended, it ends nothing, as AttachResource then commits nothing. A
// nil owner ends nothing.
func (t *Table) EndOwned(key string, owner *Call, code int, reason, by string) (Call, bool) {
	if owner == nil {
		return Call{}, false
	}
	return t.end(key, owner, code, reason, by)
}

// end is End, of the leg owner alone when owner is not nil.
func (t *Table) end(key string, owner *Call, code int, reason, by string) (Call, bool) {
	t.mu.Lock()
	c, ok := t.live[key]
	if !ok || c.done || owner != nil && c != owner {
		t.mu.Unlock()
		return Call{}, false
	}
	c.done = true
	if t.cdr != nil {
		t.finishing++
	}
	delete(t.live, key)
	if c.State == "answered" {
		t.answered--
	}
	c.Ended = time.Now().UTC()
	if c.Code == 0 {
		c.Code = code
	}
	if c.Reason == "" {
		c.Reason = reason
	}
	c.EndedBy = by
	if c.Answered.IsZero() {
		c.State = "failed"
	} else {
		c.State = "ended"
		c.Duration = c.Ended.Sub(c.Answered).Seconds()
	}
	cleanups := c.cleanups
	c.cleanups = nil
	t.mu.Unlock()
	// Release what the leg holds before recording it: a release can add to
	// the record (the media anchor's statistics).
	for _, f := range cleanups {
		func() {
			defer func() { _ = recover() }()
			f(c)
		}()
	}
	t.mu.Lock()
	rec := *c
	rec.cleanups = nil
	rec.Data = nil // records keep no dialog, media or charging state
	t.recent[t.next] = rec
	t.next = (t.next + 1) % len(t.recent)
	if t.next == 0 {
		t.full = true
	}
	var drops uint64
	if t.cdr != nil {
		drops = t.cdr.enqueue(rec)
		t.finishing--
		if t.closing && t.finishing == 0 {
			t.cdr.shutdown()
		}
	}
	t.mu.Unlock()
	reportCDRDrops(drops)
	if t.Observe != nil {
		t.Observe(rec.State, rec) // "ended" or "failed"
	}
	if t.OnEnd != nil {
		t.OnEnd(rec)
	}
	return rec, true
}

// Prune deletes record files older than the retention.
func (t *Table) Prune(keepDays int) int {
	if t.dir == "" || keepDays <= 0 {
		return 0
	}
	cut := time.Now().AddDate(0, 0, -keepDays).Format("2006-01-02")
	files, _ := filepath.Glob(filepath.Join(t.dir, "cdr-*.jsonl"))
	n := 0
	for _, f := range files {
		day := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "cdr-"), ".jsonl")
		if day < cut && os.Remove(f) == nil {
			n++
		}
	}
	return n
}

// LoadRecent fills the in-memory history from today's record file so the
// console keeps showing recent calls across restarts.
func (t *Table) LoadRecent() {
	if t.dir == "" {
		return
	}
	f, err := os.Open(filepath.Join(t.dir, "cdr-"+time.Now().UTC().Format("2006-01-02")+".jsonl"))
	if err != nil {
		return
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 4<<20 {
		_, _ = f.Seek(st.Size()-4<<20, 0) // only the tail matters
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	// Decode a bounded local ring first. Never hold the live table lock
	// across a file read, and never overwrite calls ended during startup.
	recent := make([]Call, len(t.recent))
	next, full := 0, false
	for sc.Scan() {
		var c Call
		if json.Unmarshal(sc.Bytes(), &c) != nil || c.CallID == "" {
			continue
		}
		// Present older records consistently without rewriting stored CDRs.
		c.Caller, c.Callee = sip.UKNumber(c.Caller), sip.UKNumber(c.Callee)
		recent[next] = c
		next = (next + 1) % len(recent)
		if next == 0 {
			full = true
		}
	}
	if err := sc.Err(); err != nil && t.cdr != nil {
		t.cdr.fault(err, false)
	}
	t.mu.Lock()
	if t.next == 0 && !t.full {
		copy(t.recent, recent)
		t.next, t.full = next, full
	}
	t.mu.Unlock()
}

// Live lists calls in progress.
func (t *Table) Live() []Call {
	t.mu.Lock()
	out := make([]Call, 0, len(t.live))
	for _, c := range t.live {
		cc := *c
		cc.cleanups = nil
		out = append(out, cc)
	}
	t.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// Legs counts the legs in progress by function, leg and state (setup,
// early or answered), and the legs holding a policy (Rx) session by
// function.
func (t *Table) Legs() (legs map[[3]string]int, policy map[string]int) {
	legs, policy = map[[3]string]int{}, map[string]int{}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, c := range t.live {
		legs[[3]string{c.Function, c.Leg, c.State}]++
		if c.Rx {
			policy[c.Function]++
		}
	}
	return
}

// Count returns calls in progress and answered calls.
func (t *Table) Count() (live, answered int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.live), t.answered
}

// LiveCount reports the current number of live call legs.
func (t *Table) LiveCount() int {
	live, _ := t.Count()
	return live
}

// Recent returns ended calls, newest first, filtered by substring.
func (t *Table) Recent(limit int, filter string) []Call {
	filter = strings.ToLower(filter)
	t.mu.Lock()
	defer t.mu.Unlock()
	n := t.next
	if t.full {
		n = len(t.recent)
	}
	var out []Call
	for i := 0; i < n && len(out) < limit; i++ {
		c := t.recent[(t.next-1-i+len(t.recent))%len(t.recent)]
		if filter != "" && !strings.Contains(strings.ToLower(c.Caller+" "+c.Callee+" "+c.CallID+" "+c.Trunk), filter) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// Sweep ends calls older than maxAge that never ended (lost BYE) and setup
// legs older than setupAge.
func (t *Table) Sweep(maxAge, setupAge time.Duration) int {
	now := time.Now()
	t.mu.Lock()
	var stale []string
	for k, c := range t.live {
		if c.State == "answered" && now.Sub(c.Answered) > maxAge || c.State != "answered" && now.Sub(c.Created) > setupAge {
			stale = append(stale, k)
		}
	}
	t.mu.Unlock()
	for _, k := range stale {
		t.End(k, 408, "stale call removed", "system")
	}
	return len(stale)
}
