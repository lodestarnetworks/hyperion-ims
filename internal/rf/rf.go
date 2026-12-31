// Package rf is Rf offline charging (TS 32.299, Diameter base accounting):
// the S-CSCF reports each answered call to a Charging Data Function as
// accounting records, START when answered, INTERIM while it lasts and STOP
// when it ends, with the IMS information a billing system needs. Calls go
// on whatever the CDF answers; records that cannot be delivered are
// counted and logged (the call record files keep everything as well).
package rf

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
)

// Accounting-Record-Type values.
const (
	Event   uint32 = 1
	Start   uint32 = 2
	Interim uint32 = 3
	Stop    uint32 = 4
)

// App is base accounting, which Rf uses.
var App = d.AppSpec{ID: d.AppBaseAccounting, Acct: true}

// Record is one accounting request.
type Record struct {
	SessionID string
	Type      uint32
	Number    uint32
	Role      uint32 // 0 originating, 1 terminating
	CallID    string
	Calling   string
	Called    string
	ICID      string
	Created   time.Time // the INVITE
	Answered  time.Time
	Ended     time.Time
	Cause     int32
	Interim   uint32 // seconds, in START
}

// Client sends ACRs.
type Client struct {
	Node      *d.Node
	DestRealm string
	DestHost  string
}

// ErrNoCDF is returned when no CDF is reachable.
var ErrNoCDF = errors.New("rf: no CDF reachable")

// ACR sends one accounting request and returns the result code.
func (c *Client) ACR(ctx context.Context, r *Record) (uint32, error) {
	m := d.NewRequest(d.CmdAccounting, d.AppBaseAccounting)
	m.Add(d.SessionID.Str(r.SessionID))
	host, realm := c.Node.Identity()
	m.Add(d.OriginHost.Str(host), d.OriginRealm.Str(realm), d.DestinationRealm.Str(c.DestRealm))
	if c.DestHost != "" {
		m.Add(d.DestinationHost.Str(c.DestHost))
	}
	m.Add(d.AccountingRecordType.U32(r.Type), d.AccountingRecordNumber.U32(r.Number), d.AcctApplicationID.U32(d.AppBaseAccounting),
		d.ServiceContextID.Str(d.ServiceContextIMS))
	when := time.Now()
	switch r.Type {
	case Start:
		when = r.Answered
		if r.Interim > 0 {
			m.Add(d.AcctInterimInterval.U32(r.Interim))
		}
	case Stop:
		when = r.Ended
	}
	m.Add(d.EventTimestamp.Time(when))
	ts := []*d.AVP{d.SIPRequestTimestamp.Time(r.Created)}
	if !r.Answered.IsZero() {
		ts = append(ts, d.SIPResponseTimestamp.Time(r.Answered))
	}
	method := "INVITE"
	if r.Type == Stop {
		method = "BYE"
	}
	ims := []*d.AVP{
		d.EventType.Group(d.SIPMethod.Str(method)),
		d.RoleOfNode.U32(r.Role),
		d.NodeFunctionality.U32(0), // S-CSCF
		d.UserSessionID.Str(r.CallID),
		d.CallingPartyAddress.Str(r.Calling),
		d.CalledPartyAddress.Str(r.Called),
		d.TimeStamps.Group(ts...),
	}
	if r.ICID != "" {
		ims = append(ims, d.IMSChargingIdentifier.Str(r.ICID))
	}
	if r.Type == Stop && r.Cause != 0 {
		ims = append(ims, d.CauseCode.I32(r.Cause))
	}
	m.Add(d.ServiceInformation.Group(d.IMSInformation.Group(ims...)))
	ans, err := c.Node.Send(ctx, m)
	if err != nil {
		if errors.Is(err, d.ErrNoRoute) {
			return 0, ErrNoCDF
		}
		return 0, err
	}
	code, _, _ := ans.ResultCodes()
	return code, nil
}

// Settings are what Accounting needs from the configuration.
type Settings struct {
	DestRealm, DestHost string
	Enabled             bool
	Legs                []string // orig, term
	Interim             time.Duration
}

// Accounting follows the call table and reports S-CSCF call legs.
type Accounting struct {
	Client   *Client
	Settings func() Settings
	Log      *slog.Logger
	// Done is told each request's outcome (type, result).
	Done func(kind, result string)

	mu sync.Mutex
	// The table frees a key before its cleanup finishes. A new answer
	// can therefore arrive while the old leg still owes a STOP.
	sessions map[string][]*acct
	active   int
}

type acct struct {
	rec                 Record
	leg, fromTag        string
	every               time.Duration // between INTERIM records, 0 for none
	destRealm, destHost string
	stop                chan final
}

// final ends an accounting session: with a STOP, or without when another node
// goes on with it.
type final struct {
	ended time.Time
	cause int32
	leave bool
}

// Session is what another node needs to go on with the accounting of an
// answered leg. The rest is in the leg itself: records are numbered by the
// time since the answer (numberAt), so that a node that takes the leg over
// neither uses a number twice nor needs to be told which were used.
type Session struct {
	ID    string        `json:"id"`
	Every time.Duration `json:"every,omitempty"`
}

// numberAt is the number of the last INTERIM due by a time. START is number 0,
// the INTERIM due after n intervals is number n, and STOP is one more than the
// last that was due.
func (ac *acct) numberAt(t time.Time) uint32 {
	if ac.every <= 0 {
		return 0
	}
	return uint32(max(t.Sub(ac.rec.Answered), 0) / ac.every)
}

// SetNode updates the connection used by subsequent accounting requests.
func (a *Accounting) SetNode(n *d.Node) {
	a.mu.Lock()
	a.Client.Node = n
	a.mu.Unlock()
}

func (a *Accounting) wanted(c calls.Call) (Settings, bool) {
	if c.Function != "scscf" || c.Within != "" {
		return Settings{}, false // the leg it came through is accounted for
	}
	s := a.Settings()
	if !s.Enabled {
		return s, false
	}
	for _, l := range s.Legs {
		if l == c.Leg {
			return s, true
		}
	}
	return s, false
}

// Answered sends START for a leg just answered.
func (a *Accounting) Answered(c calls.Call) {
	if begin := a.ReserveAnswer(c); begin != nil {
		begin()
	}
}

// ReserveAnswer makes the writer visible at the instant a leg is answered.
// It queues no traffic. A STOP can arrive before begin because the writer
// owns its buffered final command and always sends START first.
func (a *Accounting) ReserveAnswer(c calls.Call) func() {
	s, ok := a.wanted(c)
	if !ok {
		return nil
	}
	ac := a.register(c, s, Session{Every: s.Interim}, true)
	if ac == nil {
		return nil
	}
	return func() { go a.report(ac, true) }
}

// Resume goes on with the accounting of an answered leg that another node
// began: without a START, from the next INTERIM due.
func (a *Accounting) Resume(c calls.Call, at Session) {
	if s, ok := a.wanted(c); ok && at.ID != "" {
		if ac := a.register(c, s, at, false); ac != nil {
			go a.report(ac, false)
		}
	}
}

func (a *Accounting) register(c calls.Call, s Settings, at Session, fresh bool) *acct {
	role := uint32(0)
	if c.Leg == "term" {
		role = 1
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, existing := a.findLocked(c.Key, &c); existing != nil {
		return nil
	}
	if fresh {
		at.ID = a.Client.Node.NewSessionID()
	}
	ac := &acct{rec: Record{SessionID: at.ID, Role: role, CallID: c.CallID, Calling: c.Caller,
		Called: c.Callee, ICID: c.ICID, Created: c.Created, Answered: c.Answered, Interim: uint32(at.Every.Seconds())},
		leg: c.Leg, fromTag: c.FromTag, every: at.Every, destRealm: s.DestRealm, destHost: s.DestHost, stop: make(chan final, 1)}
	if a.sessions == nil {
		a.sessions = map[string][]*acct{}
	}
	a.sessions[c.Key] = append(a.sessions[c.Key], ac)
	a.active++
	return ac
}

// Only the immutable identity of the accounted leg follows it to STOP.
// The callee tag can change when another fork keeps the same answered leg.
// A key alone is unambiguous only while there is a single writer for it.
func (a *Accounting) findLocked(key string, c *calls.Call) (int, *acct) {
	writers := a.sessions[key]
	if c == nil {
		if len(writers) == 1 {
			return 0, writers[0]
		}
		return -1, nil
	}
	for i, ac := range writers {
		if c.Function == "scscf" && c.Within == "" && c.Leg == ac.leg && c.FromTag == ac.fromTag &&
			c.CallID == ac.rec.CallID && c.Created.Equal(ac.rec.Created) && c.Answered.Equal(ac.rec.Answered) {
			return i, ac
		}
	}
	return -1, nil
}

// Session looks up a unique session by key. Use SessionFor for replication.
func (a *Accounting) Session(key string) *Session {
	return a.session(key, nil)
}

// SessionFor returns only the session belonging to the supplied leg.
func (a *Accounting) SessionFor(c calls.Call) *Session {
	return a.session(c.Key, &c)
}

func (a *Accounting) session(key string, c *calls.Call) *Session {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ac := a.findLocked(key, c)
	if ac == nil {
		return nil
	}
	return &Session{ID: ac.rec.SessionID, Every: ac.every}
}

// Leave stops a unique session by key without a STOP.
func (a *Accounting) Leave(key string) {
	if ac := a.take(key, nil); ac != nil {
		ac.stop <- final{leave: true}
	}
}

// LeaveLeg stops accounting only for the transferred leg. Another node
// goes on with it or has ended it, so this writer must send no STOP.
func (a *Accounting) LeaveLeg(c calls.Call) {
	if ac := a.take(c.Key, &c); ac != nil {
		ac.stop <- final{leave: true}
	}
}

// take removes a leg's session, which only its writer has from then on.
func (a *Accounting) take(key string, c *calls.Call) *acct {
	a.mu.Lock()
	defer a.mu.Unlock()
	i, ac := a.findLocked(key, c)
	if ac == nil {
		return nil
	}
	if len(a.sessions[key]) == 1 {
		delete(a.sessions, key)
	} else {
		a.sessions[key] = slices.Delete(a.sessions[key], i, i+1)
	}
	a.active--
	return ac
}

// One writer per accounting session keeps START, INTERIM and STOP in order.
// The SIP goroutines never wait on the CDF, even for an immediate hangup.
func (a *Accounting) report(ac *acct, fresh bool) {
	last := ac.numberAt(time.Now())
	if fresh {
		last = 0
		a.send(ac, Start, 0)
	}
	due := func() time.Duration { return time.Until(ac.rec.Answered.Add(time.Duration(last+1) * ac.every)) }
	var next *time.Timer
	var tick <-chan time.Time
	if ac.every > 0 {
		next = time.NewTimer(due())
		defer next.Stop()
		tick = next.C
	}
	for {
		select {
		case end := <-ac.stop:
			if !end.leave {
				ac.rec.Ended, ac.rec.Cause = end.ended, end.cause
				a.send(ac, Stop, max(last, ac.numberAt(end.ended))+1)
			}
			return
		case <-tick:
			if last = max(last+1, ac.numberAt(time.Now())); len(ac.stop) == 0 {
				a.send(ac, Interim, last)
			}
			next.Reset(due())
		}
	}
}

// Ended sends STOP for a leg that was answered.
func (a *Accounting) Ended(c calls.Call) {
	ac := a.take(c.Key, &c)
	if ac == nil {
		return
	}
	if c.Ended.IsZero() {
		c.Ended = time.Now()
	}
	ac.stop <- final{ended: c.Ended, cause: cause(c)}
}

// cause is the SIP-based Cause-Code of TS 32.299 (0 normal end).
func cause(c calls.Call) int32 {
	if c.Code == 0 || c.Code < 300 {
		return 0
	}
	return int32(c.Code)
}

func (a *Accounting) send(ac *acct, typ, number uint32) {
	rec := ac.rec
	rec.Type, rec.Number = typ, number
	a.mu.Lock()
	client := *a.Client
	a.mu.Unlock()
	client.DestRealm, client.DestHost = ac.destRealm, ac.destHost
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	kind := map[uint32]string{Start: "start", Interim: "interim", Stop: "stop", Event: "event"}[typ]
	code, err := client.ACR(ctx, &rec)
	result := "ok"
	switch {
	case err != nil:
		result = "error"
		if a.Log != nil {
			a.Log.Warn("Rf accounting not delivered", "record", kind, "call", rec.CallID, "err", err)
		}
	case code != d.ResultSuccess:
		result = "rejected"
		if a.Log != nil {
			a.Log.Warn("Rf accounting refused", "record", kind, "call", rec.CallID, "code", code)
		}
	}
	if a.Done != nil {
		a.Done(kind, result)
	}
}

// Live is the number of calls being accounted.
func (a *Accounting) Live() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.active
}

// legsOf parses a comma list.
func legsOf(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

var _ = legsOf
