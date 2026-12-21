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

	mu       sync.Mutex
	sessions map[string]*acct
}

type acct struct {
	rec                 Record
	destRealm, destHost string
	stop                chan final
}

type final struct {
	ended time.Time
	cause int32
}

// SetNode updates the connection used by subsequent accounting requests.
func (a *Accounting) SetNode(n *d.Node) {
	a.mu.Lock()
	a.Client.Node = n
	a.mu.Unlock()
}

func (a *Accounting) wanted(c calls.Call) (Settings, bool) {
	if c.Function != "scscf" {
		return Settings{}, false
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
	s, ok := a.wanted(c)
	if !ok {
		return
	}
	role := uint32(0)
	if c.Leg == "term" {
		role = 1
	}
	a.mu.Lock()
	if a.sessions[c.Key] != nil {
		a.mu.Unlock()
		return
	}
	ac := &acct{rec: Record{SessionID: a.Client.Node.NewSessionID(), Role: role, CallID: c.CallID, Calling: c.Caller,
		Called: c.Callee, ICID: c.ICID, Created: c.Created, Answered: c.Answered, Interim: uint32(s.Interim.Seconds())},
		destRealm: s.DestRealm, destHost: s.DestHost, stop: make(chan final, 1)}
	if a.sessions == nil {
		a.sessions = map[string]*acct{}
	}
	a.sessions[c.Key] = ac
	a.mu.Unlock()
	go a.report(ac, s.Interim)
}

// One writer per accounting session keeps START, INTERIM and STOP in order.
// The SIP goroutines never wait on the CDF, even for an immediate hangup.
func (a *Accounting) report(ac *acct, every time.Duration) {
	a.send(ac, Start)
	var tick <-chan time.Time
	if every > 0 {
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		tick = ticker.C
	}
	for {
		select {
		case end := <-ac.stop:
			ac.rec.Ended, ac.rec.Cause = end.ended, end.cause
			a.send(ac, Stop)
			return
		case <-tick:
			if len(ac.stop) == 0 {
				a.send(ac, Interim)
			}
		}
	}
}

// Ended sends STOP for a leg that was answered.
func (a *Accounting) Ended(c calls.Call) {
	a.mu.Lock()
	ac := a.sessions[c.Key]
	delete(a.sessions, c.Key)
	a.mu.Unlock()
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

func (a *Accounting) send(ac *acct, typ uint32) {
	rec := ac.rec
	rec.Type = typ
	ac.rec.Number++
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
	return len(a.sessions)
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
