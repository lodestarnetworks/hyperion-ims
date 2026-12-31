package scscf

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ro"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/timerwheel"
)

// roSession is the online charging state of one call leg.
type roSession struct {
	// sending is held while an update is on its way, so that the requests of
	// the session go out one after the other. It is taken before mu.
	sending sync.Mutex

	mu        sync.Mutex
	revision  uint64 // local only, invalidates work issued before a takeover
	id        string
	leg       string  // call leg key
	by        *legUse // whose call it was begun for, on this node
	number    uint32
	granted   uint32    // seconds granted by the last answer (0: not limited)
	grantedAt time.Time // when: the grant is used from here
	final     bool      // the OCS granted the final units
	served    string
	called    string
	callID    string
	icid      string
	answered  time.Time
	reported  time.Duration // usage the OCS has answered for
	// open is an update that was not answered. The OCS may have taken it or
	// not, so it is sent once more as it was, marked as a repeat, before any
	// other: its usage counts once either way.
	open      *usageReport
	notBefore time.Time // a session taken over does nothing by itself until then
	interim   *timerwheel.Timer
	done      atomic.Bool // also set under the table lock on transfer
}

// usageReport is a report of used time in an update.
type usageReport struct {
	Number uint32 `json:"number"`
	Used   uint32 `json:"used"` // seconds
}

// chargeable decides whether an originating INVITE is charged: a routing
// rule's own setting wins, otherwise calls leaving the network are charged
// with scope "offnet" and every call with scope "all".
func (s *SCSCF) chargeable(r *proxy.Request, offnet bool, rule *bool) bool {
	ch := s.Cfg().SCSCF.Charging
	if !ch.Enabled || r.In.Method != sip.MethodInvite {
		return false
	}
	if rule != nil {
		return *rule
	}
	return offnet || ch.Scope == "all"
}

// creditCutOff reports whether an answer means the service must stop
// (RFC 4006: no credit left, or the user may not use the service).
func creditCutOff(a *ro.Answer) bool {
	return a.Code == ro.CreditLimitReached || a.Code == ro.EndUserServiceDenied || a.FinalUnit && a.GrantedSeconds == 0
}

func icidOf(m *sip.Message) string {
	v, _ := sip.ParamValue(";"+m.Get(sip.HdrPChargingVector), "icid-value")
	return v
}

// chargeStart sends CCR-I. It returns false (and replies) when the call
// must not proceed: no credit, or the OCS is unreachable with a reject
// policy.
func (s *SCSCF) chargeStart(r *proxy.Request, leg, served, called string) bool {
	use := useOf(r, leg)
	if s.charged(use) {
		return true
	}
	// Capture the owner before the round trip. A cancelled call can be
	// replaced with the very same SIP and table identifiers meanwhile.
	var owner *calls.Call
	if use != nil {
		owner = use.owner
	} else {
		owner, _ = s.Calls.Get(leg)
	}
	cfg := s.Cfg().SCSCF.Charging
	rs := &roSession{id: s.Ro.NewSessionID(), leg: leg, by: use, served: served, called: called, callID: r.In.CallID(), icid: icidOf(r.In)}
	ctx, cancel := s.Ctx(r.Ctx)
	defer cancel()
	start := time.Now()
	ans, err := s.Ro.CCR(ctx, &ro.Request{SessionID: rs.id, Type: ro.Initial, Number: 0, Subscriber: served, Role: ro.RoleOriginating,
		CallID: rs.callID, Calling: served, Called: called, ICID: rs.icid, Method: r.In.Method,
		RequestSeconds: uint32(cfg.Interim.Duration.Seconds()), ServiceID: cfg.ServiceID, RatingGroup: cfg.RatingGroup})
	switch {
	case err != nil:
		s.DiameterDone("Ro", "CCR-I", start, "error")
		s.M.Ro.With("initial", "error").Inc()
		if cfg.FailPolicy == "reject" {
			r.Reply(503, "Service Unavailable (charging unavailable)", nil)
			s.endLeg(r, leg, 503, "Charging unavailable", "ocs")
			return false
		}
		return true // continue uncharged
	case creditCutOff(ans):
		s.DiameterDone("Ro", "CCR-I", start, "no_credit")
		s.M.Ro.With("initial", "no_credit").Inc()
		s.Emit("ro.nocredit", "scscf", served, "Call refused: no credit for "+called, nil)
		r.Reply(402, "Payment Required", nil)
		s.endLeg(r, leg, 402, "No credit", "ocs")
		return false
	case !ans.Success():
		s.DiameterDone("Ro", "CCR-I", start, "rejected")
		s.M.Ro.With("initial", "rejected").Inc()
		r.Reply(403, "Forbidden (charging refused)", nil)
		s.endLeg(r, leg, 403, "Charging refused", "ocs")
		return false
	}
	s.DiameterDone("Ro", "CCR-I", start, "2001")
	s.M.Ro.With("initial", "ok").Inc()
	rs.number = 1
	rs.granted, rs.final = ans.GrantedSeconds, ans.FinalUnit
	allow := func(c *calls.Call) bool {
		if c.Guest != "" || c.Data["ro"] != nil {
			return false
		}
		return use == nil || !use.joined || c.Data[dataUse] == any(use) && c.Data[dataLeft] == nil
	}
	if !s.Calls.AttachResourceIf(leg, owner, allow, func(c *calls.Call) {
		c.Charged = true
		c.Data["ro"] = rs
	}, func(c *calls.Call) { s.chargeStop(rs, c) }) {
		s.chargeStop(rs, nil) // return just this unused grant
	}
	return true
}

// charged reports whether a request's call is charged already: it takes a fallback
// route, has been forwarded, or is one of several that an application server has
// made of a call that is charged.
func (s *SCSCF) charged(u *legUse) bool {
	for x := u; x != nil; x = x.from {
		if rs, _ := s.Calls.Value(x.key, "ro").(*roSession); rs != nil && u.through(rs.by) {
			return true
		}
	}
	return false
}

// chargeAnswered starts interim reporting, unless the leg is charged for a request
// that the answer did not come through.
func (s *SCSCF) chargeAnswered(r *proxy.Request, leg string) {
	rs, _ := s.Calls.Value(leg, "ro").(*roSession)
	if rs == nil || !useOf(r, leg).through(rs.by) {
		return
	}
	rs.mu.Lock()
	if !rs.done.Load() && rs.answered.IsZero() {
		rs.answered = time.Now()
		rs.grantedAt = rs.answered
		s.scheduleInterim(rs)
	}
	rs.mu.Unlock()
}

// reauthLead is how long before granted time runs out more is requested.
const reauthLead = 5 * time.Second

// scheduleInterim arms the next step of an answered call's charging (the
// caller holds rs.mu): a CCR-U at the interim interval or shortly before the
// granted time runs out, whichever comes first, or the end of the call when
// the OCS granted the final units.
func (s *SCSCF) scheduleInterim(rs *roSession) {
	revision := rs.revision
	in := func(d time.Duration) time.Duration {
		at := rs.grantedAt.Add(d)
		if at.Before(rs.notBefore) {
			at = rs.notBefore
		}
		return max(time.Until(at), 0)
	}
	granted := time.Duration(rs.granted) * time.Second
	if rs.final && granted > 0 && rs.open == nil {
		rs.interim = timerwheel.Default.AfterFunc(in(granted), func() { go s.creditExhausted(rs, revision) })
		return
	}
	every := s.Cfg().SCSCF.Charging.Interim.Duration
	if granted > 0 {
		before := granted - reauthLead
		if granted <= 2*reauthLead {
			before = granted / 2
		}
		if every <= 0 || before < every {
			every = before
		}
	}
	if every <= 0 {
		return
	}
	rs.interim = timerwheel.Default.AfterFunc(in(every), func() { go s.chargeUpdateAt(rs, revision) })
}

// chargeRetry is how long a charged leg's next step waits while this node is
// not the one to take it.
const chargeRetry = 5 * time.Second

// chargesHere reports whether this node is to charge a leg by itself now: not
// one that has ended or that another node owns, and not while MayCharge says
// that another node may be doing so. In that case step is tried again later.
func (s *SCSCF) chargesHere(rs *roSession, revision uint64, step func(*roSession, uint64)) bool {
	rs.mu.Lock()
	stale := rs.done.Load() || rs.revision != revision
	rs.mu.Unlock()
	if stale {
		return false
	}
	c, live := s.Calls.Snapshot(rs.leg)
	if !live || c.Guest != "" || s.Calls.Value(rs.leg, "ro") != any(rs) {
		return false
	}
	if s.MayCharge == nil || s.MayCharge(c.Adopted && !c.Bequeathed) {
		return true
	}
	rs.mu.Lock()
	if !rs.done.Load() && revision == rs.revision {
		rs.interim = timerwheel.Default.AfterFunc(chargeRetry, func() { go step(rs, revision) })
	}
	rs.mu.Unlock()
	return false
}

// creditExhausted cuts a call off when its credit has run out.
func (s *SCSCF) creditExhausted(rs *roSession, revision uint64) {
	if !s.chargesHere(rs, revision, s.creditExhausted) {
		return
	}
	// Claim only the dialog still carrying this session. A replacement
	// installed during a slow majority check must not receive either BYE.
	rs.mu.Lock()
	if rs.done.Load() || revision != rs.revision {
		rs.mu.Unlock()
		return
	}
	var owner *calls.Call
	var dialog *proxy.Dialog
	var emergency bool
	s.Calls.Update(rs.leg, func(c *calls.Call) {
		if c.Guest != "" || c.Data["ro"] != any(rs) {
			return
		}
		owner, emergency = c, c.Emergency
		if d, _ := c.Data["dialog"].(*proxy.Dialog); d != nil && d.Claim() {
			dialog = d
		}
	})
	rs.mu.Unlock()
	if owner == nil {
		return
	}
	if dialog == nil {
		s.Log.Warn("could not cut off a call without credit", "call", rs.leg)
		return
	}
	dialog.SkipRoutes(s.stoppedTAS)
	if !emergency {
		dialog.ThroughHolder(s.away)
	}
	if _, _, ended := s.EndClaimedCall(s.Node, rs.leg, owner, dialog, core.Release{Reason: `SIP;cause=402;text="Credit exhausted"`, Text: "Credit exhausted", By: "ocs"}, 0); ended {
		s.Emit("ro.exhausted", "scscf", rs.served, "Call to "+rs.called+" cut off: credit exhausted", nil)
	}
}

// chargeUpdate reports what a call has used and asks for more.
func (s *SCSCF) chargeUpdate(rs *roSession) {
	rs.mu.Lock()
	revision := rs.revision
	rs.mu.Unlock()
	s.chargeUpdateAt(rs, revision)
}

func (s *SCSCF) chargeUpdateAt(rs *roSession, revision uint64) {
	if !s.chargesHere(rs, revision, s.chargeUpdateAt) {
		return
	}
	rs.sending.Lock()
	result := s.reportUsage(rs, revision)
	rs.sending.Unlock()
	if result == "exhausted" || result == "rejected" && s.Cfg().SCSCF.Charging.FailPolicy == "reject" {
		s.creditExhausted(rs, revision)
		return
	}
	rs.mu.Lock()
	if !rs.done.Load() && rs.revision == revision && result != "" {
		s.scheduleInterim(rs)
	}
	rs.mu.Unlock()
}

// reportUsage sends a CCR-U: the one the OCS has not answered, or one with the
// time used since the last. The other nodes are told of it before it goes out
// and once it is answered, so that one that takes the call over neither leaves
// a report out nor makes one twice. The caller holds rs.sending. The result is
// empty if the session ended or another owner's report superseded it.
func (s *SCSCF) reportUsage(rs *roSession, revision uint64) (result string) {
	rs.mu.Lock()
	if rs.done.Load() || rs.revision != revision {
		rs.mu.Unlock()
		return ""
	}
	u, repeat := rs.open, rs.open != nil
	if !repeat {
		// The part of a second left over is reported next time.
		u = &usageReport{Number: rs.number, Used: uint32(max(time.Since(rs.answered)-rs.reported, 0) / time.Second)}
		rs.number++
		rs.open = u
	}
	rs.mu.Unlock()
	if s.shareCredit(rs.leg) {
		time.Sleep(shareLead)
	}
	// Reclaim may run during replication or during the network exchange.
	// Never hold the state lock while waiting for either one.
	rs.mu.Lock()
	current := !rs.done.Load() && rs.revision == revision && rs.open == u
	rs.mu.Unlock()
	if !current {
		return ""
	}
	ans, result := s.creditRequest(rs, ro.Update, u.Number, u.Used, 0, repeat)
	rs.mu.Lock()
	if rs.done.Load() || rs.revision != revision || rs.open != u {
		rs.mu.Unlock()
		return ""
	}
	rs.grantedAt = time.Now()
	rs.granted, rs.final = 0, false // without a grant, report again at the interim interval
	if result != "error" {
		rs.open = nil
		rs.reported += time.Duration(u.Used) * time.Second
	}
	if result == "ok" {
		rs.granted, rs.final = ans.GrantedSeconds, ans.FinalUnit
	}
	rs.mu.Unlock()
	s.shareCredit(rs.leg)
	return result
}

// creditRequest sends an update or a termination of a credit session and says
// how it went.
func (s *SCSCF) creditRequest(rs *roSession, typ, number, used uint32, cause int32, repeat bool) (*ro.Answer, string) {
	cfg := s.Cfg().SCSCF.Charging
	ctx, cancel := s.Ctx(context.Background())
	defer cancel()
	req := &ro.Request{SessionID: rs.id, Type: typ, Number: number, Subscriber: rs.served, Role: ro.RoleOriginating,
		CallID: rs.callID, Calling: rs.served, Called: rs.called, ICID: rs.icid, UsedSeconds: used, Cause: cause, Repeat: repeat,
		ServiceID: cfg.ServiceID, RatingGroup: cfg.RatingGroup}
	name, kind := "CCR-T", "termination"
	if typ == ro.Update {
		name, kind = "CCR-U", "update"
		req.RequestSeconds = uint32(cfg.Interim.Duration.Seconds())
	}
	start := time.Now()
	ans, err := s.Ro.CCR(ctx, req)
	result := "ok"
	switch {
	case err != nil:
		result = "error"
	case typ == ro.Termination:
		// A transport reply alone does not establish that the charging
		// server accepted usage. Keep this separate from update decisions.
		switch finalUsage(ans) {
		case "acknowledged":
		case "rejected":
			result = "rejected"
		default:
			result = "error"
		}
	case typ != ro.Update:
	case creditCutOff(ans):
		result = "exhausted"
	case !ans.Success():
		result = "rejected"
	}
	s.DiameterDone("Ro", name, start, result)
	s.M.Ro.With(kind, result).Inc()
	return ans, result
}

// finalUsage records only what the charging server actually answered.
func finalUsage(ans *ro.Answer) string {
	switch {
	case ans == nil:
		return "unanswered"
	case ans.FinalCode == 2001:
		return "acknowledged"
	case ans.FinalCode >= 3000 && ans.FinalCode < 6000:
		return "rejected"
	default:
		return "unknown"
	}
}

// chargeStop sends CCR-T with the final usage (runs once from cleanup).
func (s *SCSCF) chargeStop(rs *roSession, c *calls.Call) {
	rs.mu.Lock()
	done := rs.done.Load()
	rs.interim.Stop()
	rs.mu.Unlock()
	if done {
		return
	}
	rs.sending.Lock() // an update on its way is answered first
	defer rs.sending.Unlock()
	rs.mu.Lock()
	open, revision := rs.open != nil, rs.revision
	rs.mu.Unlock()
	if open {
		s.reportUsage(rs, revision)
	}
	rs.mu.Lock()
	if rs.done.Load() {
		rs.mu.Unlock()
		return
	}
	rs.done.Store(true)
	rs.interim.Stop()
	ended := time.Now()
	if c != nil && !c.Ended.IsZero() {
		ended = c.Ended // it may have ended at another node, a while ago
	}
	used := time.Duration(0)
	if !rs.answered.IsZero() {
		used = max(ended.Sub(rs.answered)-rs.reported, 0)
	}
	if rs.open != nil {
		// Still not answered: it is not reported again under another
		// number, as the OCS would charge for it twice if it had it.
		used = max(used-time.Duration(rs.open.Used)*time.Second, 0)
	}
	num := rs.number
	outstanding := rs.open != nil
	rs.mu.Unlock()
	cause := int32(0)
	if c != nil && c.Code >= 300 {
		cause = int32(c.Code)
	}
	ans, _ := s.creditRequest(rs, ro.Termination, num, uint32(used/time.Second), cause, false)
	// Only the exact session still attached at cleanup can annotate the
	// record. A superseded fork, detached leg or late cleanup has no
	// permission to fill gaps in a different session's history.
	if c != nil && c.Charged && !c.Ended.IsZero() && c.Key == rs.leg && c.CallID == rs.callID && c.Data["ro"] == rs {
		c.RoFinal = finalUsage(ans)
		c.RoOutstanding = outstanding
	}
}

// calledParty formats the charged destination.
func calledParty(number string) string {
	if number == "" || strings.HasPrefix(number, "+") {
		return number
	}
	return "+" + number
}

// chargeMessage debits one message (Ro event charging, RFC 4006 direct
// debiting) before a subscriber's MESSAGE goes on. It returns false, having
// replied, when the message must not be sent.
func (s *SCSCF) chargeMessage(r *proxy.Request, served string) bool {
	ch := s.Cfg().SCSCF.Charging
	if !ch.Enabled || !ch.Messages || r.In.Method != sip.MethodMessage || isSMS(r.In) {
		// SMS over IP (and the handset's reports on messages delivered to
		// it) is charged where the message is handled: the SMS server.
		return true
	}
	ctx, cancel := s.Ctx(r.Ctx)
	defer cancel()
	start := time.Now()
	ans, err := s.Ro.CCR(ctx, &ro.Request{SessionID: s.Ro.NewSessionID(), Type: ro.Event, Subscriber: served, Role: ro.RoleOriginating,
		CallID: r.In.CallID(), Calling: served, Called: r.Out.RequestURI, ICID: icidOf(r.In), Method: sip.MethodMessage, Units: 1,
		ServiceID: ch.ServiceID, RatingGroup: ch.RatingGroup})
	switch {
	case err != nil:
		s.DiameterDone("Ro", "CCR-E", start, "error")
		s.M.Ro.With("event", "error").Inc()
		if ch.FailPolicy == "reject" {
			r.Reply(503, "Service Unavailable (charging unavailable)", nil)
			return false
		}
		return true
	case creditCutOff(ans):
		s.DiameterDone("Ro", "CCR-E", start, "no_credit")
		s.M.Ro.With("event", "no_credit").Inc()
		s.Emit("ro.nocredit", "scscf", served, "Message refused: no credit", nil)
		r.Reply(402, "Payment Required", nil)
		return false
	case !ans.Success():
		s.DiameterDone("Ro", "CCR-E", start, "rejected")
		s.M.Ro.With("event", "rejected").Inc()
		r.Reply(403, "Forbidden (charging refused)", nil)
		return false
	}
	s.DiameterDone("Ro", "CCR-E", start, "2001")
	s.M.Ro.With("event", "ok").Inc()
	return true
}
