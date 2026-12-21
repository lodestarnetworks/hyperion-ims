package scscf

import (
	"context"
	"strings"
	"sync"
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
	mu       sync.Mutex
	id       string
	leg      string // call leg key
	number   uint32
	granted  uint32 // seconds granted by the last answer (0: not limited)
	final    bool   // the OCS granted the final units
	served   string
	called   string
	callID   string
	icid     string
	answered time.Time
	reported time.Duration // usage already reported in CCR-U
	interim  *timerwheel.Timer
	done     bool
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
	if s.Calls.Value(leg, "ro") != nil {
		return true // already charged: a fallback route for the same call
	}
	cfg := s.Cfg().SCSCF.Charging
	rs := &roSession{id: s.Ro.NewSessionID(), leg: leg, served: served, called: called, callID: r.In.CallID(), icid: icidOf(r.In)}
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
			s.Calls.End(leg, 503, "Charging unavailable", "ocs")
			return false
		}
		return true // continue uncharged
	case creditCutOff(ans):
		s.DiameterDone("Ro", "CCR-I", start, "no_credit")
		s.M.Ro.With("initial", "no_credit").Inc()
		s.Emit("ro.nocredit", "scscf", served, "Call refused: no credit for "+called, nil)
		r.Reply(402, "Payment Required", nil)
		s.Calls.End(leg, 402, "No credit", "ocs")
		return false
	case !ans.Success():
		s.DiameterDone("Ro", "CCR-I", start, "rejected")
		s.M.Ro.With("initial", "rejected").Inc()
		r.Reply(403, "Forbidden (charging refused)", nil)
		s.Calls.End(leg, 403, "Charging refused", "ocs")
		return false
	}
	s.DiameterDone("Ro", "CCR-I", start, "2001")
	s.M.Ro.With("initial", "ok").Inc()
	rs.number = 1
	rs.granted, rs.final = ans.GrantedSeconds, ans.FinalUnit
	s.Calls.Update(leg, func(c *calls.Call) {
		c.Charged = true
		c.Data["ro"] = rs
	})
	s.Calls.OnCleanup(leg, func(c *calls.Call) { s.chargeStop(rs, c) })
	return true
}

// chargeAnswered starts interim reporting.
func (s *SCSCF) chargeAnswered(leg string) {
	rs, _ := s.Calls.Value(leg, "ro").(*roSession)
	if rs == nil {
		return
	}
	rs.mu.Lock()
	if rs.answered.IsZero() {
		rs.answered = time.Now()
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
	granted := time.Duration(rs.granted) * time.Second
	if rs.final && granted > 0 {
		rs.interim = timerwheel.Default.AfterFunc(granted, func() { go s.creditExhausted(rs) })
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
	rs.interim = timerwheel.Default.AfterFunc(every, func() { go s.chargeUpdate(rs) })
}

// creditExhausted cuts a call off when its credit has run out.
func (s *SCSCF) creditExhausted(rs *roSession) {
	rs.mu.Lock()
	done := rs.done
	rs.mu.Unlock()
	if done {
		return
	}
	s.Emit("ro.exhausted", "scscf", rs.served, "Call to "+rs.called+" cut off: credit exhausted", nil)
	if _, _, ok := s.EndCall(rs.leg, core.Release{Reason: `SIP;cause=402;text="Credit exhausted"`, Text: "Credit exhausted", By: "ocs"}, 0); !ok {
		s.Log.Warn("could not cut off a call without credit", "call", rs.leg)
	}
}

func (s *SCSCF) chargeUpdate(rs *roSession) {
	rs.mu.Lock()
	if rs.done {
		rs.mu.Unlock()
		return
	}
	used := (time.Since(rs.answered) - rs.reported).Truncate(time.Second)
	rs.reported += used // the part of a second left over is reported next time
	num := rs.number
	rs.number++
	rs.mu.Unlock()
	cfg := s.Cfg().SCSCF.Charging
	ctx, cancel := s.Ctx(context.Background())
	defer cancel()
	start := time.Now()
	ans, err := s.Ro.CCR(ctx, &ro.Request{SessionID: rs.id, Type: ro.Update, Number: num, Subscriber: rs.served, Role: ro.RoleOriginating,
		CallID: rs.callID, Calling: rs.served, Called: rs.called, ICID: rs.icid, RequestSeconds: uint32(cfg.Interim.Duration.Seconds()),
		UsedSeconds: uint32(used.Seconds()), ServiceID: cfg.ServiceID, RatingGroup: cfg.RatingGroup})
	result := "ok"
	switch {
	case err != nil:
		result = "error"
	case creditCutOff(ans):
		result = "exhausted"
	case !ans.Success():
		result = "rejected"
	}
	s.DiameterDone("Ro", "CCR-U", start, result)
	s.M.Ro.With("update", result).Inc()
	if result == "exhausted" || result == "rejected" && cfg.FailPolicy == "reject" {
		s.creditExhausted(rs)
		return
	}
	rs.mu.Lock()
	if result == "ok" {
		rs.granted, rs.final = ans.GrantedSeconds, ans.FinalUnit
	} else {
		rs.granted, rs.final = 0, false // keep reporting at the interim interval
	}
	if !rs.done {
		s.scheduleInterim(rs)
	}
	rs.mu.Unlock()
}

// chargeStop sends CCR-T with the final usage (runs once from cleanup).
func (s *SCSCF) chargeStop(rs *roSession, c *calls.Call) {
	rs.mu.Lock()
	if rs.done {
		rs.mu.Unlock()
		return
	}
	rs.done = true
	rs.interim.Stop()
	used := time.Duration(0)
	if !rs.answered.IsZero() {
		used = time.Since(rs.answered) - rs.reported
	}
	num := rs.number
	rs.mu.Unlock()
	ctx, cancel := s.Ctx(context.Background())
	defer cancel()
	start := time.Now()
	cause := int32(0)
	if c != nil && c.Code >= 300 {
		cause = int32(c.Code)
	}
	cfg := s.Cfg().SCSCF.Charging
	_, err := s.Ro.CCR(ctx, &ro.Request{SessionID: rs.id, Type: ro.Termination, Number: num, Subscriber: rs.served, Role: ro.RoleOriginating,
		CallID: rs.callID, Calling: rs.served, Called: rs.called, ICID: rs.icid, UsedSeconds: uint32(used.Seconds()), Cause: cause,
		ServiceID: cfg.ServiceID, RatingGroup: cfg.RatingGroup})
	result := "ok"
	if err != nil {
		result = "error"
	}
	s.DiameterDone("Ro", "CCR-T", start, result)
	s.M.Ro.With("termination", result).Inc()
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
