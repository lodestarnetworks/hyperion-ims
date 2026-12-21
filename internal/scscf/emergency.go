package scscf

// Emergency calls. For SIP accounts (Home Voice) this S-CSCF takes the
// E-CSCF role (TS 24.229 §5.11, TS 23.167): an INVITE to an emergency
// service URN (urn:service:sos, urn:service:sos.police ...) or to an
// emergency number is routed to the emergency trunks before anything
// else: no application server, no barring, no credit check, call limits do
// not apply, and the caller's number is always presented. Every outcome is
// counted and failures are raised as events, so a broken emergency route
// is seen at once.
//
// Handsets are not offered emergency calls on this network: a 380
// (Alternative Service) sends the phone to another network for them, which
// is how phones on a network without IMS emergency support reach 999.

import (
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/routing"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// emergencyDialled tells whether a Request-URI is an emergency call, and
// the number dialled ("" for an emergency URN).
func (s *SCSCF) emergencyDialled(ruri string) (string, bool) {
	u, err := sip.ParseURI(ruri)
	if err != nil {
		return "", false
	}
	if u.Scheme == "urn" {
		return "", strings.HasPrefix(strings.ToLower(u.Opaque), "service:sos")
	}
	cfg := s.Cfg()
	if !(u.Scheme == "tel" || u.UserIsPhone() || u.IsSIP() && cfg.IsHomeDomain(u.Host)) {
		return "", false
	}
	num := strings.TrimPrefix(u.Number(), "+")
	for _, n := range cfg.Emergency.Numbers {
		if num != "" && num == n {
			return num, true
		}
	}
	return "", false
}

// callerE164 is the served user's number (E.164 digits), from its
// identity or, for an identity that is not a number, its registration's
// tel: identity.
func (s *SCSCF) callerE164(served string) string {
	if u, err := sip.ParseURI(served); err == nil {
		if n := u.GlobalNumber(); n != "" {
			return strings.TrimPrefix(n, "+")
		}
	}
	if rec, ok := s.Reg.Get(served); ok {
		for _, impu := range rec.Implicit {
			if strings.HasPrefix(impu, "tel:+") {
				return strings.TrimPrefix(impu, "tel:+")
			}
		}
	}
	return ""
}

// emergency routes a SIP account's emergency call to the emergency
// trunks, and sends a handset's to another network.
func (s *SCSCF) emergency(r *proxy.Request, dialled string) {
	cfg := s.Cfg()
	served := servedOriginating(r.Out)
	num := s.VerifyAccount(r.In)
	if num == "" {
		s.Emit("call.emergency", "scscf", served, "Emergency call from a handset: told to use another network (380)", nil)
		resp := r.Response(380, "Alternative Service")
		resp.SetBody(core.NoEmergencyType, []byte(core.NoEmergencyBody))
		r.Send(resp)
		return
	}
	r.Out.EmergencyRoute = true
	served = "tel:+" + num
	r.Out.Del(core.HdrAccount)
	r.Out.Del(sip.HdrPServedUser)
	caller := s.callerE164(served)
	s.NoteEmergency(caller)
	leg := s.trackLeg(r, "orig", served, r.Out.RequestURI)
	s.Calls.Update(leg, func(c *calls.Call) { c.Emergency = true })
	what := dialled
	if what == "" {
		what = r.Out.RequestURI
	}
	s.Emit("call.emergency", "scscf", served, "Emergency call to "+what, map[string]any{"caller": "+" + caller})
	s.Log.Warn("emergency call", "caller", "+"+caller, "dialled", what)
	d := routing.Decision{Action: "route", Trunks: cfg.Emergency.Trunks, Number: cfg.Emergency.DialFor(dialled, cfg.IMS.CountryCode), Emergency: true}
	if len(d.Trunks) == 0 {
		// No emergency trunks: routing rules that match emergency calls.
		q := &routing.Request{Direction: "originating", Method: r.In.Method, Number: d.Number, From: served, Emergency: true}
		if r.In.Recv != nil {
			q.Source = r.In.Recv.Src.Addr()
		}
		if rd := s.Routing().Decide(q); rd.Action == "route" && len(rd.Trunks) > 0 {
			d.Trunks, d.Headers = rd.Trunks, rd.Headers
			if rd.Number != "" {
				d.Number = rd.Number
			}
		}
	}
	failed := func(code int, why string) {
		s.M.Emergency.With("failed").Inc()
		s.Emit("call.emergency_failed", "scscf", served, "Emergency call FAILED: "+why, map[string]any{"caller": "+" + caller, "code": code})
		s.Log.Error("emergency call failed", "caller", "+"+caller, "dialled", what, "why", why)
	}
	if len(d.Trunks) == 0 {
		s.M.Emergency.With("no_route").Inc()
		failed(503, "no emergency route is configured (emergency.trunks)")
		r.Reply(503, "Service Unavailable (no emergency route)", nil)
		s.Calls.End(leg, 503, "No emergency route", "network")
		return
	}
	s.toTrunks(r, d, served, leg, 0)
	if code := r.Replied(); code >= 300 {
		failed(code, "no emergency trunk could take the call")
		return
	}
	prev := r.OnDone
	r.OnDone = func(final *sip.Message) {
		if prev != nil {
			prev(final)
		}
		switch {
		case final != nil && final.StatusCode/100 == 2:
			s.M.Emergency.With("answered").Inc()
		case final != nil && final.StatusCode == 487:
			s.M.Emergency.With("cancelled").Inc() // the caller hung up first
		default:
			code, why := 0, "no answer from the emergency trunks"
			if final != nil {
				code, why = final.StatusCode, final.Reason
			}
			failed(code, why)
		}
	}
}
