package scscf

import (
	"encoding/json"
	"net/netip"
	"slices"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/routing"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// Requests to a carrier that leave from another core.
//
// A trunk's listener can be on a floating address: the carrier knows one
// address, and another core takes it over when the one that holds it fails.
// Only the holder can send from it, and its relay has the audio. The others get
// calls to the carrier all the same, as the pool spreads them over the cores.
// They serve the caller and charge the call, and hand the way out to the core
// that holds the address (toExit) with what they have decided. That core places
// the call (exitCall, toTrunk) as a leg of its own, legExit. Later requests of
// the call name both cores' entries, and each core deals with its own leg.
//
// Emergency calls are not handed over: their routing is as it was.

// legExit is the leg of a call to a carrier at the core that places it for
// another one, and the parameter that marks its Record-Route.
const legExit = "exit"

// outward reports whether a leg's entry on a route faces a carrier that this
// node called.
func outward(leg string) bool { return legKind(leg) == "trunk" || legKind(leg) == legExit }

// exitOrder is what one core tells the other.
type exitOrder struct {
	Trunk         string            `json:"trunk"`
	Voicemail     bool              `json:"voicemail,omitempty"` // to the voicemail platform behind the trunk
	Number        string            `json:"number,omitempty"`
	RoutingNumber string            `json:"rn,omitempty"`
	NPDI          bool              `json:"npdi,omitempty"`
	Record        bool              `json:"record,omitempty"`
	Headers       []config.HeaderOp `json:"headers,omitempty"`
	Served        string            `json:"served,omitempty"`
	RequireRelay  bool              `json:"relay,omitempty"`
}

// away reports whether another node holds the address of a listener of this
// one.
func (s *SCSCF) away(l *transport.Listener) bool {
	return l != nil && s.Node.E.TM != nil && s.Node.E.TM.IsAway(l.LocalAddr().Addr())
}

// PlacesFor reports whether the calls to a trunk all leave from this core: the
// trunk's listener is on a floating address, and that is here.
func (s *SCSCF) PlacesFor(trunk string) bool {
	t := s.Cfg().Trunk(trunk)
	if t == nil || s.Floating == nil {
		return false
	}
	l := s.trunkListener(t)
	return l != nil && s.Floating(l.LocalAddr().Addr()) && !s.away(l)
}

// HoldPlace has a call that another core has placed count at its trunk, until
// release is called.
func (s *SCSCF) HoldPlace(trunk string) (release func()) {
	st := s.Routing().Trunk(trunk)
	if st == nil {
		return nil
	}
	st.Active.Add(1)
	return sync.OnceFunc(func() { st.Active.Add(-1) })
}

// unheard reports whether a call through a trunk would be answered and silent: it
// is to have the relay, whose address another core holds. The parties would send
// their audio to that core, which knows nothing of the call.
func (s *SCSCF) unheard(r *proxy.Request, t *config.Trunk) bool {
	if !t.AnchorMedia || r.In.Method != sip.MethodInvite || s.Node.E.TM == nil {
		return false
	}
	relay, ok := s.Anchor(s.Cfg().SCSCF.Media).(*media.Relay)
	return ok && relay != nil && (s.Node.E.TM.IsAway(relay.BindAddress("core")) || s.Node.E.TM.IsAway(relay.BindAddress("external")))
}

// notHere is what a core says of a call to a carrier that is handed to it when it no
// longer has the trunk's address.
const notHere = "Service Unavailable (the trunk is not at this core)"

const (
	// holderWait is how long a call waits at most while its trunk's address is on
	// the way from one core to the next. As a rule that takes some milliseconds.
	holderWait = 2 * time.Second
	// maxPlaced is how often a call is sent out in all before it is not placed again.
	maxPlaced = 10
)

// parting reports whether this core is about to give the address of a listener up,
// and places no new calls from there any more.
func (s *SCSCF) parting(r *proxy.Request, l *transport.Listener) bool {
	return r.In.Method == sip.MethodInvite && l != nil && s.Node.E.TL != nil && !s.away(l) && !s.Node.E.TL.TakesCalls(l.LocalAddr().Addr())
}

// between reports whether a trunk's address is on its way from one core to the next.
func (s *SCSCF) between(r *proxy.Request, t *config.Trunk) bool {
	l := s.trunkListener(t)
	return s.Held != nil && l != nil && (s.away(l) && !s.Held(l.LocalAddr().Addr()) || s.parting(r, l))
}

// awaitHolder has a call or a text wait while the address of one of its trunks is
// between two cores, and no other trunk takes it. The core that had the address has
// gone, or is about to give it up, and the next has it in a moment. An emergency
// call does not wait.
func (s *SCSCF) awaitHolder(r *proxy.Request, d routing.Decision, required bool) {
	if d.Emergency {
		return
	}
	cfg := s.Cfg()
	for until := time.Now().Add(holderWait); r.MayFork() && time.Now().Before(until); time.Sleep(5 * time.Millisecond) {
		wait := false
		for _, id := range d.Trunks {
			t := cfg.Trunk(id)
			if s.takesCall(r, d, t, required) {
				return
			}
			wait = wait || t != nil && t.Enabled && s.between(r, t)
		}
		if !wait {
			return
		}
	}
}

// missed reports whether a call has not reached the carrier, as the trunk's address
// was just then on its way to another core.
func (s *SCSCF) missed(r *proxy.Request, t *config.Trunk) bool {
	tried := r.Branches()
	if len(tried) == 0 || len(tried) >= maxPlaced {
		return false
	}
	last := tried[len(tried)-1]
	switch {
	case last.Final == nil:
		return false
	case !last.Local:
		return last.Final.StatusCode == 503 && last.Final.Reason == notHere
	case last.Unsent, last.Final.StatusCode == 503:
		l := s.trunkListener(t)
		return l != nil && (s.away(l) || s.parting(r, l))
	default: // the core it was handed to has stopped, and no phone rings yet
		return s.Node.E.TL.IsGone(last.Target.Addr) && !(last.CT != nil && last.CT.Rang())
	}
}

// placeAgain places a call that has missed its trunk's address by way of the core
// that has it next. It goes on to the next trunk if none does.
func (s *SCSCF) placeAgain(r *proxy.Request, t *config.Trunk, d routing.Decision, served, leg string, required bool, failover func() bool) bool {
	time.Sleep(5 * time.Millisecond) // the other core's word may be behind its answer
	s.awaitHolder(r, routing.Decision{Trunks: []string{t.ID}}, required)
	return !s.between(r, t) && s.toTrunk(r, t, d, served, leg, required, failover) || r.Replied() != 0 || failover()
}

// StaysFor says what keeps a trunk's address at this core while it is drained, or
// "" when another core can go on with all that is there. This one still takes
// emergency calls, and they are not handed to the core that has the address. The
// emergency service's call back has to come to the core that placed the call.
func (s *SCSCF) StaysFor(ip netip.Addr) string {
	cfg := s.Cfg()
	relay, _ := s.Anchor(cfg.SCSCF.Media).(*media.Relay)
	audio := relay != nil && relay.BindAddress("core").Unmap() == ip && relay.BindAddress("external").Unmap() == ip
	at := func(t *config.Trunk) bool {
		l := s.trunkListener(t)
		return l != nil && l.LocalAddr().Addr().Unmap() == ip
	}
	used := false
	for i := range cfg.Routing.Trunks {
		if t := &cfg.Routing.Trunks[i]; t.Enabled {
			if used = used || at(t); t.AnchorMedia && at(t) != audio {
				return "a trunk has its listener or its audio at another address"
			}
		}
	}
	if !used {
		return "it is not for carriers"
	}
	sos := cfg.Emergency.Trunks
	if len(sos) == 0 { // as in emergency
		for _, n := range append([]string{""}, cfg.Emergency.Numbers...) {
			sos = append(sos, s.Routing().EmergencyTrunks(cfg.Emergency.DialFor(n, cfg.IMS.CountryCode))...)
		}
	}
	if s.EmergencyCallbacks() || slices.ContainsFunc(sos, func(id string) bool {
		t := cfg.Trunk(id)
		return t != nil && t.Enabled && (s.trunkListener(t) == nil || at(t))
	}) {
		return "emergency calls need it"
	}
	return ""
}

// exitHop returns where requests to a trunk are handed on, or "" when this core
// sends them itself: it can use the trunk's listener, or no core is known that
// holds the listener's address and takes such requests.
func (s *SCSCF) exitHop(t *config.Trunk) string {
	l := s.trunkListener(t)
	if !s.away(l) || s.ExitsAt == nil || !s.ExitsAt(l.LocalAddr()) {
		return ""
	}
	return l.URI("", true)
}

// toExit hands a request to a trunk to the core at hop. failover runs when that
// core cannot place it, as when the trunk fails. That core has the audio. What an
// earlier trunk of the rule has left in the relay here goes: it would never get a
// packet, and the relay's watchdog would end the call.
func (s *SCSCF) toExit(r *proxy.Request, t *config.Trunk, d routing.Decision, served, leg, hop string, required bool, failover func() bool) bool {
	target := s.exitTarget(r, hop, s.exitMark(r, leg), exitOrder{Trunk: t.ID, Number: d.Number, RoutingNumber: d.RoutingNumber, NPDI: d.NPDI,
		Record: d.Record, Headers: d.Headers, Served: served, RequireRelay: required})
	mark := &target
	target.Data = mark
	if ov := s.Node.E.Overload.Load(); ov != nil && ov.Holding(r, target) {
		// That core asked for fewer requests, as a carrier may (toTrunk).
		s.Emit("trunk.overload", "scscf", t.ID, "The core with the address of trunk "+t.Name+" asked for fewer calls; trying the next trunk", nil)
		return false
	}
	if r.In.Method == sip.MethodInvite { // a text can have the Call-ID of a call
		s.ReleaseMedia(leg)
	}
	if !s.forwardTrunk(r, target, leg, d, t, required) {
		return false
	}
	s.Calls.Update(leg, func(c *calls.Call) { c.Trunk = t.ID })
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if b.Data == mark && !b.Local && retryEligible(r, d, leg) {
			s.noteTrunkPause(t, resp)
		}
		return prev == nil || prev(b, resp)
	}
	r.OnFailure = func(best *sip.Message) bool {
		if s.missed(r, t) {
			return s.placeAgain(r, t, d, served, leg, required, failover)
		}
		return trunkFailed(best.StatusCode) && failover()
	}
	return true
}

// exitTarget is the way to the core that sends a request to a carrier for this
// one, with the order it is to carry out. rr marks this core's Record-Route.
func (s *SCSCF) exitTarget(r *proxy.Request, hop, rr string, o exitOrder) proxy.Target {
	order, _ := json.Marshal(o)
	token := s.SignExit(order, r.In)
	return proxy.Target{NextHop: hop, ToHolder: true, RecordRoute: true, RRParams: rr, Modify: func(m *sip.Message) {
		m.Del(sip.HdrRoute)
		m.Set(core.HdrExit, token)
	}}
}

// exitMark is what this core's Record-Route says of a leg that goes on to
// another core.
func (s *SCSCF) exitMark(r *proxy.Request, leg string) string {
	if legName(leg) != "inbound" {
		return ";" + legName(leg) + legParam(leg, legIDParam)
	}
	if in := s.inboundTrunk(r); in != nil && r.IngressRRParams == "" {
		return ";ingress=" + in.ID + legParam(leg, ingressIDParam)
	}
	return "" // Forward adds the ingress mark
}

// exitCall sends a request to a carrier that another core has handed to this
// one, and reports false for any other request.
func (s *SCSCF) exitCall(r *proxy.Request) bool {
	if !r.In.Has(core.HdrExit) {
		return false
	}
	r.Out.Del(core.HdrExit)
	if !s.Node.E.FromCore(r.In) {
		return false
	}
	var o exitOrder
	if b := s.VerifyExit(r.In); b == nil || json.Unmarshal(b, &o) != nil {
		// To the other core this is a trunk that has failed (trunkFailed), and the
		// next one can take the call.
		s.Log.Warn("request to a carrier refused: the core that handed it over has another cluster secret", "method", r.In.Method, "call_id", r.In.CallID())
		r.Reply(503, "Service Unavailable (not handed over by this cluster)", nil)
		return true
	}
	cfg := s.Cfg()
	t := cfg.Trunk(o.Trunk)
	var l *transport.Listener
	if t != nil {
		l = s.trunkListener(t)
	}
	for until := time.Now().Add(holderWait); s.parting(r, l) && r.MayFork() && time.Now().Before(until); {
		time.Sleep(5 * time.Millisecond) // then the other core finds the next holder
	}
	if l == nil || s.away(l) || s.parting(r, l) {
		r.Reply(503, notHere, nil)
		return true
	}
	if o.Voicemail {
		leg := s.trackLeg(r, legExit, servedOriginating(r.Out), r.Out.RequestURI)
		hop, ok := s.voicemailTarget(cfg, r.Out.RequestURI)
		if !ok {
			s.refuseLeg(r, leg, 480, "Temporarily Unavailable")
			return true
		}
		hop.RRParams = ";trunk=" + t.ID + legParam(leg, legIDParam)
		s.markExit(&hop, t)
		s.Calls.Update(leg, func(c *calls.Call) {
			c.Trunk = t.ID
			c.Data["trunk"] = &trunkLeg{Trunk: t.ID, OrigFrom: r.In.Get(sip.HdrFrom), FromTag: r.In.FromTag()}
		})
		s.forwardTracked(r, hop, leg)
		return true
	}
	leg := s.trackLeg(r, legExit, o.Served, o.Number)
	if !t.Enabled || o.RequireRelay && !t.AnchorMedia || !s.trunkOpen(t) || s.unheard(r, t) {
		s.refuseLeg(r, leg, 503, "Service Unavailable (no trunk available)")
		return true
	}
	if o.RequireRelay {
		s.watchLeg(r, leg)
	}
	d := routing.Decision{Action: "route", Trunks: []string{t.ID}, Number: o.Number, RoutingNumber: o.RoutingNumber, NPDI: o.NPDI, Record: o.Record, Headers: o.Headers}
	if !s.toTrunk(r, t, d, o.Served, leg, o.RequireRelay, func() bool { return false }) && r.Replied() == 0 {
		s.refuseLeg(r, leg, 503, "Service Unavailable (no trunk available)")
	}
	return true
}

// markExit gives a call placed for another core one Record-Route entry, at the
// trunk's address, for both sides: later requests have to come to the core that
// holds that address then.
func (s *SCSCF) markExit(target *proxy.Target, t *config.Trunk) {
	if l := s.trunkListener(t); l != nil {
		target.RRParams += ";" + legExit
		target.RRUpstream = l.URI("", true) + target.RRParams
		target.RRDownstream = target.RRUpstream
	}
}

// trunkOpen reports whether a trunk takes another call: it answers, and has not
// reached its limit.
func (s *SCSCF) trunkOpen(t *config.Trunk) bool {
	st := s.Routing().Trunk(t.ID)
	return st == nil || (t.MaxCalls <= 0 || st.Active.Load() < int64(t.MaxCalls)) && st.Healthy.Load()
}

// trunkFailed reports whether an answer means that the next trunk is to be
// tried.
func trunkFailed(code int) bool {
	switch code {
	case 408, 480, 500, 502, 503, 504:
		return true
	}
	return false
}

// leavesBy is the leg by which a request that came through these entries goes on,
// for dialogHop. The legs of a call within the network know the same parties. Of a
// call that another core placed only the last leg knows the party the request goes
// to. There is none when that one is lost (exitLost): the route names the trunk, as
// in any dialog across a trunk that this core does not track.
func leavesBy(popped []sip.Addr, tracked []trackedLeg) *trackedLeg {
	if len(tracked) == 0 || exitLost(popped, tracked) {
		return nil
	}
	for _, l := range tracked {
		if legName(l.key) == legExit {
			return &tracked[len(tracked)-1]
		}
	}
	return &tracked[0]
}

// exitLost reports whether a request goes on by a leg to a carrier that this core
// has never heard of: the core that placed the call has failed before it could tell.
func exitLost(popped []sip.Addr, tracked []trackedLeg) bool {
	return len(popped) > 0 && popped[len(popped)-1].URI.HasParam(legExit) &&
		!slices.ContainsFunc(tracked, func(l trackedLeg) bool { return legName(l.key) == legExit })
}

// raiseBye numbers a hang-up that goes to a carrier by a leg which the core that
// sends it there does not know. The carrier may have asked for credentials when the
// call was placed, and counts one request more than the caller then. It takes any
// higher number (RFC 3261 §12.2.2), and refuses the one it had last: the call would
// stay up there.
func raiseBye(r *proxy.Request) {
	tl := &trunkLeg{OrigFrom: r.In.Get(sip.HdrFrom), CSeqOffset: maxTrunkAuth}
	trunkCallerHeaders(r.Out, tl)
	previous := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		trunkCallerAnswer(resp, tl)
		return previous == nil || previous(b, resp)
	}
}
