package pcscf

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"errors"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// ueFacingRR is the Record-Route the UE uses for subsequent requests: the
// protected server port when IPsec is up. The ";ue" marker tells us later
// which side a subsequent request came from.
func (p *PCSCF) ueFacingRR(u *UE, in *transport.Listener, proto string) string {
	if u != nil && u.SA != nil {
		if l := p.protListener(true, proto, u.SA.PCSCF); l != nil {
			return "sip:" + sip.HostPort(sip.BracketHost(u.SA.PCSCF.String()), u.SA.PortPS) + transportParam(proto) + ";lr;ue"
		}
	}
	if in == nil {
		in = p.Node.DefaultListener()
	}
	return in.URI("", true) + ";ue"
}

func transportParam(proto string) string {
	if proto == "" || proto == "UDP" {
		return ""
	}
	return ";transport=" + strings.ToLower(proto)
}

// ueTarget is where requests to a UE go: its protected server port from our
// protected client port, or the address it registered from.
func (p *PCSCF) ueTarget(u *UE) (transport.Target, *transport.Listener) {
	proto := u.Proto
	if proto == "" {
		proto = "UDP"
	}
	if u.SA != nil {
		if l := p.protListener(false, proto, u.SA.PCSCF, u.SA.PortPC); l != nil {
			return transport.Target{Proto: proto, Addr: netip.AddrPortFrom(u.SA.UE, uint16(u.SA.PortUS))}, l
		}
	}
	t := transport.Target{Proto: proto, Addr: u.Src, Conn: u.conn}
	// An unprotected listener of the handset's address family (with an
	// IPv4 and an IPv6 P-CSCF), else any.
	var any *transport.Listener
	for _, l := range p.Node.Listeners() {
		if l.Cfg.Proto != proto || p.isProtected(l) {
			continue
		}
		if a := l.Cfg.Addr.Addr(); a.IsUnspecified() || a.Unmap().Is4() == u.Src.Addr().Unmap().Is4() {
			return t, l
		}
		if any == nil {
			any = l
		}
	}
	if any != nil {
		return t, any
	}
	return t, p.Node.DefaultListener()
}

// ueStream is where a request too big for one datagram goes when the UE
// registered over UDP: the same UE over TCP (RFC 3261 §18.1.1, TS 24.229
// §5.2.2: a handset listens on both). Through the security associations
// that is its protected server port from our protected client port; without
// them, the port it registered from.
func (p *PCSCF) ueStream(u *UE, dst transport.Target) (*transport.Target, *transport.Listener) {
	if dst.Proto != "UDP" {
		return nil, nil
	}
	if u.SA != nil {
		if l := p.protListener(false, "TCP", u.SA.PCSCF, u.SA.PortPC); l != nil {
			return &transport.Target{Proto: "TCP", Addr: dst.Addr}, l
		}
		return nil, nil
	}
	for _, l := range p.Node.Listeners() {
		if l.Cfg.Proto != "TCP" || p.isProtected(l) {
			continue
		}
		if a := l.Cfg.Addr.Addr(); a.IsUnspecified() || a.Unmap().Is4() == dst.Addr.Addr().Unmap().Is4() {
			return &transport.Target{Proto: "TCP", Addr: dst.Addr}, l
		}
	}
	return nil, nil
}

// refuseUnprotected reports a request that a handset registered with
// IPsec sent outside its security associations, when the P-CSCF refuses
// those (pcscf.unprotected: reject, the default). TS 33.203 §7 and
// TS 24.229 §5.2.6.3: after a protected registration the P-CSCF takes
// requests from the UE only over its security associations; anything
// else would let a sender that shares or spoofs the handset's address act
// as the subscriber. Handsets registered without IPsec are not affected.
// Emergency requests never reach this check.
func (p *PCSCF) refuseUnprotected(m *sip.Message, u *UE) bool {
	if u == nil || u.SA == nil || m.Recv == nil || p.Cfg().PCSCF.Unprotected == "allow" {
		return false
	}
	return !p.isProtected(sockOf(m))
}

func isEmergency(ru *sip.URI, numbers []string) bool {
	if ru.Scheme == "urn" && strings.HasPrefix(strings.ToLower(ru.Opaque), "service:sos") {
		return true
	}
	user := strings.TrimPrefix(strings.SplitN(ru.User, ";", 2)[0], "+")
	for _, n := range numbers {
		if user == n {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- originating

func (p *PCSCF) originating(r *proxy.Request) {
	cfg := p.Cfg()
	m := r.In
	u := p.ueFrom(m)
	ru, err := sip.ParseURI(r.Out.RequestURI)
	if err != nil {
		r.Reply(400, "Bad Request-URI", nil)
		return
	}
	if cfg.PCSCF.Emergency.Enabled && isEmergency(&ru, cfg.PCSCF.Emergency.Numbers) {
		p.emergency(r, u)
		return
	}
	if u == nil {
		// Calls only: a monitoring OPTIONS from an address with no
		// registration is not a call that failed.
		if m.Method == sip.MethodInvite {
			p.M.Sessions.With("pcscf", "orig", "not_registered").Inc()
		}
		r.Reply(403, "Forbidden (register first)", nil)
		return
	}
	in := sockOf(m)
	if p.refuseUnprotected(m, u) {
		p.M.Sessions.With("pcscf", "orig", "unprotected").Inc()
		r.Reply(403, "Forbidden (use the protected port)", nil)
		return
	}
	out := r.Out
	for _, h := range cfg.PCSCF.Headers.StripFromUE {
		out.Del(sip.CanonicalName(h))
	}
	// Only the S-CSCF asserts a service (RFC 6050, TS 24.229 §5.4.3.2);
	// the UE may ask for one in P-Preferred-Service.
	out.Del(sip.HdrPAssertedService)
	dropSecAgree(out)
	// Assert the identity: the preferred one when it belongs to the UE.
	asserted := u.assertedIdentity(out.First(sip.HdrPPreferredIdentity))
	out.Del(sip.HdrPPreferredIdentity)
	display := ""
	if f, err := out.FromAddr(); err == nil {
		display = f.Display
	}
	// A number identity is asserted as sip:+44..;user=phone.
	pai := sip.Addr{Display: display, URI: sip.MustURI(sip.PhoneURI(asserted))}
	if n := sip.UKNumber(display); n != display && n == pai.URI.GlobalNumber() {
		pai.Display = n
	}
	out.Set(sip.HdrPAssertedIdentity, pai.String())
	out.Set(sip.HdrPChargingVector, p.chargingVector(m))
	// Enforce the Service-Route learnt at registration (TS 24.229 §5.2.6.3).
	out.Del(sip.HdrRoute)
	core := p.coreListener("", netip.Addr{})
	// Both Record-Route entries carry the leg (";orig", ";term") so that
	// subsequent requests find the right leg when caller and callee use
	// this P-CSCF (same Call-ID on both legs).
	t := proxy.Target{Routes: u.ServiceRoute, RecordRoute: true, Listener: core, RRParams: ";orig",
		RRUpstream: p.ueFacingRR(u, in, m.Recv.Proto) + ";orig"}
	key := calls.Key("pcscf", m.CallID(), "orig")
	if m.Method == sip.MethodInvite {
		callee := out.RequestURI
		if out.USSIInvite() {
			callee = "USSD"
		} // service parameters may contain a barring PIN
		p.Calls.Start(&calls.Call{Key: key, CallID: m.CallID(), Function: "pcscf", Leg: "orig", Caller: asserted,
			Callee: callee, FromTag: m.FromTag(), UE: u.Src.Addr().String()})
		p.mediaHooks(r, u, key, true)
	}
	if !r.ForwardOrFail(t) && m.Method == sip.MethodInvite {
		p.Calls.End(key, r.Replied(), "", "network")
	}
}

// emergency routes to an E-CSCF when one is configured. Otherwise
// emergency calls are not offered on this network: a 380 (Alternative
// Service) tells the handset to place the call on another network, as
// phones do on a network without IMS emergency support (TS 24.229
// §5.2.10).
func (p *PCSCF) emergency(r *proxy.Request, u *UE) {
	cfg := p.Cfg()
	who := "unregistered UE"
	if u != nil {
		who = u.Default()
	}
	if cfg.PCSCF.Emergency.ECSCF == "" {
		p.Emit("call.emergency", "pcscf", who, "Emergency call: the handset is told to use another network (380)", map[string]any{"ruri": r.In.RequestURI})
		resp := r.Response(380, "Alternative Service")
		if path := p.pathURI(); path != "" {
			// A phone takes a 380's alternative service only from its own
			// P-CSCF: one asserting the Path it registered through (TS 24.229).
			resp.Set(sip.HdrPAssertedIdentity, "<"+path+">")
		}
		resp.SetBody(core.NoEmergencyType, []byte(core.NoEmergencyBody))
		r.Send(resp)
		return
	}
	p.Emit("call.emergency", "pcscf", who, "Emergency call routed to the E-CSCF", map[string]any{"ruri": r.In.RequestURI})
	out := r.Out
	out.Del(sip.HdrRoute)
	if u != nil {
		out.Set(sip.HdrPAssertedIdentity, "<"+sip.PhoneURI(u.Default())+">")
	}
	r.ForwardOrFail(proxy.Target{NextHop: cfg.PCSCF.Emergency.ECSCF, RecordRoute: true, Listener: p.coreListener("", netip.Addr{}),
		RRUpstream: p.ueFacingRR(u, sockOf(r.In), r.In.Recv.Proto)})
}

// ---------------------------------------------------------------- terminating

func (p *PCSCF) terminating(r *proxy.Request) {
	m := r.In
	u := p.ueByContact(r.Out.RequestURI)
	if u == nil {
		p.M.Sessions.With("pcscf", "term", "unknown_contact").Inc()
		r.Reply(480, "Temporarily Unavailable (UE not registered here)", nil)
		return
	}
	out := r.Out
	out.Del(sip.HdrPChargingFunctionAddresses)
	out.Del(sip.HdrPChargingVector)
	out.Del(sip.HdrPServedUser)
	out.Del(sip.HdrPAssertedService) // the trust domain's, not the handset's (RFC 6050)
	dst, sock := p.ueTarget(u)
	core := sockOf(m)
	t := proxy.Target{Dst: &dst, Listener: sock, RecordRoute: true, RRParams: ";term", RRDownstream: p.ueFacingRR(u, nil, dst.Proto) + ";term"}
	t.Large, t.LargeListener = p.ueStream(u, dst)
	if core != nil {
		t.RRUpstream = core.URI("", true) + ";term"
	}
	key := calls.Key("pcscf", m.CallID(), "term")
	if m.Method == sip.MethodInvite {
		caller := ""
		if pai := out.First(sip.HdrPAssertedIdentity); pai != "" {
			if a, err := sip.ParseAddr(pai); err == nil {
				caller = a.URI.AOR()
			}
		}
		leg := &calls.Call{Key: key, CallID: m.CallID(), Function: "pcscf", Leg: "term", Caller: caller, Callee: u.Default(),
			FromTag: m.FromTag(), UE: u.Src.Addr().String()}
		// Two devices behind this P-CSCF can ring for one Call-ID. Each
		// owns its own relay, dialog and Rx cleanup. The S-CSCF marks
		// serial attempts too: a prior branch can still be releasing
		// its resources when the next one arrives. For unmarked calls
		// Start atomically detects a simultaneous leg on the same key.
		fork := false
		for _, rt := range r.PoppedRoutes {
			if rt.URI.User == "term" && rt.URI.HasParam("pfork") {
				fork = true
				break
			}
		}
		if fork || p.Calls.Start(leg) != leg {
			var id string
			for {
				id = sip.NewTag()
				key = calls.Key("pcscf", m.CallID(), "term-"+id)
				leg.Key = key
				if p.Calls.Start(leg) == leg {
					break
				}
			}
			// Route ACK / PRACK / BYE from either side to this exact leg.
			suffix := ";pleg=" + id
			t.RRParams += suffix
			t.RRDownstream += suffix
			if t.RRUpstream != "" {
				t.RRUpstream += suffix
			}
		}
		p.mediaHooks(r, u, key, false)
		if r.Replied() >= 200 {
			return
		}
	}
	p.presentCaller(r, key)
	if !r.ForwardOrFail(t) && m.Method == sip.MethodInvite {
		p.Calls.End(key, r.Replied(), "", "network")
	}
}

// dataFrom keeps the network's original From and the handset's version.
const dataFrom = "present_from"

// handsetFrom changes a bare UK caller number only if the asserted
// identity confirms it. A numeric SIP username alone isn't enough.
func handsetFrom(m *sip.Message) (string, bool) {
	from, err := m.FromAddr()
	if err != nil || from.URI.HasParam("phone-context") {
		return "", false
	}
	number := sip.UKNumber(from.URI.User)
	display := sip.UKNumber(from.Display)
	if number == from.URI.User && (display == from.Display || display != number) {
		return "", false
	}
	for _, pai := range m.Values(sip.HdrPAssertedIdentity) {
		if a, err := sip.ParseAddr(pai); err == nil && a.URI.GlobalNumber() == number {
			from.URI.User = number
			if display == number {
				from.Display = number
			}
			return from.String(), true
		}
	}
	return "", false
}

// presentCaller keeps from a handset the identity of a caller who asked
// for it to be withheld (Privacy: id, from their handset, their
// subscription or the prefix they dialled). The handset is outside the
// trust domain: the asserted identity is removed (RFC 3325 §7, TS 24.229
// §5.2.6.4), and so is a From that names the caller, which a network
// option of TS 24.607 §4.5.2.4 allows and a 141 call needs: the caller's
// own phone did not know to hide it. The caller keeps its own From: it
// is put back in every response, and translated in the rest of the
// dialog (presentInDialog).
func (p *PCSCF) presentCaller(r *proxy.Request, key string) {
	out := r.Out
	orig := out.Get(sip.HdrFrom)
	var shown string
	var ok bool
	if sip.Withheld(out) {
		out.Del(sip.HdrPAssertedIdentity)
		shown, ok = sip.AnonymousFrom(orig)
	} else if r.In.Method == sip.MethodInvite {
		shown, ok = handsetFrom(out)
	}
	if !ok {
		return
	}
	out.Set(sip.HdrFrom, shown)
	if r.In.Method == sip.MethodInvite {
		p.Calls.Update(key, func(c *calls.Call) { c.Data[dataFrom] = [2]string{orig, shown} })
	}
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		resp.Set(sip.HdrFrom, orig)
		return prev == nil || prev(b, resp)
	}
}

// presentInDialog translates the caller's identity in a later request
// when the handset was shown a different From: the handset's
// requests name the caller as it was shown (To), the caller's as the
// network has it (From).
func (p *PCSCF) presentInDialog(r *proxy.Request, key string, fromUE bool) {
	pair, ok := p.Calls.Value(key, dataFrom).([2]string)
	if !ok {
		return
	}
	hdr, there, back := sip.HdrFrom, pair[1], pair[0]
	if fromUE {
		hdr, there, back = sip.HdrTo, pair[0], pair[1]
	}
	r.Out.Set(hdr, there)
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		resp.Set(hdr, back)
		return prev == nil || prev(b, resp)
	}
}

// ---------------------------------------------------------------- in-dialog

// fromUESide reports whether a subsequent request came from the UE (our
// UE-facing Record-Route was its first route).
func fromUESide(popped []sip.Addr) (bool, bool) {
	if len(popped) == 0 {
		return false, false
	}
	return popped[0].URI.HasParam("ue"), true
}

func (p *PCSCF) inDialog(r *proxy.Request) {
	m := r.In
	fromUE, known := fromUESide(r.PoppedRoutes)
	if !known {
		// No route of ours: treat as coming from a registered UE if we know it.
		fromUE = p.ueFrom(m) != nil
	}
	// A handset's requests inside a dialog are held to its security
	// association as its first request was. A BYE is the exception: a
	// call, its bearer and its charging must never outlive a lost
	// association.
	if fromUE && m.Method != sip.MethodBye && p.refuseUnprotected(m, p.ueFrom(m)) {
		p.M.Sessions.With("pcscf", "dialog", "unprotected").Inc()
		r.Reply(403, "Forbidden (use the protected port)", nil)
		return
	}
	key := p.legKey(r)
	if key == "" {
		r.Reply(481, "Unknown call leg", nil)
		return
	}
	p.inDialogMedia(r, key, fromUE)
	if r.Replied() >= 200 {
		return
	}
	p.presentInDialog(r, key, fromUE)
	var t proxy.Target
	if fromUE {
		t = proxy.Target{Listener: p.coreListener("", netip.Addr{})}
		r.Out.Del(sip.HdrPAssertedIdentity)
		r.Out.Del(sip.HdrPAssertedService)
		dropSecAgree(r.Out)
	} else if !r.Out.Has(sip.HdrRoute) {
		// Towards the UE: its registration decides address and port.
		u := p.dialogUE(key, m, r.Out.RequestURI)
		if u == nil {
			r.Reply(481, "UE dialog target unavailable", nil)
			return
		}
		dst, sock := p.ueTarget(u)
		t = proxy.Target{Dst: &dst, Listener: sock}
		t.Large, t.LargeListener = p.ueStream(u, dst)
	}
	p.DialogSeen([]string{key}, m, r.Out)
	ok := r.ForwardOrFail(t)
	if m.Method == sip.MethodBye {
		by := "network"
		if fromUE {
			by = "ue"
		}
		_ = ok
		p.Calls.End(key, 200, sip.ByeReason(m), by)
	}
}

// legKey finds the call leg a subsequent request belongs to from the
// Record-Route entries it came through.
func (p *PCSCF) legKey(r *proxy.Request) string { return p.legKeyOf(r.PoppedRoutes, r.In.CallID()) }

func (p *PCSCF) legKeyOf(popped []sip.Addr, callID string) string {
	for _, rt := range popped {
		switch {
		case rt.URI.HasParam("orig"):
			return calls.Key("pcscf", callID, "orig")
		case rt.URI.HasParam("term"):
			if id, ok := rt.URI.Param("pleg"); ok {
				if len(id) != 16 || strings.Trim(id, "0123456789abcdef") != "" {
					return ""
				}
				return calls.Key("pcscf", callID, "term-"+id)
			}
			return calls.Key("pcscf", callID, "term")
		}
	}
	key := calls.Key("pcscf", callID, "orig")
	if _, ok := p.Calls.Get(key); !ok {
		key = calls.Key("pcscf", callID, "term")
	}
	return key
}

// OnAck relays end-to-end ACKs with the same direction rules. An ACK can
// carry the answer to an offer made in a 2xx (late offer).
func (p *PCSCF) OnAck(a *proxy.Ack) {
	fromUE, known := fromUESide(a.PoppedRoutes)
	if !known {
		fromUE = p.ueFrom(a.In) != nil
	}
	key := p.legKeyOf(a.PoppedRoutes, a.In.CallID())
	if key == "" {
		return
	}
	if core.HasSDP(a.Out) {
		if ml := p.MediaLegOf(key); ml != nil {
			if c, ok := p.Calls.Get(key); ok {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				b, _ := ml.Pass(ctx, core.SDPAuto, core.FromCaller(a.In, c.FromTag), a.In.FromTag(), a.Out.SDP())
				a.Out.SetSDP(b)
				cancel()
			}
		}
	}
	if pair, ok := p.Calls.Value(key, dataFrom).([2]string); ok {
		if fromUE {
			a.Out.Set(sip.HdrTo, pair[0])
		} else {
			a.Out.Set(sip.HdrFrom, pair[1])
		}
	}
	var t proxy.Target
	if fromUE {
		t = proxy.Target{Listener: p.coreListener("", netip.Addr{})}
	} else if !a.Out.Has(sip.HdrRoute) {
		u := p.dialogUE(key, a.In, a.Out.RequestURI)
		if u == nil {
			return
		}
		dst, sock := p.ueTarget(u)
		t = proxy.Target{Dst: &dst, Listener: sock}
	}
	_ = a.Forward(t)
}

// ---------------------------------------------------------------- QoS and media

// accessIface is the relay interface facing a handset: "access", or
// "access6" for a handset on IPv6 when the relay has one (an IPv4 and an
// IPv6 P-CSCF whose media use different addresses and ports).
func (p *PCSCF) accessIface(u *UE) string {
	if u == nil || !u.Src.Addr().Unmap().Is6() {
		return "access"
	}
	if rl := p.Anchor("builtin"); rl != nil {
		if r2, ok := rl.(interface{ Interfaces() []string }); ok {
			for _, n := range r2.Interfaces() {
				if n == "access6" {
					return "access6"
				}
			}
		}
	}
	return "access"
}

// mediaHooks anchors media (when configured) and requests QoS for the call
// when the answer arrives, releasing both when the call ends.
func (p *PCSCF) mediaHooks(r *proxy.Request, u *UE, key string, ueOffers bool) {
	cfg := p.Cfg()
	callID, fromTag := r.In.CallID(), r.In.FromTag()
	offer := r.Out.SDP()
	// Media: the handset side of the P-CSCF is the relay's "access"
	// interface, the network side "core". An INVITE without SDP (late
	// offer) gets its offer in the 2xx and the answer in the ACK.
	access := p.accessIface(u)
	callerIface, calleeIface := access, "core"
	if !ueOffers {
		callerIface, calleeIface = "core", access
	}
	lateOffer := !core.HasSDP(r.Out)
	// The handset's holds get the hold announcement played to the other
	// party (when media.builtin.hold_audio is set). An offer that reaches
	// the handset with no codec a handset takes (a desk phone's G.722 and
	// G.711) gets AMR-WB and AMR added, translated by the relay: a
	// handset can only refuse it otherwise (488, "Codec Not Supported").
	o := core.MediaOptions{CallerIface: callerIface, CalleeIface: calleeIface,
		Transcode: cfg.PCSCF.Transcode, CallerHold: ueOffers, CalleeHold: !ueOffers}
	if ueOffers {
		o.CallerTakes = p.Takes(core.HandsetCodecs)
	} else {
		o.CalleeTakes = p.Takes(core.HandsetCodecs)
	}
	// Local USSI is signalling only. Keep the dialog and protected
	// registration hooks below, without allocating RTP or sending an Rx AAR.
	ussi := ueOffers && cfg.TAS.Enabled && cfg.TAS.Attach == "all" && cfg.TAS.Name != "" && r.Out.USSIInvite()
	var ml *core.MediaLeg
	if !ussi {
		ml = p.AnchorLeg(cfg.PCSCF.Media, key, callID, fromTag, o)
	}
	if ml != nil && !lateOffer {
		ctx, cancel := context.WithTimeout(r.Ctx, 2*time.Second)
		body, err := ml.Pass(ctx, core.SDPOffer, true, fromTag, offer)
		cancel()
		if errors.Is(err, media.ErrNoCodec) {
			r.Reply(488, "Not Acceptable Here (no codec in common)", nil)
			p.Calls.End(key, 488, "No codec in common", "network")
			return
		}
		if err != nil {
			p.Log.Warn("media anchor offer failed", "call", key, "err", err)
		}
		r.Out.SetSDP(body)
	}
	icid := ""
	if pcv := r.Out.Get(sip.HdrPChargingVector); pcv != "" {
		icid, _ = sip.ParamValue(";"+pcv, "icid-value")
	}
	done := false
	reg := p.dialogRegistration(u)
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		code := resp.StatusCode
		if tag := resp.ToTag(); tag != "" && code > 100 && code < 300 && reg.contact != "" {
			p.Calls.Update(key, func(c *calls.Call) {
				c.Data["ue_dialog/"+tag] = handsetDialog{fromTag: fromTag, registration: reg}
			})
		}
		if code >= 180 && code < 200 {
			p.Calls.Early(key)
		}
		if code/100 == 2 {
			p.Calls.Answer(key, resp.ToTag())
			p.KeepDialog(key, r, b, resp, func(d *proxy.Dialog) {
				// Requests to the UE go to its registered address or
				// protected port, looked up when they are sent.
				side := &d.Callee
				if ueOffers {
					side = &d.Caller
				}
				if len(side.Routes) != 0 {
					return
				}
				contact := side.Target
				side.Resolve = func() (transport.Target, *transport.Listener, bool) {
					cur := p.resolveRegistration(reg, contact)
					if cur == nil {
						return transport.Target{}, nil, false
					}
					dst, sock := p.ueTarget(cur)
					return dst, sock, true
				}
			})
		}
		if !ussi && core.HasSDP(resp) && code < 300 {
			answer := resp.SDP()
			if ml != nil {
				kind := core.SDPAnswer
				if lateOffer {
					kind = core.SDPOffer
				}
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				body, err := ml.Pass(ctx, kind, false, resp.ToTag(), resp.SDP())
				cancel()
				if err != nil {
					p.Log.Warn("media anchor answer failed", "call", key, "err", err)
				}
				resp.SetSDP(body)
			}
			if !done && cfg.PCSCF.Rx.Enabled && len(offer) > 0 {
				done = true
				// The UE side of the media: its own SDP plus what it receives.
				ueOffer, ueAnswer := offer, resp.SDP()
				if !ueOffers {
					ueOffer, ueAnswer = r.Out.SDP(), answer
				}
				p.aar(key, u, icid, ueOffer, ueAnswer, ueOffers, "")
			}
		}
		if prev != nil {
			return prev(b, resp)
		}
		return true
	}
	r.OnDone = func(final *sip.Message) {
		code := 0
		if final != nil {
			code = final.StatusCode
		}
		p.M.SetupTime.Observe(time.Since(r.Start), "pcscf")
		if code/100 != 2 {
			reason := ""
			if final != nil {
				reason = final.Reason
			}
			p.Calls.End(key, code, reason, "network")
		}
		p.M.Sessions.With("pcscf", legOf(key), classOf(code)).Inc()
	}
}

func legOf(key string) string {
	if i := strings.LastIndexByte(key, '|'); i >= 0 {
		leg := key[i+1:]
		if strings.HasPrefix(leg, "term-") {
			return "term"
		}
		return leg
	}
	return key
}

func classOf(code int) string {
	switch {
	case code/100 == 2:
		return "answered"
	case code == 0:
		return "none"
	case code == 487:
		return "cancelled"
	case code == 486 || code == 600:
		return "busy"
	}
	return "failed"
}

// notePolicyResult records the initial media authorisation separately from
// later SDP changes. A late response must not change a replacement call.
func (p *PCSCF) notePolicyResult(key string, owner *calls.Call, update bool, result string) {
	p.Calls.Update(key, func(c *calls.Call) {
		if c != owner {
			return
		}
		if update {
			c.RxUpdate = result
		} else {
			c.RxInitial = result
		}
	})
}

// aar requests (or updates) the call's media QoS.
func (p *PCSCF) aar(key string, u *UE, icid string, offer, answer []byte, ueOffers bool, sid string) {
	owner, ok := p.Calls.Get(key)
	if !ok {
		return
	}
	note := func(result string) { p.notePolicyResult(key, owner, sid != "", result) }
	so, err1 := sdp.Parse(offer)
	sa, err2 := sdp.Parse(answer)
	if err1 != nil || err2 != nil {
		note("invalid_sdp")
		return
	}
	media := rx.MediaFromSDP(so, sa, ueOffers)
	if len(media) == 0 {
		note("no_media")
		return
	}
	note("pending")
	ue := netip.Addr{}
	if u != nil {
		ue = u.Src.Addr()
		if u.SA != nil {
			ue = u.SA.UE
		}
	}
	if a, ok := (func() (netip.Addr, bool) {
		side := so
		if !ueOffers {
			side = sa
		}
		if len(side.Media) > 0 {
			return side.Addr(side.Media[0])
		}
		return netip.Addr{}, false
	})(); ok && !ue.IsValid() {
		ue = a
	}
	subscriber := ""
	if u != nil {
		subscriber = u.Default()
	}
	go func() {
		ctx, cancel := p.Ctx(context.Background())
		defer cancel()
		start := time.Now()
		actions := []uint32{rx.ActionLossOfBearer, rx.ActionReleaseOfBearer}
		if config.On(p.Cfg().PCSCF.Rx.ChargingID) {
			actions = append(actions, rx.ActionChargingCorrelation)
		} else {
			icid = ""
		}
		newSID, res, err := p.Rx.AAR(ctx, &rx.AAR{SessionID: sid, UE: ue, Subscriber: subscriber, ICID: icid, Media: media,
			Update: sid != "", Actions: actions})
		switch {
		case err != nil:
			note("error")
			p.DiameterDone("Rx", "AAR", start, "error")
			p.M.Rx.With("AAR", "error").Inc()
			p.Log.Info("Rx AAR failed", "call", key, "err", err)
			return
		case !res.Success():
			note(res.String())
			p.DiameterDone("Rx", "AAR", start, res.String())
			p.M.Rx.With("AAR", "rejected").Inc()
			p.Emit("rx.reject", "pcscf", subscriber, "PCRF refused QoS for the call ("+res.String()+")", nil)
			return
		}
		p.DiameterDone("Rx", "AAR", start, res.String())
		p.M.Rx.With("AAR", "ok").Inc()
		if sid != "" {
			note(res.String())
			return
		}
		release := func(*calls.Call) {
			p.rxMap.Delete(newSID)
			ctx, cancel := p.Ctx(context.Background())
			defer cancel()
			start := time.Now()
			if err := p.Rx.STR(ctx, newSID, 1); err != nil {
				p.DiameterDone("Rx", "STR", start, "error")
				p.M.Rx.With("STR", "error").Inc()
				return
			}
			p.DiameterDone("Rx", "STR", start, "2001")
			p.M.Rx.With("STR", "ok").Inc()
		}
		// A call that ended before the PCRF answered releases at once.
		if !p.Calls.AttachResource(key, owner, func(c *calls.Call) {
			c.RxInitial = res.String()
			c.Rx = true
			c.Data["rx"] = newSID
			p.rxMap.Store(newSID, key)
		}, release) {
			release(nil)
		}
	}()
}

// inDialogMedia follows a subsequent request's SDP and its responses'
// (re-INVITE, UPDATE, PRACK): through the leg's media anchor, and to the
// PCRF when the media changes.
func (p *PCSCF) inDialogMedia(r *proxy.Request, key string, fromUE bool) {
	m := r.In
	if m.Method == sip.MethodAck || m.Method == sip.MethodBye || m.Method == sip.MethodCancel {
		return
	}
	c, ok := p.Calls.Get(key)
	if !ok {
		return
	}
	ml := p.MediaLegOf(key).ForDialog(r)
	fromCaller := core.FromCaller(m, c.FromTag)
	sent := r.Out.SDP() // as the sender wrote it
	if ml != nil && core.HasSDP(r.Out) {
		ctx, cancel := context.WithTimeout(r.Ctx, 2*time.Second)
		body, err := ml.Pass(ctx, core.SDPAuto, fromCaller, m.FromTag(), r.Out.SDP())
		cancel()
		if err != nil {
			p.Log.Warn("media anchor failed", "call", key, "method", m.Method, "err", err)
			if ml.RefuseFailedChange(r, m) {
				return
			}
		}
		r.Out.SetSDP(body)
	}
	sid, _ := p.Calls.Value(key, "rx").(string)
	qos := p.Cfg().PCSCF.Rx.Enabled && sid != "" && len(sent) > 0 && (m.Method == sip.MethodInvite || m.Method == sip.MethodUpdate)
	if ml == nil && !qos {
		return
	}
	u := p.ueFrom(m)
	if u == nil {
		u = p.dialogUE(key, m, r.Out.RequestURI)
	}
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if core.HasSDP(resp) && resp.StatusCode < 300 {
			received := resp.SDP()
			if ml != nil {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				body, err := ml.Pass(ctx, core.KindOf(core.SDPAuto, resp), !fromCaller, resp.ToTag(), resp.SDP())
				cancel()
				if err != nil {
					p.Log.Warn("media anchor failed", "call", key, "status", resp.StatusCode, "err", err)
					if ml.RefuseFailedChange(r, resp) {
						return false
					}
				}
				resp.SetSDP(body)
			}
			if qos && resp.StatusCode/100 == 2 {
				// The handset's side of the media: its own SDP and what it receives.
				ueOffer, ueAnswer := sent, resp.SDP()
				if !fromUE {
					ueOffer, ueAnswer = r.Out.SDP(), received
				}
				p.aar(key, u, "", ueOffer, ueAnswer, fromUE, sid)
			}
		}
		if prev != nil {
			return prev(b, resp)
		}
		return true
	}
}

// releaseCall ends a call after its media bearer disappeared: BYE to both
// parties (TS 24.229 §5.2.8.1.2) when it was answered, otherwise only the
// leg's resources are released.
func (p *PCSCF) releaseCall(key, why string) {
	if _, _, ok := p.EndCall(key, core.Release{Reason: `RELEASE_CAUSE;cause=3;text="Media bearer loss"`, Text: why, By: "pcrf"}, 0); ok {
		return
	}
	if _, ok := p.Calls.End(key, 503, why, "pcrf"); ok {
		p.Log.Info("call released by policy", "call", key, "why", why)
	}
}

// EndCall cuts off an answered call this P-CSCF carries (one of its legs):
// BYE to the UE and towards the core along the call's route set.
func (p *PCSCF) EndCall(key string, rel core.Release, wait time.Duration) (caller, callee int, ok bool) {
	return p.EndCallFrom(p.Node, key, rel, wait)
}
