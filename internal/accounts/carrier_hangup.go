package accounts

import (
	"net/netip"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// Only literal UDP destinations can be pinned to the configured carrier.
func (d *CarrierDialog) CarrierPeer() (netip.AddrPort, bool) {
	u, err := sip.ParseURI(d.Far.Target)
	if err != nil || u.Scheme != "sip" || u.Password != "" || u.Headers != "" || (u.Params != "" && u.Params != ";transport=udp") {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(sip.HostPort(u.HostAddr(), u.PortOrDefault()))
	return ap, err == nil && ap.Port() != 0 && ap.Addr().IsGlobalUnicast() && ap.Addr().Zone() == ""
}

func (d *CarrierDialog) bye(m *sip.Message, carrier bool) (uint32, bool) {
	seq, method, ok := m.CSeq()
	if !ok || method != sip.MethodBye || m.Method != sip.MethodBye || seq >= 1<<31 || m.CallID() != d.Account.CallID ||
		m.Count(sip.HdrCSeq) != 1 || m.Count(sip.HdrFrom) != 1 || m.Count(sip.HdrTo) != 1 || m.Count(sip.HdrCallID) != 1 {
		return 0, false
	}
	from, to, high := d.Account.FromTag, d.Account.ToTag, d.Highest[0]
	if carrier {
		from, to, high = to, from, d.Highest[1]
	}
	return seq, seq > high && m.FromTag() == from && m.ToTag() == to
}

// Reconstruct both directions from local sockets and the validated trunk
// identifier. The final crossing uses the same floating listener as setup.
func (a *Accounts) carrierRoutes(d *CarrierDialog, carrier bool) ([]string, proxy.Target, bool) {
	var steps []string
	step := "trunk=" + d.Core.Trunk
	last := "<sip:" + d.TrunkLocal.String() + ";lr;" + step + ">"
	if carrier {
		if d.TAS {
			steps = []string{"tas=o", "as"}
		}
		last = "<sip:" + d.Phone.Local.String() + ";lr;acc=o>"
	} else {
		if d.TAS {
			steps = []string{"as", "tas=o"}
		}
		steps = append(steps, step)
	}
	routes, ok := a.localReleaseRoutes(steps)
	if !ok {
		return nil, proxy.Target{}, false
	}
	routes = append(routes, last)
	first, err := sip.ParseAddr(routes[0])
	if err != nil {
		return nil, proxy.Target{}, false
	}
	dst, err := netip.ParseAddrPort(sip.HostPort(first.URI.HostAddr(), first.URI.PortOrDefault()))
	if err != nil || a.Engine.TM.IsLocal("UDP", dst) == nil {
		return nil, proxy.Target{}, false
	}
	return routes, proxy.Target{Dst: &transport.Target{Proto: "UDP", Addr: dst}}, true
}

func (a *Accounts) carrierBinding(d *CarrierDialog, owner string) bool {
	return a.carrierUser(d.Account) && a.releaseBindingsFor([]calls.Call{d.Account}, []ReleasePhone{d.Phone}, owner)
}

func (a *Accounts) claimCarrier(r *proxy.Request, d *CarrierDialog, consume func() (*media.Stats, bool), transit *returningRelease) bool {
	c := &d.Account
	if _, exists := a.Calls.Get(c.Key); exists {
		return false
	}
	stats, ok := consume()
	if !ok {
		return false
	}
	c.MediaStats, c.Adopted = stats, true
	if transit != nil {
		c.Data = map[string]any{releaseKey: transit}
	}
	if !a.Calls.Adopt(c) {
		return false
	}
	a.finishRelease(r, c)
	return true
}

func (a *Accounts) phoneHangup(r *proxy.Request, h *ReleaseHooks) bool {
	m := r.In
	d, owner, consume, ok := h.LookupCarrier(m.CallID())
	if !ok || consume == nil || !d.Valid(m.CallID()) {
		return false
	}
	if _, ok := d.bye(m, false); !ok {
		return false
	}
	if !d.Phone.source(m.Recv) {
		a.refuse("request", refusedSender, m)
		r.Reply(403, "Forbidden", nil)
		return true
	}
	routes, target, ok := a.carrierRoutes(&d, false)
	if !ok || !a.carrierBinding(&d, owner) || !a.claimCarrier(r, &d, consume, nil) {
		return false
	}
	releaseHeaders(r, d.Far)
	for _, v := range routes {
		r.Out.Add(sip.HdrRoute, v)
	}
	r.ForwardOrFail(target)
	return true
}

// PrepareCarrierHangup runs after the serving core has admitted the request
// on the original trunk. The serving leg may end as forwarding starts.
// Keep a single-use delivery on the adopted account until this transaction
// finishes, even if the local service chain fails.
func (a *Accounts) PrepareCarrierHangup(r *proxy.Request, key string) (proxy.Target, bool) {
	h, m := a.releaseHooks.Load(), r.In
	if h == nil || h.LookupCarrier == nil || !releaseText(m.CallID(), 512) || m.Recv == nil || m.Recv.Loopback || m.Recv.Proto != "UDP" || m.Recv.Conn != nil {
		return proxy.Target{}, false
	}
	d, owner, consume, ok := h.LookupCarrier(m.CallID())
	if !ok || consume == nil || key != d.Core.Key || !d.Valid(m.CallID()) {
		return proxy.Target{}, false
	}
	peer, ok := d.CarrierPeer()
	if !ok || peer != m.Recv.Src || d.TrunkLocal != m.Recv.Local {
		return proxy.Target{}, false
	}
	seq, ok := d.bye(m, true)
	if !ok || !a.carrierBinding(&d, owner) {
		return proxy.Target{}, false
	}
	far := d.Phone
	// Use the tagged URI the phone learned on answer, after translation.
	far.From = d.Far.To
	sink := a.Engine.TM.IsLocal("UDP", far.Local)
	if sink == nil || sink.Cfg.Name != far.Listener || a.Engine.CoreAddr(far.Remote.Addr()) || a.Engine.TM.IsLocal("UDP", far.Remote) != nil {
		return proxy.Target{}, false
	}
	routes, target, ok := a.carrierRoutes(&d, true)
	transit := &returningRelease{phone: far, listener: sink, from: m.FromTag(), to: m.ToTag(), seq: seq}
	if !ok || !a.claimCarrier(r, &d, consume, transit) {
		return proxy.Target{}, false
	}
	r.Out.Del(sip.HdrRoute)
	r.Out.RequestURI = far.Target
	for _, v := range routes {
		r.Out.Add(sip.HdrRoute, v)
	}
	return target, true
}
