package proxy

import (
	"errors"
	"net/netip"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/hostaddr"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// The egress guard: a request this node relays never goes where no SIP
// server is, to loopback outside a lab, or to this node's own addresses
// outside its SIP listeners (see CONTRIBUTING.md).
// Each function checks the exits a request may take through
// it; this guard sits where a branch's destinations are final (after
// next-hop resolution, for pinned destinations too, and for the ACKs the
// engine relays; a CANCEL, and the ACK of a failure, go where their
// branch went), so that a path a function leaves open sends nothing
// anywhere it must not. A refused destination fails as an unreachable one
// does: the branch goes to the next address it has, and with none Forward
// fails (503 upstream from ForwardOrFail, or the function's own failure
// path). A request delivered in process to a co-located function, or sent
// to one of this node's SIP listeners, always passes.

// Why a destination is refused, as the metric labels it.
const (
	// RefusedNoServer: an address no SIP server has (hostaddr.NoServer).
	RefusedNoServer = "no_server"
	// RefusedLoopback: loopback, in a node that is not a lab.
	RefusedLoopback = "loopback"
	// RefusedOwnAddress: an address of this node, at a port and transport
	// where none of its SIP listeners takes requests.
	RefusedOwnAddress = "own_address"
)

// ErrRefused is returned by Forward, by an ACK's Forward and by NextHop
// when the egress guard refuses every destination a request could go to.
var ErrRefused = errors.New("proxy: no destination this node may send the request to")

// permitted keeps, in order, the destinations the egress guard lets a
// request go to, and counts the others; with none left it returns
// ErrRefused. A destination the engine resolved from the message (its
// Route or Request-URI, or the Target's NextHop) is held to every rule; one
// the function pinned (Dst and DstAlts), having checked it, is not held to
// the rule on this node's own addresses (egress).
func (n *Node) permitted(m *sip.Message, dsts []transport.Target, t Target) ([]transport.Target, error) {
	resolved := t.Dst == nil
	var keep []transport.Target
	refused := false
	for i, d := range dsts {
		if n.permit(m, d, resolved, t.Vetted) {
			if refused {
				keep = append(keep, d)
			}
			continue
		}
		if !refused {
			refused = true
			keep = append(make([]transport.Target, 0, len(dsts)), dsts[:i]...)
		}
	}
	switch {
	case !refused:
		return dsts, nil
	case len(keep) == 0:
		return nil, ErrRefused
	}
	return keep, nil
}

// permit reports whether a request may go to a destination; a refusal is
// counted (Engine.Refused) and logged.
func (n *Node) permit(m *sip.Message, d transport.Target, resolved, vetted bool) bool {
	why := n.E.egress(d, resolved, vetted)
	if why == "" {
		return true
	}
	e := n.E
	if f := e.Refused; f != nil {
		f(n, why)
	}
	method := ""
	if m != nil {
		method = m.Method
	}
	n.Log.Debug("destination refused", "method", method, "proto", d.Proto, "dst", d.Addr.String(), "reason", why)
	// A sender that tries this once tries it often: one warning every ten
	// seconds says it is happening without filling the log.
	now := time.Now().UnixNano()
	if last := e.refusedLog.Load(); now-last > int64(10*time.Second) && e.refusedLog.CompareAndSwap(last, now) {
		n.Log.Warn("a SIP request was not sent: its destination is one no request this node relays may go to",
			"method", method, "proto", d.Proto, "dst", d.Addr.String(), "reason", why)
	}
	return false
}

// egress says why a request may not go to a destination, or returns "".
// resolved is true for a destination the engine found from the message;
// vetted is the Target's Vetted: the function's own choice of a server it
// is configured to use (an application server an iFC names), which may
// listen on loopback, or at a port of this node's own address. Nothing
// lets a request go to an address no SIP server has.
func (e *Engine) egress(d transport.Target, resolved, vetted bool) string {
	if e.TM != nil && e.TM.IsLoopback(d) {
		return "" // a listener of this process: delivered in process
	}
	if e.host.NoServer(d.Addr.Addr()) {
		return RefusedNoServer
	}
	return e.hostAddr(netip.AddrPortFrom(d.Addr.Addr().Unmap(), d.Addr.Port()), d.Proto, resolved, vetted)
}

// hostAddr says why a request may not go to an address (unmapped) over a
// transport, as an address of this host, or returns "". This node's SIP
// listeners stay reachable, over their own transport. A node whose every
// listener is on loopback is a lab or a test, where every party runs on
// this host already, so loopback stays reachable there; elsewhere it is
// where the host's own services listen. An IPv6 address leading to an
// IPv4 one (hostaddr.Translated) is checked as that IPv4 address too.
func (e *Engine) hostAddr(ap netip.AddrPort, proto string, resolved, vetted bool) string {
	if v4, ok := hostaddr.Translated(ap.Addr()); ok {
		if why := e.hostAddr(netip.AddrPortFrom(v4, ap.Port()), proto, resolved, vetted); why != "" {
			return why
		}
	}
	h := e.listenersAt(ap, proto)
	switch {
	case h.sip, vetted:
		return ""
	case ap.Addr().IsLoopback():
		if h.lab {
			return ""
		}
		return RefusedLoopback
	case h.own && resolved:
		return RefusedOwnAddress
	}
	return ""
}

// listenedAt is what this node's SIP listeners say of an address.
type listenedAt struct {
	sip bool // one of them takes requests there
	own bool // it is an address of this node
	lab bool // every one is bound to loopback, and advertises no other address
}

// listenersAt looks at the listeners of every function of this node (they
// share its engine) for an address (unmapped) that a request goes to over
// a transport, as the S-CSCF's off-net checks do. This node's addresses
// are those its listeners are bound to or advertise, and every other
// address of this host (a tunnel's, another network's), where the host's
// services bound to every address listen as well. A listener bound to an
// unspecified address takes requests at every address of this host of its
// family, or of both for "::", which Go opens dual-stack. A listener takes
// only requests of its transport (hostaddr.Listens): another service may
// have its port over the other protocol.
func (e *Engine) listenersAt(ap netip.AddrPort, proto string) listenedAt {
	a, port := ap.Addr(), ap.Port()
	h := listenedAt{lab: true}
	n := 0
	for _, node := range e.Nodes() {
		for _, l := range node.Listeners() {
			n++
			b := l.Cfg.Addr.Addr().Unmap()
			adv, err := netip.ParseAddr(strings.Trim(l.Cfg.Advertise, "[]"))
			advertised := err == nil
			adv = adv.Unmap()
			h.lab = h.lab && b.IsLoopback() && (l.Cfg.Advertise == "" || advertised && adv.IsLoopback())
			ours := hostaddr.Listens(l.Cfg.Proto, proto)
			switch {
			case b.IsUnspecified():
				h.sip = h.sip || ours && l.Cfg.Addr.Port() == port && (a.Is4() || b.Is6())
			case b == a:
				h.own = true
				h.sip = h.sip || ours && l.Cfg.Addr.Port() == port
			}
			if advertised && adv == a {
				h.own = true
				h.sip = h.sip || ours && l.Port() == int(port)
			}
		}
	}
	h.lab = h.lab && n > 0
	if !h.own && !a.IsLoopback() {
		h.own = e.host.Has(a)
	}
	return h
}
