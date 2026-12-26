package tas

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// The TAS sits on the ISC interface (TS 24.229 §5.7, TS 24.173): an
// S-CSCF sends it a subscriber's requests and names the served user and
// the session case (P-Served-User, RFC 5502; Kamailio's ISC mark; the
// ;orig Route parameter). Those say who the call is for, so only a sender
// inside the IMS core is believed: this node's own functions, the
// network's other signalling nodes (proxy.Engine.FromCore) and the S-CSCF
// the TAS sends its own calls to (tas.scscf, when written as an address).
// Anyone else could name any subscriber and change their services, open
// their mailbox or have the TAS relay a call wherever they like. Outside
// the core only two kinds of request are served: those in one of the
// TAS's own dialogs (found by the unguessable user part of its Contact)
// and the FreeSWITCH-style requests of tas.legacy_sources.

// fromCore reports whether a request came from inside the IMS core.
func (t *TAS) fromCore(m *sip.Message) bool {
	if t.Node == nil || t.Node.E == nil {
		return false
	}
	if t.Node.E.FromCore(m) {
		return true
	}
	if m.Recv == nil {
		return false
	}
	u, err := sip.ParseURI(strings.Trim(strings.TrimSpace(t.Cfg().TAS.SCSCF), "<>"))
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(strings.Trim(u.Host, "[]"))
	return err == nil && ip.Unmap() == m.Recv.Src.Addr().Unmap()
}

// refusedLog limits the warnings about refused senders to one every ten
// seconds: a scanner must not fill the log.
var refusedLog atomic.Int64

// refuseOutsideCore answers a request the TAS does not take from outside
// the IMS core.
func (t *TAS) refuseOutsideCore(r *proxy.Request) {
	now := time.Now().UnixNano()
	if last := refusedLog.Load(); now-last > int64(10*time.Second) && refusedLog.CompareAndSwap(last, now) {
		src := ""
		if r.In.Recv != nil {
			src = r.In.Recv.Src.String()
		}
		t.Log.Warn("TAS refused a request from outside the IMS core; list the S-CSCFs that use this TAS in sip_guard.trusted",
			"method", r.In.Method, "src", src)
	}
	r.Reply(403, "Forbidden", nil)
}

// errNotCore is the refusal of a next hop outside the IMS core, by
// inDialogHop for a request the TAS relays and by ownHop for one it sends.
var errNotCore = errors.New("tas: the next hop is outside the IMS core")

// inDialogHop checks where a request in a dialog the TAS proxies goes on
// to, its own Route entry taken off (routedOn), and returns the target to
// forward it by: the destinations its next hop resolves to under the
// egress guard (proxy.Node.NextHops, which rewrites m for a strict
// router), pinned. Every route set the TAS is in has an S-CSCF entry on
// each side of the TAS's own: the S-CSCF record-routes the request it
// hands an application server and every request it sends on after the
// odi return, so the next hop is in the IMS core (coreHops). A handset
// behind a P-CSCF that does not check the route set it writes, as an
// older node's does not, can put any entry after the TAS's: a request is
// not relayed outside the core by it (errNotCore, counted and logged).
func (t *TAS) inDialogHop(ctx context.Context, n *proxy.Node, m *sip.Message) (proxy.Target, error) {
	keep, dsts, err := t.coreHops(ctx, n, m)
	if err != nil {
		return proxy.Target{}, err
	}
	if len(keep) == 0 {
		kind := "route_not_core"
		if m.Method == sip.MethodAck {
			kind = "ack_route_not_core"
		}
		if t.M != nil {
			t.M.Sessions.With("tas", "dialog", kind).Inc()
		}
		if refused, ok := t.notCoreLog.skip(time.Now()); ok {
			t.Log.Warn("TAS refused to relay a request in a dialog: the Route after its own entry leads outside the IMS core",
				"method", m.Method, "dst", dsts[0].Addr.String(), "refused", refused)
		}
		return proxy.Target{}, errNotCore
	}
	return proxy.Target{Dst: &keep[0], DstAlts: keep[1:]}, nil
}

// ownHop is where a request the TAS itself sends towards the callee of a
// call it proxies goes first: a BYE that cuts a rated call off, or the
// re-INVITE, ACK, NOTIFY and BYE of a transfer; and the ACK, BYE and
// re-INVITE of a call it makes (invite), such as the call to a transfer's
// target, a conference's dial-out or an application's (dialog.coreOnly).
// Their route set is the one the callee's 2xx gave (RFC 3261 §12.1.2, as
// proxy.Request.CaptureDialog or established records it), whose first
// entry is the S-CSCF's as the callee echoed it: no node checks it in a
// response, so a callee behind an older P-CSCF, or a carrier, can rewrite
// it, or drop it to have its Contact used. Like a request the TAS relays
// (inDialogHop), one it sends goes only into the IMS core, to the first
// destination coreHops keeps, pinned; with none it is not sent
// (errNotCore, counted and logged).
func (t *TAS) ownHop(ctx context.Context, m *sip.Message) (transport.Target, error) {
	keep, dsts, err := t.coreHops(ctx, t.Node, m)
	if err != nil {
		return transport.Target{}, err
	}
	if len(keep) == 0 {
		if t.M != nil {
			t.M.Sessions.With("tas", "dialog", "own_route_not_core").Inc()
		}
		if refused, ok := t.ownNotCoreLog.skip(time.Now()); ok {
			t.Log.Warn("TAS did not send a request of its own towards the callee of a call: the route the callee's answer gave leads outside the IMS core",
				"method", m.Method, "dst", dsts[0].Addr.String(), "refused", refused)
		}
		return transport.Target{}, errNotCore
	}
	return keep[0], nil
}

// capture records the dialog a 2xx establishes in a call the TAS proxies
// (proxy.Request.CaptureDialog), with the node's requests towards the
// callee, such as proxy.Node.Terminate's BYE, held to ownHop: each goes to
// the destination ownHop pins, or, with none in the IMS core, is not sent,
// as when the callee does not answer.
func (t *TAS) capture(r *proxy.Request, b *proxy.Branch, resp *sip.Message) *proxy.Dialog {
	d := r.CaptureDialog(b, resp)
	callee, callID := d.Callee, d.CallID
	d.Callee.Resolve = func() (transport.Target, *transport.Listener, bool) {
		m := proxy.NewRequest(sip.MethodBye, callee.Target, callee.From, callee.To, callID, int(callee.CSeq))
		for _, rt := range callee.Routes {
			m.Add(sip.HdrRoute, rt)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		dst, err := t.ownHop(ctx, m)
		return dst, nil, err == nil
	}
	return d
}

// coreHops resolves the next hop of a request in a dialog under the egress
// guard (proxy.Node.NextHops, which rewrites m for a strict router) and
// keeps, in order, the destinations in the IMS core: a SIP server of the
// core (proxy.Engine.CoreSIP, which takes a core address at tas.scscf's
// port as well), or a destination tas.scscf itself resolves to, matched by
// address and port. The latter is the S-CSCF the TAS sends its own calls
// to, such as a node of the S-CSCF pool the name gives that is outside
// this node's core set, and nothing else at that address. dsts is what the
// next hop resolved to.
func (t *TAS) coreHops(ctx context.Context, n *proxy.Node, m *sip.Message) (keep, dsts []transport.Target, err error) {
	dsts, err = n.NextHops(ctx, m, proxy.Target{})
	if err != nil {
		return nil, nil, err
	}
	var ports []uint16
	scscf, cfgErr := sip.ParseURI(strings.Trim(strings.TrimSpace(t.Cfg().TAS.SCSCF), "<>"))
	if cfgErr == nil {
		ports = append(ports, uint16(scscf.PortOrDefault()))
	}
	var configured []transport.Target
	looked := false
	keep = make([]transport.Target, 0, len(dsts))
	for _, d := range dsts {
		if !n.E.CoreSIP(d, ports...) {
			if !looked && cfgErr == nil {
				configured, _ = n.E.Res.ResolveKey(ctx, &scscf, "UDP", m.CallID())
				looked = true
			}
			if !slices.ContainsFunc(configured, func(c transport.Target) bool { return c.Addr == d.Addr }) {
				continue
			}
		}
		keep = append(keep, d)
	}
	return keep, dsts, nil
}
