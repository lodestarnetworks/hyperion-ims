package accounts

import (
	"net/netip"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// vouchTransfer writes, on a subsequent request this function relays
// (out), what it says of the request's sender in core.HdrAccount. The TAS
// carries out a REFER as the transfer of the Home Voice account its call
// serves only on this function's word that the account's own phone sent
// it (core.Env.SignTransfer): this function relays a subsequent request
// only from a party of its dialog, from where that party is (sentBy), and
// knows which side is the phone, where the tags say only what their
// sender wrote. So a REFER in a call from a phone, relayed to the core,
// gets the proof for the phone's account, bound to the REFER's Call-ID,
// From tag and method, when it came on the phone's own flow (ownFlow).
// Whatever a phone or a carrier wrote in the header is removed, and
// nothing in it reaches a phone or a carrier; between the network's own
// nodes (for a phone registered at another node of the cluster) it is
// left as it is. A REFER relayed to a carrier that delivered the call
// straight to this function (accounts.trusted) passes no TAS, and gets no
// proof.
func (a *Accounts) vouchTransfer(out *sip.Message, ds *dialogSet, from, to party) {
	if !from.phone && !to.phone && to.core && a.fromCore(out) {
		return
	}
	out.Del(core.HdrAccount)
	if !from.phone || to.phone || !to.core || out.Method != sip.MethodRefer || !ds.call || a.Env == nil || a.Users == nil {
		return
	}
	if !a.ownFlow(from, out) {
		return
	}
	if u, ok := a.Users.Get(from.user); ok && u.Enabled && u.Number != "" {
		out.Set(core.HdrAccount, a.SignTransfer(u.Number, out))
	}
}

// ownFlow reports whether a request came on a phone's own flow: on the
// connection the dialog was set up on, or the one its account's
// registration of the phone's Contact holds now; over a datagram
// transport, from the exact address and port of either (a phone its NAT
// gave a new port registers from it). sentBy believes a phone from its
// address alone, which every device behind the same NAT shares, and the
// leg of a request is chosen by a Route parameter its sender writes: so a
// caller sharing the address of the account it called could otherwise
// send a REFER along the account's leg with the tags swapped.
func (a *Accounts) ownFlow(p party, m *sip.Message) bool {
	rv := m.Recv
	if !p.phone || rv == nil || rv.Loopback {
		return false
	}
	unmap := func(ap netip.AddrPort) netip.AddrPort { return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()) }
	conn, _ := rv.Conn.(*transport.Conn)
	src := unmap(rv.Src)
	on := func(proto string, addr netip.AddrPort, c *transport.Conn) bool {
		if conn != nil || c != nil {
			return c == conn
		}
		return addr.IsValid() && strings.EqualFold(proto, rv.Proto) && unmap(addr) == src
	}
	if on(p.flow.Proto, p.flow.Addr, p.flow.Conn) {
		return true
	}
	if p.bindContact == "" {
		return false
	}
	b := a.bindingOf(p.user, p.bindContact)
	if b == nil {
		return false
	}
	ap, err := netip.ParseAddrPort(b.Received)
	if err != nil {
		ap = netip.AddrPort{}
	}
	return on(b.Proto, ap, b.flow)
}

// blockedReferReason is the reason phrase of the 403 refusing a REFER in a
// call with a Home Voice account whose rated calls may not be forwarded
// (inDialog), sent by from, the party of the REFER's dialog it came from
// (sentBy): core.ForwardingUnavailable, which says why, only to that
// account's own phone, sending it on its own flow (ownFlow), as
// vouchTransfer vouches for a phone's REFER. The call's other party, or
// another device behind the phone's NAT, gets a plain Forbidden, as for a
// REFER refused in any account's call, and learns nothing of the
// account's rating from it. The REFER is refused either way. Anyone who
// is no party of the dialog never gets here: it is refused before, as in
// any account's call (481 when the REFER names no dialog of this node,
// 403 "Forbidden (not a party of this dialog)" when it comes from
// elsewhere).
func (a *Accounts) blockedReferReason(r *proxy.Request, from party) string {
	if a.Users == nil || !a.ownFlow(from, r.In) {
		return "Forbidden"
	}
	if u, ok := a.Users.Get(from.user); ok && u.Rated && a.Cfg().Accounts.BlockRatedForwarding {
		return core.ForwardingUnavailable
	}
	return "Forbidden"
}
