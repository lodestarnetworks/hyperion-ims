package scscf

import (
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// stripDialogAccount removes core.HdrAccount from a subsequent request
// (out, as received: in) that comes from outside the core, or that
// crosses this node's edge (edgeEntry), as stripOutside does for initial
// requests. The header is the word of a function of the network about
// the request's sender: the accounts function's account assertion, or a
// transfer proof, the accounts function's or a P-CSCF's, which the TAS
// carries out a REFER on (core.Env.SignTransfer). What a carrier or
// another network writes there is not that word, and the word goes to no
// carrier. Between the network's own nodes the header stays: a proof
// reaches the TAS through this node.
func (s *SCSCF) stripDialogAccount(in, out *sip.Message, popped []sip.Addr) {
	if !s.Node.E.FromCore(in) || edgeEntry(popped) {
		out.Del(core.HdrAccount)
	}
}

// edgeEntry reports whether a request came through an entry this node
// put on a carrier's or an external platform's side of a dialog: a trunk
// crossing, an anchored inbound call (ingress) or a voicemail platform
// (vm). Such a request comes from that side or goes to it.
func edgeEntry(popped []sip.Addr) bool {
	for _, p := range popped {
		if p.URI.HasParam("trunk") || p.URI.HasParam("ingress") || p.URI.HasParam("vm") {
			return true
		}
	}
	return false
}
