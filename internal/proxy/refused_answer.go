package proxy

import (
	"sync"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// replayRefusal handles a repeat without renegotiating media or sending
// a second BYE. It runs on the request worker or a bounded late worker.
func (r *Request) replayRefusal(b *Branch, tag string) bool {
	r.mu.Lock()
	ack := b.refused[tag]
	r.mu.Unlock()
	if ack == nil {
		return false
	}
	ack()
	return true
}

// ReleaseUnforwarded acknowledges and ends a trunk dialog whose INVITE
// succeeded downstream but whose SDP could not be relayed upstream. Only
// the carrier received an acceptance. Pin both requests to the actual
// vetted INVITE hop, never a network address supplied in the answer.
func (r *Request) ReleaseUnforwarded(b *Branch, resp *sip.Message, lateOffer bool, earlySeq uint32, limit int, onFull func()) {
	n, sock, dst := r.Node, b.Listener, b.Target
	if sock == nil || b.Req == nil || !b.spec.Vetted || resp.ToTag() == "" || b.Req.CallID() != resp.CallID() {
		return
	}
	d := r.CaptureDialog(b, resp)
	side := d.Callee
	// settle has already restored the hidden route set. Only routes
	// above our border entry belong on a request back to the carrier.
	if b.hide {
		side.Routes = nil
		routes := resp.Values(sip.HdrRecordRoute)
		for i, v := range routes {
			a, err := sip.ParseAddr(v)
			if err == nil && n.IsLocal(&a.URI) && a.URI.HasParam(thParam) {
				for j := i - 1; j >= 0; j-- {
					side.Routes = append(side.Routes, routes[j])
				}
				break
			}
		}
	}
	if side.Target == "" {
		side.Target = b.Req.RequestURI
	}
	request := func(method string, seq uint32) *sip.Message {
		m := NewRequest(method, side.Target, b.Req.Get(sip.HdrFrom), side.To, b.Req.CallID(), int(seq))
		for _, h := range side.Routes {
			m.Add(sip.HdrRoute, h)
		}
		return m
	}
	seq, _, ok := b.Req.CSeq()
	if !ok {
		return
	}
	ack := request(sip.MethodAck, seq)
	if lateOffer {
		if reject := sdp.RejectMedia(resp.SDP(), "0.0.0.0"); len(reject) > 0 {
			ack.SetBody("application/sdp", reject)
		}
	}
	if !n.permit(ack, dst, false, true) {
		return
	}
	ack.Prepend(sip.HdrVia, sip.FormatVia(dst.Proto, sock.Host(), sock.Port(), sip.NewBranch(), true))
	send := func() {
		if _, err := n.E.TM.Send(sock, ack.Clone(), dst); err != nil {
			n.Log.Warn("failed to acknowledge rejected carrier answer", "err", err)
		}
	}
	tag := resp.ToTag()
	r.mu.Lock()
	first := b.refused == nil
	if first {
		b.refused = make(map[string]func())
	}
	if again := b.refused[tag]; again != nil {
		r.mu.Unlock()
		again()
		return
	}
	if len(b.refused) >= max(1, limit) {
		r.mu.Unlock()
		onFull()
		return
	}
	b.refused[tag] = send
	r.mu.Unlock()
	// Preserve a winner's existing replay handler. If the first answer
	// itself failed, no later fork can reverse the upstream rejection.
	if first && b.accepted == nil && b.CT != nil {
		var mu sync.Mutex
		b.CT.RelayLater(func(m *sip.Message) {
			detach(func() {
				mu.Lock()
				defer mu.Unlock()
				if r.replayRefusal(b, m.ToTag()) {
					return
				}
				m.PopFirst(sip.HdrVia)
				if b.hide {
					if h := r.Node.E.Hider.Load(); h != nil {
						r.unhideResponse(h, m)
					}
				}
				r.ReleaseUnforwarded(b, m, lateOffer, earlySeq, limit, onFull)
			})
		})
	}
	send()
	bye := request(sip.MethodBye, max(seq, earlySeq)+1)
	if !n.permit(bye, dst, false, true) {
		return
	}
	branch := sip.NewBranch()
	bye.Prepend(sip.HdrVia, sip.FormatVia(dst.Proto, sock.Host(), sock.Port(), branch, true))
	if _, err := n.E.TL.Send(bye, branch, sock, dst, txn.ClientEvents{}); err != nil {
		n.Log.Warn("failed to release rejected carrier answer", "err", err)
	}
}
