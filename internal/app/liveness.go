package app

import (
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/trace"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// answerProbes answers the liveness check's OPTIONS (internal/api,
// health.go) on a listener before the listener's function sees them. A
// probe still goes through what a phone's request goes through up to
// there: the socket, the parser, the flood guard, the transaction layer
// and the goroutine pool. But the function does not count it among the
// OPTIONS it served, and the trace, which knows probes by the same
// Call-ID, does not keep it. An IPsec protected port takes nothing from
// outside a security association, and the check does not probe it.
func (a *App) answerProbes(listener string, next transport.Handler) transport.Handler {
	if strings.HasPrefix(listener, "pcscf-ipsec-") {
		return next
	}
	return func(m *sip.Message) {
		if !isProbe(m) {
			next(m)
			return
		}
		if g := a.Engine.Guard.Load(); g != nil && !g.Allow(m) {
			return
		}
		a.TL.Receive(probeAnswerer{}, m)
	}
}

// isProbe reports whether a request is one of this process's liveness
// probes: an OPTIONS over UDP from an address of this host, with a
// Call-ID only this process makes (trace.ProbeCallID).
func isProbe(m *sip.Message) bool {
	if m.Method != sip.MethodOptions || m.Recv == nil || m.Recv.Loopback || m.Recv.Proto != "UDP" {
		return false
	}
	if src := m.Recv.Src.Addr().Unmap(); !src.IsLoopback() && src != m.Recv.Local.Addr().Unmap() {
		return false
	}
	return trace.IsProbe(m.CallID())
}

// probeAnswerer answers a probe 200 OK, and ends its transaction there.
// A finished non-INVITE server transaction is kept for 64*T1 (or
// timers.linger) to absorb the request sent again (RFC 3261 §17.2.2,
// Timer J), and a check probes every listener every few seconds: kept,
// the probes' transactions would make up most of a quiet node's server
// transactions. The prober takes the first answer to a probe and sends
// the same one again only while it has none; one that arrives after the
// transaction ended is a new transaction, answered the same way. Other
// requests keep their transactions as long as before.
type probeAnswerer struct{}

func (probeAnswerer) HandleRequest(st *txn.ServerTx) {
	_ = st.Respond(sip.NewResponse(st.Req, 200, "OK", st.ToTag()))
	st.Terminate()
}

func (probeAnswerer) HandleAck(*sip.Message) {}
