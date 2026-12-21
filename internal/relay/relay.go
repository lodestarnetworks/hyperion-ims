// Package relay is a plain stateful record-routing proxy on the Hyperion
// engine (Kamailio's "record_route(); t_relay();"). It benchmarks the SIP
// engine against other proxies with identical routing logic, and doubles as
// a minimal ISC application server in lab setups (it accepts third-party
// REGISTER and returns sessions to the S-CSCF along their Route set).
package relay

import (
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Relay forwards every request to its Request-URI (or along its Route set).
type Relay struct{}

// Name implements proxy.Function.
func (Relay) Name() string { return "relay" }

// OnRequest implements proxy.Function.
func (Relay) OnRequest(r *proxy.Request) {
	if r.In.Method == sip.MethodRegister && !r.Out.Has(sip.HdrRoute) {
		resp := r.Response(200, "OK")
		for _, c := range r.In.GetAll(sip.HdrContact) {
			resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrContact, Value: c})
		}
		r.Send(resp)
		return
	}
	r.ForwardOrFail(proxy.Target{RecordRoute: !r.IsInDialog()})
}

// OnAck implements proxy.Function.
func (Relay) OnAck(a *proxy.Ack) { _ = a.Forward(proxy.Target{}) }
