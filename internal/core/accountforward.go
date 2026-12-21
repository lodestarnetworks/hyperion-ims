package core

import (
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

const noForwardKey = "accounts.block_forwarding"
const ForwardingUnavailable = "Home voice forwarding unavailable"

// RatedForwardingBlocked uses the local account directory, keyed by the
// authenticated caller or the terminating account selected by routing.
func (e *Env) RatedForwardingBlocked(number string) bool {
	if number == "" || !e.Cfg().Accounts.BlockRatedForwarding {
		return false
	}
	rated, ok := e.Accounts().(interface{ Rated(string) bool })
	return ok && rated.Rated(number)
}

// RestrictAccountForwarding remembers the policy for the life of the
// account leg. External SIP headers cannot assert or clear that decision.
func (e *Env) RestrictAccountForwarding(key string, r *proxy.Request) {
	e.Calls.Update(key, func(c *calls.Call) { c.Data[noForwardKey] = true })
	BlockAccountRedirects(r)
}

func (e *Env) AccountCallForwardingBlocked(callID string) bool {
	if callID == "" {
		return false
	}
	return e.Calls.Value(calls.Key("accounts", callID, "o"), noForwardKey) == true ||
		e.Calls.Value(calls.Key("accounts", callID, "t"), noForwardKey) == true
}

// BlockAccountRedirects turns each redirect into a final refusal before
// fork selection or an upstream application can follow the Contact.
func BlockAccountRedirects(r *proxy.Request) {
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			resp.StatusCode, resp.Reason = 403, ForwardingUnavailable
			resp.Del(sip.HdrContact)
		}
		return prev == nil || prev(b, resp)
	}
}
