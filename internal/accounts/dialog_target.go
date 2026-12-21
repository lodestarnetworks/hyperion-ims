package accounts

import (
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// A phone can answer an INVITE with a Contact different from its REGISTER
// (for example, a private IP address without the account's user part).
// Keep the actual branch that reached it, including its registered TLS flow.
type phoneDialog struct {
	fromTag string
	contact string
	target  transport.Target
	sock    *transport.Listener
}

func (a *Accounts) keepPhoneDialog(key string, r *proxy.Request, b *proxy.Branch, answer *sip.Message) {
	var adjust func(*proxy.Dialog)
	if _, phone := b.Data.(*Binding); phone {
		contact, err := sip.ParseAddr(answer.Get(sip.HdrContact))
		if tag := answer.ToTag(); err == nil && tag != "" {
			end := phoneDialog{r.In.FromTag(), contact.URI.String(), b.Target, b.Listener}
			// Each fork has its own remote target and may have answered on
			// a different phone behind the same NAT.
			a.Calls.Update(key, func(c *calls.Call) { c.Data["phone_dialog/"+tag] = end })
			adjust = func(d *proxy.Dialog) {
				if len(d.Callee.Routes) == 0 {
					d.Callee.Resolve = func() (transport.Target, *transport.Listener, bool) {
						return end.target, end.sock, true
					}
				}
			}
		}
	}
	a.KeepDialog(key, r, b, answer, adjust)
}

func (a *Accounts) dialogTarget(m *sip.Message, leg string) proxy.Target {
	if m.First(sip.HdrRoute) != "" {
		return proxy.Target{}
	}
	if leg == "t" && m.ToTag() != "" {
		key := calls.Key("accounts", m.CallID(), leg)
		end, ok := a.Calls.Value(key, "phone_dialog/"+m.ToTag()).(phoneDialog)
		if ok && m.FromTag() == end.fromTag && m.RequestURI == end.contact {
			return proxy.Target{Dst: &end.target, Listener: end.sock}
		}
	}
	if b := a.bindingFor(m.RequestURI); b != nil {
		if dst, sock, ok := a.target(b); ok {
			return proxy.Target{Dst: &dst, Listener: sock}
		}
	}
	return proxy.Target{}
}
