package accounts

import (
	"context"
	"net/netip"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// Two forks of a call answer from one private Contact, each on its own
// flow: a request in one fork's dialog goes to that fork's flow, whatever
// Route or Request-URI it carries (the Route is written again from the
// dialog's record), and another Call-ID or tag is no dialog of this node.
func TestPhoneDialogTargetsFollowAnsweredFork(t *testing.T) {
	a := &Accounts{Env: &core.Env{Calls: calls.NewTable(10, "")}}
	const id = "fork@fixture"
	const privateContact = "sip:192.0.2.19:12754;transport=tls"
	key := calls.Key("accounts", id, "t")
	a.Calls.Start(&calls.Call{Key: key})
	in := proxy.NewRequest(sip.MethodInvite, "sip:desk@fixture", "<sip:caller@fixture>;tag=caller", "<sip:desk@fixture>", id, 1)
	ds := a.keepDialogs(key, newDialogSet("t", id, "caller", "desk", true, party{core: true}))
	r := &proxy.Request{In: in}
	var flows = map[string]*transport.Conn{"desk-a": {}, "desk-b": {}}
	for tag, flow := range flows {
		answer := sip.NewResponse(in, 200, "OK", tag)
		answer.Set(sip.HdrContact, "<"+privateContact+">")
		b := &proxy.Branch{Data: &Binding{User: "desk", Contact: privateContact},
			Target: transport.Target{Proto: "TLS", Addr: netip.MustParseAddrPort("192.0.2.50:60000"), Conn: flow, ExactConn: true}}
		a.noteAnswer(ds, b, answer)
		a.keepPhoneDialog(key, r, b, answer)
	}
	for tag, flow := range flows {
		msg := proxy.NewRequest(sip.MethodAck, privateContact, in.Get(sip.HdrFrom), "<sip:desk@fixture>;tag="+tag, id, 1)
		for _, change := range []func(*sip.Message){
			func(*sip.Message) {},
			func(m *sip.Message) { m.Set(sip.HdrRoute, "<sip:next.example;lr>") },
			func(m *sip.Message) { m.RequestURI = "sip:elsewhere.example" },
		} {
			m := msg.Clone()
			change(m)
			found := a.dialogOf("t", m)
			if found != ds {
				t.Fatalf("%s: the call's dialog was not found", tag)
			}
			_, to, toCallee, known := found.ends(m.FromTag(), m.ToTag())
			if !known || !toCallee {
				t.Fatalf("%s: the answering fork is not a callee of the call", tag)
			}
			tg, code, _, _ := a.hopTo(context.Background(), to, m)
			if code != 0 || tg.Dst == nil || !tg.Dst.ExactConn || tg.Dst.Conn != flow {
				t.Fatalf("%s did not select its own authenticated branch", tag)
			}
			if m.Has(sip.HdrRoute) {
				t.Fatalf("%s: the request kept a Route the dialog does not have: %q", tag, m.Get(sip.HdrRoute))
			}
		}
		for _, change := range []func(*sip.Message){
			func(m *sip.Message) { m.Set(sip.HdrFrom, "<sip:caller@fixture>;tag=other") },
			func(m *sip.Message) { m.Set(sip.HdrTo, "<sip:desk@fixture>;tag=other") },
			func(m *sip.Message) { m.Set(sip.HdrCallID, "another@fixture") },
		} {
			other := msg.Clone()
			change(other)
			if found := a.dialogOf("t", other); found != nil {
				if _, _, _, known := found.ends(other.FromTag(), other.ToTag()); known {
					t.Fatal("an unrelated dialog reused a phone flow")
				}
			}
		}
	}
}
