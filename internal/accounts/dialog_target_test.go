package accounts

import (
	"net/netip"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

func TestPhoneDialogTargetsFollowAnsweredFork(t *testing.T) {
	a := &Accounts{Env: &core.Env{Calls: calls.NewTable(10, "")}}
	const id = "fork@fixture"
	const privateContact = "sip:192.0.2.19:12754;transport=tls"
	key := calls.Key("accounts", id, "t")
	a.Calls.Start(&calls.Call{Key: key})
	in := proxy.NewRequest(sip.MethodInvite, "sip:desk@fixture", "<sip:caller@fixture>;tag=caller", "<sip:desk@fixture>", id, 1)
	r := &proxy.Request{In: in}
	var flows = map[string]*transport.Conn{"desk-a": {}, "desk-b": {}}
	for tag, flow := range flows {
		answer := sip.NewResponse(in, 200, "OK", tag)
		answer.Set(sip.HdrContact, "<"+privateContact+">")
		b := &proxy.Branch{Data: &Binding{}, Target: transport.Target{Proto: "TLS", Addr: netip.MustParseAddrPort("192.0.2.50:60000"), Conn: flow, ExactConn: true}}
		a.keepPhoneDialog(key, r, b, answer)
	}
	for tag, flow := range flows {
		msg := proxy.NewRequest(sip.MethodAck, privateContact, in.Get(sip.HdrFrom), "<sip:desk@fixture>;tag="+tag, id, 1)
		if dst := a.dialogTarget(msg, "t").Dst; dst == nil || !dst.ExactConn || dst.Conn != flow {
			t.Fatalf("%s did not select its own authenticated branch", tag)
		}
		for _, change := range []func(*sip.Message){
			func(m *sip.Message) { m.Set(sip.HdrFrom, "<sip:caller@fixture>;tag=other") },
			func(m *sip.Message) { m.Set(sip.HdrTo, "<sip:desk@fixture>;tag=other") },
			func(m *sip.Message) { m.Set(sip.HdrCallID, "another@fixture") },
			func(m *sip.Message) { m.Set(sip.HdrRoute, "<sip:next.example;lr>") },
			func(m *sip.Message) { m.RequestURI = "sip:elsewhere.example" },
		} {
			other := msg.Clone()
			change(other)
			if a.dialogTarget(other, "t").Dst != nil {
				t.Fatal("unrelated dialog or remote target reused a phone flow")
			}
		}
	}
}
