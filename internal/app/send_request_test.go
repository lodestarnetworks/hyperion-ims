package app

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// notALab makes the rig a node that is no lab: a listener (the I-CSCF's
// over TCP, which these tests do not use) advertises an address that is
// not loopback, so loopback is no place for a request but to a server a
// function is configured to use (the egress guard).
func notALab(cfg *config.Config) {
	cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "i-tcp", Proto: "tcp", Address: "127.0.0.1:24061", Advertise: "198.51.100.140"})
	cfg.ICSCF.Listeners = append(cfg.ICSCF.Listeners, "i-tcp")
}

// TestSCSCFRegEventNotifyGuarded (R8-SENDREQUEST): a reg event NOTIFY
// goes to the Contact and the route set of the SUBSCRIBE, which its
// sender wrote. In a node that is no lab, one that would go to loopback
// by either is not sent, and is counted. The P-CSCF's own subscription
// still reaches the S-CSCF.
func TestSCSCFRegEventNotifyGuarded(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, notALab)
	bob := newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := bob.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	contactSink, atContact := dialogPeer(t, "127.0.0.1:0", "contact")
	routeSink, atRoute := dialogPeer(t, "127.0.0.1:0", "route")
	core := trustSender(t) // 127.0.0.1: a core address, a network node's URI
	bobAOR := "sip:+" + bobPhone + "@" + testDomain
	refused := func() float64 {
		return promCounter(a, "ims_sip_egress_refused_total", `function="scscf"`, `reason="loopback"`)
	}
	before := refused()
	subscribe := func(callID, contact string, recordRoute ...string) {
		t.Helper()
		m := &sip.Message{Method: sip.MethodSubscribe, RequestURI: bobAOR}
		m.Headers = []sip.Header{
			{Name: sip.HdrMaxForwards, Value: "70"},
			{Name: sip.HdrFrom, Value: "<sip:" + core.Local().String() + ">;tag=w1"},
			{Name: sip.HdrTo, Value: "<" + bobAOR + ">"},
			{Name: sip.HdrCallID, Value: callID},
			{Name: sip.HdrCSeq, Value: "1 SUBSCRIBE"},
			{Name: sip.HdrEvent, Value: "reg"},
			{Name: sip.HdrExpires, Value: "600"},
			{Name: sip.HdrContact, Value: "<" + contact + ">"},
		}
		for _, rr := range recordRoute {
			m.Add(sip.HdrRecordRoute, rr)
		}
		res, err := core.Do(ctx, m, netip.MustParseAddrPort("127.0.0.1:26060"), nil)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("SUBSCRIBE %s: %v %+v", callID, err, res)
		}
	}
	subscribe("notify-by-contact@test", "sip:watcher@"+contactSink.Local().String())
	subscribe("notify-by-route@test", "sip:watcher@192.0.2.9:5060", "<sip:"+routeSink.Local().String()+";lr>")
	eventuallyApp(t, "both NOTIFYs refused", func() bool { return refused()-before == 2 })
	noneAt(t, time.Second, atContact, atRoute)

	eventuallyApp(t, "the P-CSCF watching the registration", func() bool {
		rec, _ := a.S.Reg.Get(bobAOR)
		for _, s := range rec.Subscribers {
			if s.Watcher == "sip:127.0.0.1" && s.CallID != "notify-by-contact@test" && s.CallID != "notify-by-route@test" {
				return true
			}
		}
		return false
	})
}

// TestSCSCFConfiguredSendersNotALab (R8-SENDREQUEST): the requests the
// S-CSCF sends to servers it is configured to use still reach them on
// loopback in a node that is no lab: the third-party REGISTER to the
// application server an iFC names, the trunk's REGISTER and OPTIONS, and
// the REGISTER to the SMS server (sms.name). Nothing is refused.
func TestSCSCFConfiguredSendersNotALab(t *testing.T) {
	as, atAS := dialogPeer(t, "127.0.0.67:0", "as")
	carrier, atCarrier := dialogPeer(t, "127.0.0.68:0", "carrier")
	smsServer, atSMS := dialogPeer(t, "127.0.0.69:0", "sms")
	extraIFCs.Store(`<InitialFilterCriteria><Priority>11</Priority><TriggerPoint><ConditionTypeCNF>0</ConditionTypeCNF>` +
		`<SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><Method>REGISTER</Method></SPT></TriggerPoint>` +
		`<ApplicationServer><ServerName>sip:` + as.Local().String() + `</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer></InitialFilterCriteria>`)
	t.Cleanup(func() { extraIFCs.Store("") })
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, func(cfg *config.Config) {
		notALab(cfg)
		cfg.SCSCF.ISC.Enabled = true
		cfg.SCSCF.ThirdParty = true
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.Local().String(), Transport: "udp",
			DialFormat: "e164", CLIFormat: "e164", Username: "trunkuser", Register: true, RegExpires: 600, OptionsPing: config.D(time.Second)}}
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "m", Proto: "udp", Address: "127.0.0.1:28070"})
		cfg.SMS.Enabled = true
		cfg.SMS.Listeners = []string{"m"}
		cfg.SMS.Attach = "all"
		cfg.SMS.Name = "sip:" + smsServer.Local().String()
	})
	bob := newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := bob.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what   string
		got    chan *sip.Message
		method string
	}{
		{"the third-party REGISTER at the application server", atAS, sip.MethodRegister},
		{"the REGISTER at the SMS server", atSMS, sip.MethodRegister},
		{"the trunk's REGISTER", atCarrier, sip.MethodRegister},
		{"the trunk's OPTIONS", atCarrier, sip.MethodOptions},
	} {
		if nextRequest(c.got, c.method, 5*time.Second) == nil {
			t.Errorf("%s never came", c.what)
		}
	}
	if n := promCounter(a, "ims_sip_egress_refused_total", `function="scscf"`); n != 0 {
		t.Errorf("S-CSCF requests refused: %v", n)
	}
}
