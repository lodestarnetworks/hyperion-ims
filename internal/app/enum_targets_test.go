package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestENUMTargetsChecked: the SIP URI ENUM gives for another network's
// number is a DNS answer, which this network does not choose. The S-CSCF
// checks it as a URI routed by DNS and pins the call to the addresses it
// checked. One at a carrier's address (a carrier is reached through the
// routing rules, with their barring and charging) or at an address no SIP
// server has leaves the number to the routing rules, as an ENUM answer of
// no use does (R7-ENUM).
func TestENUMTargetsChecked(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	carrier := newCarrier(t)
	// The network a number has moved to over IP.
	other, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Close)
	reached := make(chan *sip.Message, 4)
	other.SetHandler(func(m *sip.Message) {
		switch m.Method {
		case sip.MethodInvite:
			reached <- m
			resp := sip.NewResponse(m, 200, "OK", "other1")
			for _, v := range m.GetAll(sip.HdrRecordRoute) {
				resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: v})
			}
			resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrContact, Value: "<sip:other@" + other.Local().String() + ">"})
			resp.SetBody("application/sdp", pcmaSDP(42000))
			_ = other.Send(resp, m.Recv.Src)
		case sip.MethodAck:
		default:
			other.Respond(m, 200, "OK", "")
		}
	})
	dns, _ := enumServer(t, map[string][2]string{
		"442079460021": {"E2U+sip", `!^(.*)$!sip:\1@` + carrier.tr.Local().String() + `;x-enum!`},
		"442079460022": {"E2U+sip", `!^(.*)$!sip:\1@240.0.0.1;x-enum!`},
		"442079460023": {"E2U+sip", `!^(.*)$!sip:\1@` + other.Local().String() + `;user=phone!`},
	})
	_, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.Routing.Trunks = []config.Trunk{{ID: "plain", Name: "plain", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp",
			DialFormat: "e164", CLIFormat: "e164"}}
		cfg.Routing.Rules = []config.Rule{{ID: "pstn", Name: "pstn", Enabled: true, Priority: 100,
			Match: config.Match{Direction: "originating"}, Action: "route", Trunks: []string{"plain"}}}
		cfg.Routing.ENUM = config.ENUM{Enabled: true, Suffixes: []string{"e164.test"}, Servers: []string{dns}, Timeout: config.D(time.Second)}
	})
	alice := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	call := func(what, target string) {
		t.Helper()
		cctx, ccancel := context.WithTimeout(ctx, 10*time.Second)
		defer ccancel()
		dlg, res, err := alice.Call(cctx, target)
		if err != nil {
			t.Fatalf("%s: %v %+v", what, err, res)
		}
		if bye, err := alice.Hangup(cctx, dlg); err != nil || bye.StatusCode != 200 {
			t.Fatalf("%s: BYE %v %+v", what, err, bye)
		}
	}

	for _, tc := range []struct{ what, number string }{
		{"ENUM gives a carrier's address", "442079460021"},
		{"ENUM gives an address no SIP server has", "442079460022"},
	} {
		before := carrier.inviteCount()
		call(tc.what, "tel:+"+tc.number)
		inv := carrier.lastInvite()
		if carrier.inviteCount() != before+1 || inv == nil {
			t.Fatalf("%s: the routing rules did not take the call to the carrier", tc.what)
		}
		if ru := inv.RequestURI; strings.Contains(ru, "x-enum") || !strings.HasPrefix(ru, "sip:"+tc.number+"@") {
			t.Fatalf("%s: at the carrier as %s, want the routing rules' Request-URI", tc.what, ru)
		}
	}
	select {
	case inv := <-reached:
		t.Fatalf("a call reached the number's own network: %s", inv.RequestURI)
	default:
	}

	// ENUM's URI at an address a call may go to: the call goes there.
	before := carrier.inviteCount()
	call("ENUM gives the number's own network", "tel:+442079460023")
	select {
	case inv := <-reached:
		if !strings.HasPrefix(inv.RequestURI, "sip:+442079460023@"+other.Local().String()) {
			t.Fatalf("at the number's own network: %s", inv.RequestURI)
		}
	default:
		t.Fatal("the call did not reach the address ENUM gave")
	}
	if carrier.inviteCount() != before {
		t.Fatal("a number with a usable SIP address in ENUM went to a carrier")
	}
}
