package app

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestSCSCFODIFromOutside: the token in the Route the S-CSCF gives an
// application server resumes the served user's originating session when
// the request comes back from the core; replayed from anywhere else it
// does not, so an outsider who learns a token cannot place calls as the
// subscriber (ODI-1).
func TestSCSCFODIFromOutside(t *testing.T) {
	as, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(as.Close)
	seen := make(chan *sip.Message, 4)
	as.SetHandler(func(m *sip.Message) {
		if m.StatusCode == 0 && m.Method == sip.MethodInvite {
			select {
			case seen <- m:
			default:
			}
			as.Respond(m, 486, "Busy Here", "")
		}
	})
	extraIFCs.Store(`<InitialFilterCriteria><Priority>5</Priority><TriggerPoint><ConditionTypeCNF>0</ConditionTypeCNF>` +
		`<SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><Method>INVITE</Method></SPT>` +
		`<SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><SessionCase>0</SessionCase></SPT></TriggerPoint>` +
		`<ApplicationServer><ServerName>sip:` + as.Local().String() + `</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer></InitialFilterCriteria>`)
	t.Cleanup(func() { extraIFCs.Store("") })
	carrier, err := ua.Listen("127.0.0.2:0")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2: %v", err)
	}
	t.Cleanup(carrier.Close)
	atCarrier := make(chan *sip.Message, 8)
	carrier.SetHandler(func(m *sip.Message) {
		if m.StatusCode == 0 && m.Method == sip.MethodInvite {
			atCarrier <- m
			carrier.Respond(m, 486, "Busy Here", "")
		}
	})
	outside, err := ua.Listen("127.0.0.65:0")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.65: %v", err)
	}
	t.Cleanup(outside.Close)
	hss := &fakeHSS{}
	hss.start(t)
	_, newUE := startIMS(t, hss, func(c *config.Config) {
		c.SCSCF.ISC.Enabled = true
		c.Routing.Trunks = []config.Trunk{{ID: "a", Name: "Carrier", Enabled: true, Address: carrier.Local().String(),
			Transport: "udp", DialFormat: "e164", CLIFormat: "e164"}}
		c.Routing.Rules = []config.Rule{{ID: "uk", Name: "UK", Priority: 100, Enabled: true,
			Match: config.Match{Direction: "originating", Prefixes: []string{"44"}}, Action: "route", Trunks: []string{"a"}}}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	alice := newUE("001010000000001")
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := alice.Call(ctx, "tel:+442079460000"); err == nil {
		t.Fatal("the application server's 486 did not end the call")
	}
	var atAS *sip.Message
	select {
	case atAS = <-seen:
	case <-ctx.Done():
		t.Fatal("the INVITE never reached the application server")
	}
	var back string
	for _, rt := range atAS.Values(sip.HdrRoute) {
		if strings.Contains(rt, ";odi=") {
			back = rt
		}
	}
	if back == "" {
		t.Fatalf("no route back to the S-CSCF in %q", atAS.Values(sip.HdrRoute))
	}
	scscf := netip.MustParseAddrPort("127.0.0.1:26060") // startIMS's S-CSCF
	// replay is the request as the application server would send it on.
	replay := func(callID string) *sip.Message {
		m := &sip.Message{Method: sip.MethodInvite, RequestURI: atAS.RequestURI}
		m.Headers = []sip.Header{{Name: sip.HdrMaxForwards, Value: "69"}, {Name: sip.HdrRoute, Value: back},
			{Name: sip.HdrFrom, Value: atAS.Get(sip.HdrFrom)}, {Name: sip.HdrTo, Value: atAS.Get(sip.HdrTo)},
			{Name: sip.HdrCallID, Value: callID}, {Name: sip.HdrCSeq, Value: "1 INVITE"},
			{Name: sip.HdrContact, Value: atAS.Get(sip.HdrContact)}}
		m.SetBody("application/sdp", pcmaSDP(41600))
		return m
	}
	// From the core the session goes on to the carrier the rules name.
	if res, err := as.Do(ctx, replay("odi-core@test"), scscf, nil); err != nil || res.StatusCode != 486 {
		t.Fatalf("the application server's request: %v %v", res, err)
	}
	select {
	case <-atCarrier:
	case <-time.After(2 * time.Second):
		t.Fatal("the application server's request did not resume the session")
	}
	// From outside it does not.
	res, err := outside.Do(ctx, replay("odi-outside@test"), scscf, nil)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-atCarrier:
		t.Fatalf("a request from outside the core resumed the session: the carrier got %s (%d)", m.CallID(), res.StatusCode)
	case <-time.After(time.Second):
	}
	if res.StatusCode < 300 {
		t.Fatalf("the request from outside the core was answered %d", res.StatusCode)
	}
}
