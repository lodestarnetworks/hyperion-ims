package app

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// noInternal fails when a header shows an internal address: the P-CSCF's
// port, or a handset's.
func noInternal(t *testing.T, what string, m *sip.Message, ports ...string) {
	t.Helper()
	for _, h := range []string{sip.HdrVia, sip.HdrRecordRoute, sip.HdrContact, sip.HdrRoute, sip.HdrPath, sip.HdrUserAgent, sip.HdrServer} {
		for _, v := range m.Values(h) {
			for _, p := range ports {
				if strings.Contains(v, ":"+p) {
					t.Fatalf("%s: %s shows an internal address: %s", what, h, v)
				}
			}
		}
	}
}

// TestTopologyHiding: a carrier marked for topology hiding sees only the
// S-CSCF, in both directions, and calls still connect and clear from
// either end.
func TestTopologyHiding(t *testing.T) {
	carrier := newCarrier(t)
	hss := &fakeHSS{}
	hss.start(t)
	_, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp",
			DialFormat: "e164", CLIFormat: "e164", InboundIPs: []string{"127.0.0.2/32"}, TopologyHiding: true}}
		cfg.Routing.Rules = []config.Rule{{ID: "pstn", Name: "PSTN", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"},
			Action: "route", Trunks: []string{"carrier"}}}
	})
	alice := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	// Out to the carrier.
	dlg, res, err := alice.Call(ctx, "tel:+442079460000")
	if err != nil {
		t.Fatalf("call out: %v %+v", err, res)
	}
	inv := carrier.lastInvite()
	if inv == nil {
		t.Fatal("the carrier got no INVITE")
	}
	if n := len(inv.Values(sip.HdrVia)); n != 1 {
		t.Fatalf("the carrier sees %d Via headers: %v", n, inv.Values(sip.HdrVia))
	}
	if rr := inv.Values(sip.HdrRecordRoute); len(rr) != 1 || !strings.Contains(rr[0], ";th=") {
		t.Fatalf("Record-Route to the carrier: %v", rr)
	}
	if c := inv.Get(sip.HdrContact); !strings.Contains(c, "thig@") {
		t.Fatalf("Contact to the carrier: %s", c)
	}
	noInternal(t, "INVITE to the carrier", inv, "25060", "24060")
	// The carrier clears the call: its BYE follows what it was shown.
	bye := &sip.Message{Method: sip.MethodBye, RequestURI: sip.StripAngle(inv.Get(sip.HdrContact))}
	to, _ := sip.ParseAddr(inv.Get(sip.HdrFrom))
	from, _ := sip.ParseAddr(inv.Get(sip.HdrTo))
	bye.Headers = []sip.Header{{Name: sip.HdrMaxForwards, Value: "70"}, {Name: sip.HdrFrom, Value: from.String() + ";tag=carrier"},
		{Name: sip.HdrTo, Value: to.String()}, {Name: sip.HdrCallID, Value: inv.CallID()}, {Name: sip.HdrCSeq, Value: "1 BYE"}}
	for _, v := range inv.Values(sip.HdrRecordRoute) {
		bye.Headers = append(bye.Headers, sip.Header{Name: sip.HdrRoute, Value: v})
	}
	rrURI, _ := sip.ParseAddr(inv.Values(sip.HdrRecordRoute)[0])
	dst := netip.MustParseAddrPort(sip.HostPort(rrURI.URI.Host, rrURI.URI.PortOrDefault()))
	if resp, err := carrier.tr.Do(ctx, bye, dst, nil); err != nil || resp.StatusCode != 200 {
		t.Fatalf("carrier's BYE: %v %+v", err, resp)
	}
	select {
	case <-dlg.Ended:
	case <-time.After(3 * time.Second):
		t.Fatal("the handset did not get the carrier's BYE")
	}
	// In from the carrier: the answer it gets shows the S-CSCF only.
	in := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:+447700900101@" + testDomain + ";user=phone"}
	in.Headers = []sip.Header{{Name: sip.HdrMaxForwards, Value: "70"}, {Name: sip.HdrFrom, Value: "<sip:+442079460000@carrier.example>;tag=c2"},
		{Name: sip.HdrTo, Value: "<sip:+447700900101@carrier.example>"}, {Name: sip.HdrCallID, Value: "thig-in@carrier"},
		{Name: sip.HdrCSeq, Value: "1 INVITE"}, {Name: sip.HdrContact, Value: "<sip:c@" + carrier.tr.Local().String() + ">"}}
	in.SetBody("application/sdp", pcmaSDP(41600))
	resp, err := carrier.tr.Do(ctx, in, netip.MustParseAddrPort("127.0.0.1:26060"), nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("call in: %v %+v", err, resp)
	}
	if c := resp.Get(sip.HdrContact); !strings.Contains(c, "thig@") {
		t.Fatalf("Contact in the answer to the carrier: %s", c)
	}
	if rr := resp.Values(sip.HdrRecordRoute); len(rr) != 1 || !strings.Contains(rr[0], ";th=") {
		t.Fatalf("Record-Route in the answer to the carrier: %v", rr)
	}
	noInternal(t, "answer to the carrier", resp, "25060", "24060")
	// Its BYE reaches the handset.
	aliceDlg := alice.Dialog("thig-in@carrier")
	if aliceDlg == nil {
		t.Fatal("the handset has no dialog for the incoming call")
	}
	bye2 := &sip.Message{Method: sip.MethodBye, RequestURI: sip.StripAngle(resp.Get(sip.HdrContact))}
	bye2.Headers = []sip.Header{{Name: sip.HdrMaxForwards, Value: "70"}, {Name: sip.HdrFrom, Value: "<sip:+442079460000@carrier.example>;tag=c2"},
		{Name: sip.HdrTo, Value: resp.Get(sip.HdrTo)}, {Name: sip.HdrCallID, Value: "thig-in@carrier"}, {Name: sip.HdrCSeq, Value: "2 BYE"},
		{Name: sip.HdrRoute, Value: resp.Values(sip.HdrRecordRoute)[0]}}
	if r2, err := carrier.tr.Do(ctx, bye2, netip.MustParseAddrPort("127.0.0.1:26060"), nil); err != nil || r2.StatusCode != 200 {
		t.Fatalf("carrier's BYE for the incoming call: %v %+v", err, r2)
	}
	select {
	case <-aliceDlg.Ended:
	case <-time.After(3 * time.Second):
		t.Fatal("the handset did not get the BYE for the incoming call")
	}
}
