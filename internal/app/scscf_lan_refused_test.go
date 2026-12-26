package app

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestSCSCFLANRefusedCounted: a carrier's in-dialog request whose next
// hop is a host of the core's networks that is not the core's (a unique
// local address here) is refused, as before, and counted apart, as
// ims_sessions_total{function="scscf",leg="dialog",result="lan_refused"}:
// another node of the core that the core's addresses lack is refused so
// too. A request refused for another reason, loopback or an address no
// SIP server has, is still counted target_refused (R9-LAN-COUNT).
func TestSCSCFLANRefusedCounted(t *testing.T) {
	carrier, err := ua.Listen("127.0.0.2:0")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2: %v", err)
	}
	t.Cleanup(carrier.Close)
	// Where a request refused on loopback would have gone.
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sink.Close() })
	hss := &fakeHSS{}
	hss.start(t)
	a, _ := startIMS(t, hss, func(c *config.Config) {
		notLab(c)
		c.Routing.Trunks = []config.Trunk{{ID: "a", Name: "Carrier", Enabled: true, Address: carrier.Local().String(),
			InboundIPs: []string{carrier.Local().String()}, Transport: "udp", DialFormat: "e164", CLIFormat: "e164"}}
	})
	scscf := netip.MustParseAddrPort("127.0.0.1:26060")
	count := func(result string) uint64 { return a.S.M.Sessions.With("scscf", "dialog", result).Value() }
	info := func(hop string) *sip.Message {
		m := &sip.Message{Method: sip.MethodInfo, RequestURI: "sip:x@192.0.2.80:5070"}
		m.Add(sip.HdrMaxForwards, "70")
		m.Add(sip.HdrRoute, "<sip:127.0.0.1:26060;lr;trunk=a>")
		m.Add(sip.HdrRoute, hop)
		m.Add(sip.HdrFrom, "<sip:+442079460000@carrier.example>;tag=c")
		m.Add(sip.HdrTo, "<sip:+"+alicePhone+"@"+testDomain+">;tag=t")
		m.Add(sip.HdrCallID, sip.NewCallID(""))
		m.Add(sip.HdrCSeq, "2 INFO")
		return m
	}
	for _, tc := range []struct {
		name, hop, reason string
		lan               bool
	}{
		{"a unique local address", "<sip:[fd00::2]:5060;lr>", "Forbidden (a host of the core's networks that is not the core's)", true},
		{"loopback", "<sip:" + sink.LocalAddr().String() + ";lr>", "", false},
		{"no SIP server's address", "<sip:0.0.0.0:9;lr>", "", false},
	} {
		lan, other := count("lan_refused"), count("target_refused")
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		res, err := carrier.Do(ctx, info(tc.hop), scscf, nil)
		cancel()
		if err != nil || res.StatusCode != 403 || tc.reason != "" && res.Reason != tc.reason {
			t.Errorf("%s: %v %+v, want 403 %s", tc.name, err, res, tc.reason)
		}
		wantLAN, wantOther := uint64(0), uint64(1)
		if tc.lan {
			wantLAN, wantOther = 1, 0
		}
		if dl, do := count("lan_refused")-lan, count("target_refused")-other; dl != wantLAN || do != wantOther {
			t.Errorf("%s: lan_refused +%d, target_refused +%d, want +%d and +%d", tc.name, dl, do, wantLAN, wantOther)
		}
	}
	buf := make([]byte, 2048)
	_ = sink.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _, err := sink.ReadFromUDPAddrPort(buf); err == nil {
		t.Errorf("the S-CSCF sent %q to loopback", buf[:n])
	}
}
