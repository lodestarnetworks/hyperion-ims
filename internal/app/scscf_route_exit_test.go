package app

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// notLab makes the startIMS fixture's node no lab: the S-CSCF gets a TCP
// listener that advertises an address other than loopback, so that a
// relayed request goes to loopback only where the function sending it
// vouches for the destination (proxy.Target.Vetted), as on a live node
// whose configured servers run beside it. No request in these tests goes
// over TCP from the S-CSCF, so nothing is sent to the address advertised.
func notLab(c *config.Config) {
	c.Listeners = append(c.Listeners, config.Listener{Name: "s-tcp", Proto: "tcp", Address: "127.0.0.1:26060", Advertise: "203.0.113.140"})
	c.SCSCF.Listeners = append(c.SCSCF.Listeners, "s-tcp")
}

// tcpSink is a TCP listener on loopback that reports the first line each
// connection to it writes.
func tcpSink(t *testing.T) (string, chan string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got := make(chan string, 8)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			line, _ := bufio.NewReader(c).ReadString('\n')
			c.Close()
			select {
			case got <- line:
			default:
			}
		}
	}()
	return l.Addr().String(), got
}

// sendAck sends an ACK from a transport, which no response answers.
func sendAck(t *testing.T, from *ua.Transport, m *sip.Message, dst netip.AddrPort) {
	t.Helper()
	local := from.Local()
	m.Prepend(sip.HdrVia, sip.FormatVia("UDP", local.Addr().String(), int(local.Port()), sip.NewBranch(), true))
	if err := from.Send(m, dst); err != nil {
		t.Fatal(err)
	}
}

// TestSCSCFRouteExit: a subsequent request whose route set goes on beyond
// the S-CSCF goes where the Route left names only once the S-CSCF has
// checked that hop, as it checks a carrier's own Request-URI. On a node
// that is no lab, a loopback listener named there gets nothing, whether a
// carrier or the core sent the request, and the S-CSCF says why (403)
// rather than leaving it to the egress guard (503). A carrier's request
// whose route holds no entry of this node is in no dialog this node set
// up: a BYE or an INFO is answered 481 and an ACK dropped (R8-ROUTE-EXIT).
func TestSCSCFRouteExit(t *testing.T) {
	sink, connected := tcpSink(t)
	carrier, err := ua.Listen("127.0.0.2:0")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2: %v", err)
	}
	t.Cleanup(carrier.Close)
	core, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(core.Close)
	hss := &fakeHSS{}
	hss.start(t)
	startIMS(t, hss, func(c *config.Config) {
		notLab(c)
		c.Routing.Trunks = []config.Trunk{{ID: "a", Name: "Carrier", Enabled: true, Address: carrier.Local().String(),
			InboundIPs: []string{carrier.Local().String()}, Transport: "udp", DialFormat: "e164", CLIFormat: "e164"}}
	})
	scscf := netip.MustParseAddrPort("127.0.0.1:26060")
	beyond := "<sip:" + sink + ";transport=tcp;lr>"
	request := func(method string, routes ...string) *sip.Message {
		m := &sip.Message{Method: method, RequestURI: "sip:x@" + sink + ";transport=tcp"}
		m.Add(sip.HdrMaxForwards, "70")
		for _, r := range routes {
			m.Add(sip.HdrRoute, r)
		}
		m.Add(sip.HdrFrom, "<sip:+442079460000@carrier.example>;tag=c")
		m.Add(sip.HdrTo, "<sip:+"+alicePhone+"@"+testDomain+">;tag=t")
		m.Add(sip.HdrCallID, sip.NewCallID(""))
		m.Add(sip.HdrCSeq, "2 "+method)
		return m
	}
	answered := func(what string, from *ua.Transport, m *sip.Message, want int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res, err := from.Do(ctx, m, scscf, nil)
		if err != nil || res.StatusCode != want {
			t.Errorf("%s: %v %+v, want %d", what, err, res, want)
		}
	}

	answered("the carrier's INFO through this node's entry", carrier, request(sip.MethodInfo, "<sip:127.0.0.1:26060;lr;trunk=a>", beyond), 403)
	answered("the carrier's BYE with no entry of this node", carrier, request(sip.MethodBye, beyond), 481)
	answered("the carrier's INFO with no entry of this node", carrier, request(sip.MethodInfo, beyond), 481)
	sendAck(t, carrier, request(sip.MethodAck, beyond), scscf)
	answered("the core's INFO in an application server's dialog", core, request(sip.MethodInfo, "<sip:127.0.0.1:26060;lr;as>", beyond), 403)
	select {
	case line := <-connected:
		t.Errorf("the S-CSCF connected to the loopback listener the Route named and sent %q", line)
	case <-time.After(time.Second):
	}
}

// TestSCSCFConfiguredServers: on a node that is no lab, the servers the
// S-CSCF is configured to use get their requests on loopback as well: a
// trunk's carrier (the call, and the requests of its dialog, those whose
// Request-URI the handset rewrote going to the trunk's address), the
// voicemail platform's trunk, an application server an iFC names (the
// requests of a dialog it answered itself, ACK and BYE among them), and
// the I-CSCF (R8-AS-VETTED). With no voicemail URI, a call diverted to
// voicemail keeps its Request-URI and goes to routing.voicemail.trunk, and
// with no trunk either it goes nowhere (R8-VM-EMPTY). A destination a
// request chose is still refused there.
func TestSCSCFConfiguredServers(t *testing.T) {
	const number = "442079460000"
	ukTo := func(action string, trunks ...string) []config.Rule {
		return []config.Rule{{ID: "uk", Name: "UK", Priority: 100, Enabled: true,
			Match: config.Match{Direction: "originating", Prefixes: []string{"44"}}, Action: action, Trunks: trunks}}
	}
	trunk := func(tr *ua.Transport) []config.Trunk {
		return []config.Trunk{{ID: "a", Name: "Carrier", Enabled: true, Address: tr.Local().String(),
			InboundIPs: []string{tr.Local().String()}, Transport: "udp", DialFormat: "e164", CLIFormat: "e164"}}
	}
	// register starts the fixture as tweak says and registers alice.
	register := func(t *testing.T, tweak func(c *config.Config)) (*ua.UA, context.Context) {
		t.Helper()
		hss := &fakeHSS{}
		hss.start(t)
		_, newUE := startIMS(t, hss, func(c *config.Config) {
			notLab(c)
			tweak(c)
		})
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		t.Cleanup(cancel)
		alice := newUE("001010000000001")
		if err := alice.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
		return alice, ctx
	}

	t.Run("trunk", func(t *testing.T) {
		carrier, atCarrier := dialogPeer(t, "127.0.0.2:0", "carrier")
		sink, atSink := dialogPeer(t, "127.0.0.65:0", "sink")
		alice, ctx := register(t, func(c *config.Config) {
			c.Routing.Trunks = trunk(carrier)
			c.Routing.Rules = ukTo("route", "a")
		})
		dlg, res, err := alice.Call(ctx, "tel:+"+number)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("call through the trunk: %v %+v", err, res)
		}
		if nextRequest(atCarrier, sip.MethodAck, 2*time.Second) == nil {
			t.Fatal("the carrier did not get the ACK")
		}
		if res, err := alice.Send(ctx, dlg, sip.MethodInfo, "text/plain", []byte("dialog")); err != nil || res.StatusCode != 200 {
			t.Fatalf("INFO to the carrier: %v %+v", err, res)
		}
		if nextRequest(atCarrier, sip.MethodInfo, 2*time.Second) == nil {
			t.Fatal("the carrier did not get the INFO")
		}
		probe := "sip:probe@" + sink.Local().String()
		if res, err := alice.Send(ctx, retargeted(dlg, probe), sip.MethodInfo, "text/plain", []byte("rewritten")); err != nil || res.StatusCode != 200 {
			t.Fatalf("INFO with a rewritten Request-URI: %v %+v", err, res)
		}
		if m := nextRequest(atCarrier, sip.MethodInfo, 2*time.Second); m == nil || !strings.Contains(m.RequestURI, "probe@") {
			t.Fatalf("the INFO with a rewritten Request-URI did not go to the trunk's address: %v", m)
		}
		nothingAt(t, "INFO with a rewritten Request-URI", atSink)
		if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 || nextRequest(atCarrier, sip.MethodBye, 2*time.Second) == nil {
			t.Fatalf("BYE to the carrier: %v %+v", err, bye)
		}
	})

	t.Run("voicemail trunk, no URI", func(t *testing.T) {
		platform, atPlatform := dialogPeer(t, "127.0.0.2:0", "vm")
		alice, ctx := register(t, func(c *config.Config) {
			c.Routing.Trunks = trunk(platform)
			c.Routing.Rules = ukTo("voicemail")
			c.Routing.Voicemail = config.Voicemail{Trunk: "a"}
		})
		dlg, res, err := alice.Call(ctx, "tel:+"+number)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("call diverted to voicemail: %v %+v", err, res)
		}
		inv := nextRequest(atPlatform, sip.MethodInvite, 2*time.Second)
		if inv == nil {
			t.Fatal("the voicemail trunk did not get the call")
		}
		// The Request-URI the call had, which Diversion names too.
		if !strings.Contains(inv.RequestURI, number) || !strings.Contains(inv.Get(sip.HdrDiversion), "<"+inv.RequestURI+">") {
			t.Errorf("the call reached the trunk as %s, Diversion %q", inv.RequestURI, inv.Get(sip.HdrDiversion))
		}
		if nextRequest(atPlatform, sip.MethodAck, 2*time.Second) == nil {
			t.Fatal("the voicemail trunk did not get the ACK")
		}
		if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 || nextRequest(atPlatform, sip.MethodBye, 2*time.Second) == nil {
			t.Fatalf("BYE to the voicemail trunk: %v %+v", err, bye)
		}
	})

	t.Run("voicemail, no URI and no trunk", func(t *testing.T) {
		alice, ctx := register(t, func(c *config.Config) {
			c.Routing.Rules = ukTo("voicemail")
		})
		if _, res, _ := alice.Call(ctx, "tel:+"+number); res == nil || res.StatusCode != 480 {
			t.Fatalf("call diverted to no voicemail platform: %+v, want 480", res)
		}
	})

	t.Run("application server", func(t *testing.T) {
		as, atAS := dialogPeer(t, "127.0.0.1:0", "as")
		sink, atSink := dialogPeer(t, "127.0.0.1:0", "sink")
		extraIFCs.Store(`<InitialFilterCriteria><Priority>5</Priority><TriggerPoint><ConditionTypeCNF>0</ConditionTypeCNF>` +
			`<SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><Method>INVITE</Method></SPT>` +
			`<SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><SessionCase>0</SessionCase></SPT></TriggerPoint>` +
			`<ApplicationServer><ServerName>sip:` + as.Local().String() + `</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer></InitialFilterCriteria>`)
		t.Cleanup(func() { extraIFCs.Store("") })
		alice, ctx := register(t, func(c *config.Config) { c.SCSCF.ISC.Enabled = true })
		dlg, res, err := alice.Call(ctx, "tel:+"+number)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("call the application server answers: %v %+v", err, res)
		}
		if !strings.Contains(dlg.Target, as.Local().String()) {
			t.Fatalf("the application server did not answer itself: target %s", dlg.Target)
		}
		if nextRequest(atAS, sip.MethodAck, 2*time.Second) == nil {
			t.Fatal("the application server did not get the ACK")
		}
		// Another port on loopback, which the handset wrote.
		if res, err := alice.Send(ctx, retargeted(dlg, "sip:probe@"+sink.Local().String()), sip.MethodInfo, "text/plain", []byte("probe")); err != nil || res.StatusCode != 403 {
			t.Fatalf("INFO to another port on loopback: %v %+v, want 403", err, res)
		}
		nothingAt(t, "INFO to another port on loopback", atSink)
		if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 || nextRequest(atAS, sip.MethodBye, 2*time.Second) == nil {
			t.Fatalf("BYE to the application server: %v %+v", err, bye)
		}
	})

	t.Run("I-CSCF", func(t *testing.T) {
		icscf, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(icscf.Close)
		atICSCF := make(chan *sip.Message, 8)
		icscf.SetHandler(func(m *sip.Message) {
			if m.Method != sip.MethodInvite {
				return
			}
			select {
			case atICSCF <- m:
			default:
			}
			icscf.Respond(m, 486, "Busy Here", "icscf")
		})
		carrier, err := ua.Listen("127.0.0.2:0")
		if err != nil {
			t.Skipf("cannot bind 127.0.0.2: %v", err)
		}
		t.Cleanup(carrier.Close)
		alice, ctx := register(t, func(c *config.Config) {
			c.SCSCF.ICSCF = "sip:" + icscf.Local().String()
			c.Routing.Trunks = trunk(carrier)
		})
		// A call to a number of this network, found through the I-CSCF.
		if _, res, _ := alice.Call(ctx, "tel:+"+bobPhone); res == nil || res.StatusCode != 486 {
			t.Fatalf("call through the I-CSCF: %+v, want its 486", res)
		}
		if nextRequest(atICSCF, sip.MethodInvite, time.Second) == nil {
			t.Fatal("the I-CSCF did not get the call")
		}
		// A carrier's call to a number not served here.
		inv := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:+" + bobPhone + "@127.0.0.1:26060"}
		inv.Headers = []sip.Header{{Name: sip.HdrMaxForwards, Value: "70"},
			{Name: sip.HdrFrom, Value: "<sip:+" + number + "@carrier.example>;tag=c"}, {Name: sip.HdrTo, Value: "<sip:+" + bobPhone + "@127.0.0.1>"},
			{Name: sip.HdrCallID, Value: sip.NewCallID("")}, {Name: sip.HdrCSeq, Value: "1 INVITE"},
			{Name: sip.HdrContact, Value: "<sip:+" + number + "@" + carrier.Local().String() + ">"}}
		inv.SetBody("application/sdp", pcmaSDP(41600))
		if res, err := carrier.Do(ctx, inv, netip.MustParseAddrPort("127.0.0.1:26060"), nil); err != nil || res.StatusCode != 486 {
			t.Fatalf("the carrier's call through the I-CSCF: %v %+v, want its 486", err, res)
		}
		if nextRequest(atICSCF, sip.MethodInvite, time.Second) == nil {
			t.Fatal("the I-CSCF did not get the carrier's call")
		}
	})
}

// TestSCSCFCarrierDialogUntracked: a carrier's requests in a dialog this
// node set up come through this node's own Record-Route on the carrier's
// side, which names the trunk, and still go on, by the Route left beyond
// it, where the S-CSCF no longer tracks the call (after a restart, or
// swept), on a call to the carrier and on one from it, as the handset's
// do. The carrier's media is anchored and the application server is on
// the call's path, as on a live node. A carrier's BYE whose route holds
// no entry of this node is not relayed (481), even in a dialog the S-CSCF
// does track (R8-ROUTE-EXIT).
func TestSCSCFCarrierDialogUntracked(t *testing.T) {
	const border = "127.0.0.4:26061"
	const number = "442079460000"
	ctr, err := ua.Listen("127.0.0.2:0")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2: %v", err)
	}
	t.Cleanup(ctr.Close)
	carrier, err := ua.New(ctr, ua.Config{IMSI: number, Domain: "carrier.example", Password: "fixture-password", PCSCF: netip.MustParseAddrPort(border)})
	if err != nil {
		t.Fatal(err)
	}
	carrierRTP := udpOn(t, "127.0.0.2")
	carrier.MediaSDP = func(p int) []byte { return pcmaSDPAt("127.0.0.2", p, "sendrecv") }
	carrier.MediaPort = portOf(carrierRTP)
	atCarrier := make(chan *sip.Message, 16)
	carrier.SetHooks(func(m *sip.Message) {
		select {
		case atCarrier <- m:
		default:
		}
	}, nil)
	a, newUE := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "carrier", Proto: "udp", Address: border})
		c.SCSCF.Listeners = append(c.SCSCF.Listeners, "carrier")
		c.SCSCF.Media = "builtin"
		c.Media.Builtin.Address = "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 47000, 47999
		c.Media.Builtin.Interfaces = []config.MediaInterface{{Name: "core", Address: "127.0.0.1"}, {Name: "external", Address: "127.0.0.4"}}
		c.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: ctr.Local().String(), Listener: "carrier",
			Transport: "udp", AnchorMedia: true, InboundIPs: []string{"127.0.0.2/32"}, DialFormat: "e164", CLIFormat: "e164"}}
		c.Routing.Rules = []config.Rule{{ID: "uk", Name: "UK", Priority: 100, Enabled: true,
			Match: config.Match{Direction: "originating", Prefixes: []string{"44"}}, Action: "route", Trunks: []string{"carrier"}}}
	})
	alice, _ := newUE("001010000000001")
	alice.SetOnInvite(func(*ua.Dialog, *sip.Message) (int, []byte) { return 200, alice.MediaSDP(alice.MediaPort) })
	atAlice, byes := make(chan *sip.Message, 16), make(chan *sip.Message, 4)
	alice.SetHooks(func(m *sip.Message) {
		select {
		case atAlice <- m:
		default:
		}
	}, func(m *sip.Message) {
		select {
		case byes <- m:
		default:
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ok := func(t *testing.T, what string, res *sip.Message, err error) {
		t.Helper()
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("%s: %v %+v", what, err, res)
		}
	}
	// forget ends the S-CSCF's call legs, as a restart forgets them.
	forget := func(t *testing.T) {
		t.Helper()
		n := 0
		for _, c := range a.Calls.Live() {
			if c.Function == "scscf" {
				a.Calls.End(c.Key, 200, "forgotten", "system")
				n++
			}
		}
		if n == 0 {
			t.Fatal("the S-CSCF tracks no leg of the call")
		}
	}
	for _, toCarrier := range []bool{true, false} {
		name := "from the carrier"
		if toCarrier {
			name = "to the carrier"
		}
		t.Run(name, func(t *testing.T) {
			var dlg, carrierSide *ua.Dialog
			if toCarrier {
				d, res, err := alice.Call(ctx, "tel:+"+number)
				ok(t, "call to the carrier", res, err)
				dlg, carrierSide = d, carrier.Dialog(d.CallID)
			} else {
				d, res, err := carrier.Call(ctx, "sip:"+alicePhone+"@"+border)
				ok(t, "call from the carrier", res, err)
				carrierSide, dlg = d, alice.Dialog(d.CallID)
			}
			if dlg == nil || carrierSide == nil {
				t.Fatal("the call has no dialog at both ends")
			}
			// The carrier's BYE, sent straight to this node with the route
			// beyond it only.
			var beyond []string
			for _, r := range carrierSide.RouteSet {
				if !strings.Contains(r, border) && !strings.Contains(r, "127.0.0.1:26060") {
					beyond = append(beyond, r)
				}
			}
			if len(beyond) == 0 {
				t.Fatalf("no Route beyond this node in %q", carrierSide.RouteSet)
			}
			bye := &sip.Message{Method: sip.MethodBye, RequestURI: carrierSide.Target}
			bye.Headers = []sip.Header{{Name: sip.HdrMaxForwards, Value: "70"}}
			for _, r := range beyond {
				bye.Headers = append(bye.Headers, sip.Header{Name: sip.HdrRoute, Value: r})
			}
			remote := carrierSide.Remote
			if !strings.Contains(remote, "tag=") {
				remote += ";tag=" + carrierSide.RemoteTag
			}
			bye.Headers = append(bye.Headers, sip.Header{Name: sip.HdrFrom, Value: carrierSide.Local}, sip.Header{Name: sip.HdrTo, Value: remote},
				sip.Header{Name: sip.HdrCallID, Value: carrierSide.CallID}, sip.Header{Name: sip.HdrCSeq, Value: "99 BYE"})
			if res, err := ctr.Do(ctx, bye, netip.MustParseAddrPort(border), nil); err != nil || res.StatusCode != 481 {
				t.Fatalf("the carrier's BYE with no entry of this node: %v %+v, want 481", err, res)
			}
			select {
			case m := <-byes:
				t.Fatalf("the handset got the carrier's BYE that skipped this node: %s", m.RequestURI)
			case <-time.After(500 * time.Millisecond):
			}

			forget(t)
			res, err := carrier.Send(ctx, carrierSide, sip.MethodInvite, "application/sdp", carrier.MediaSDP(carrier.MediaPort))
			ok(t, "the carrier's re-INVITE", res, err)
			ackDialog(t, carrier, carrierSide)
			res, err = carrier.Send(ctx, carrierSide, sip.MethodUpdate, "", nil, sip.Header{Name: sip.HdrContact, Value: "<" + carrier.Contact + ">"})
			ok(t, "the carrier's UPDATE", res, err)
			res, err = carrier.Send(ctx, carrierSide, sip.MethodInfo, "text/plain", []byte("carrier"))
			ok(t, "the carrier's INFO", res, err)
			if nextRequest(atAlice, sip.MethodInfo, 2*time.Second) == nil {
				t.Fatal("the carrier's INFO did not reach the handset")
			}
			res, err = alice.Send(ctx, dlg, sip.MethodInvite, "application/sdp", alice.MediaSDP(alice.MediaPort))
			ok(t, "the handset's re-INVITE", res, err)
			ackDialog(t, alice, dlg)
			res, err = alice.Send(ctx, dlg, sip.MethodInfo, "text/plain", []byte("handset"))
			ok(t, "the handset's INFO", res, err)
			if nextRequest(atCarrier, sip.MethodInfo, 2*time.Second) == nil {
				t.Fatal("the handset's INFO did not reach the carrier")
			}
			res, err = carrier.Hangup(ctx, carrierSide)
			ok(t, "the carrier's BYE", res, err)
			select {
			case <-byes:
			case <-time.After(2 * time.Second):
				t.Fatal("the carrier's BYE did not reach the handset")
			}
		})
	}
}
