package app

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// retargeted is a dialog with another Request-URI, as a handset may write
// it; the route set is the one the P-CSCF signed.
func retargeted(d *ua.Dialog, target string) *ua.Dialog {
	return &ua.Dialog{CallID: d.CallID, LocalTag: d.LocalTag, RemoteTag: d.RemoteTag, Local: d.Local, Remote: d.Remote,
		Target: target, RouteSet: d.RouteSet, CSeq: d.CSeq + 10, Caller: d.Caller}
}

// retagged is a dialog with another From tag and Request-URI, as a handset
// may write them: the P-CSCF signs the Call-ID and the route set, not the
// tags.
func retagged(t *testing.T, d *ua.Dialog, target, tag string) *ua.Dialog {
	t.Helper()
	from, err := sip.ParseAddr(d.Local)
	if err != nil {
		t.Fatal(err)
	}
	from.SetParam("tag", tag)
	r := retargeted(d, target)
	r.Local, r.LocalTag = from.String(), tag
	return r
}

// ackDialog acknowledges the 2xx to the re-INVITE a test UA last sent in a
// dialog (the UA does not), along the dialog's route set.
func ackDialog(t *testing.T, u *ua.UA, d *ua.Dialog) {
	t.Helper()
	local := u.T.Local()
	ack := &sip.Message{Method: sip.MethodAck, RequestURI: d.Target}
	ack.Add(sip.HdrVia, sip.FormatVia("UDP", local.Addr().String(), int(local.Port()), sip.NewBranch(), true))
	ack.Add(sip.HdrMaxForwards, "70")
	for _, r := range d.RouteSet {
		ack.Add(sip.HdrRoute, r)
	}
	remote := d.Remote
	if !strings.Contains(remote, "tag=") && d.RemoteTag != "" {
		remote += ";tag=" + d.RemoteTag
	}
	ack.Add(sip.HdrFrom, d.Local)
	ack.Add(sip.HdrTo, remote)
	ack.Add(sip.HdrCallID, d.CallID)
	ack.Add(sip.HdrCSeq, strconv.Itoa(d.CSeq)+" ACK")
	dst := u.Cfg.PCSCF
	if len(d.RouteSet) > 0 {
		if a, err := sip.ParseAddr(d.RouteSet[0]); err == nil {
			if ip, ok := a.URI.IP(); ok {
				dst = netip.AddrPortFrom(ip.Unmap(), uint16(a.URI.PortOrDefault()))
			}
		}
	}
	if err := u.T.Send(ack, dst); err != nil {
		t.Fatal(err)
	}
}

// nothingAt fails the test if a peer gets any request within a second.
func nothingAt(t *testing.T, what string, got chan *sip.Message) {
	t.Helper()
	select {
	case m := <-got:
		t.Fatalf("%s: the core sent %s %s to the address the handset wrote", what, m.Method, m.RequestURI)
	case <-time.After(time.Second):
	}
}

// TestSCSCFASDialogRequestURI: where the application server answers a
// call (a tas.numbers service) or a subscription (message waiting) itself,
// the S-CSCF's entry ends the handset's route set. A handset that rewrites
// the Request-URI of a request in the dialog does not get the core to
// send it there, outside the core or to another address in it, and the
// dialog's own requests (INFO, re-INVITE, UPDATE, BYE, a subscription
// refresh and the NOTIFYs) still pass (PCSCF-R2-AS).
func TestSCSCFASDialogRequestURI(t *testing.T) {
	outside, atOutside := dialogPeer(t, "127.0.0.65:0", "sink")
	inside, atInside := dialogPeer(t, "127.0.0.1:0", "core")
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.TAS.Numbers = []config.ServiceNumber{{Number: "744", App: "echo"}}
	})
	alice, _ := newUE("001010000000001")
	notifies := make(chan *sip.Message, 8)
	alice.SetOnNotify(func(m *sip.Message) {
		select {
		case notifies <- m:
		default:
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	outsideProbe := "sip:probe@" + outside.Local().String()
	insideProbe := "sip:probe@" + inside.Local().String()

	dlg, res, err := alice.Call(ctx, "sip:744@"+testDomain+";user=phone")
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("call to the service number: %v %+v", err, res)
	}
	if !strings.Contains(dlg.Target, "@127.0.0.1:27060") {
		t.Fatalf("the application server did not answer itself: target %s, route %v", dlg.Target, dlg.RouteSet)
	}
	leg := calls.Key("scscf", dlg.CallID, "as")
	if _, ok := a.Calls.Get(leg); !ok {
		t.Error("the S-CSCF does not track the dialog the application server answered")
	}
	if res, err := alice.Send(ctx, dlg, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=5\r\nDuration=160\r\n")); err != nil || res.StatusCode != 200 {
		t.Fatalf("INFO to the server: %v %+v", err, res)
	}
	refused := func(method string, cases ...string) {
		t.Helper()
		for _, where := range cases {
			target, got := outsideProbe, atOutside
			if strings.HasPrefix(where, "elsewhere in the core") {
				target, got = insideProbe, atInside
			}
			d := retargeted(dlg, target)
			if strings.HasSuffix(where, "From tag changed") {
				// Still the dialog's: its Call-ID and route set are
				// (R4-TAGS).
				d = retagged(t, dlg, target, "changed")
			}
			what := method + " " + where
			if res, err := alice.Send(ctx, d, method, "", nil); err != nil || res.StatusCode != 403 {
				t.Errorf("%s with a rewritten Request-URI: %v %+v, want 403", what, err, res)
			}
			nothingAt(t, what, got)
		}
	}
	refused(sip.MethodInfo, "outside the core", "elsewhere in the core",
		"outside the core, From tag changed", "elsewhere in the core, From tag changed")
	// To the server's own Contact it is passed on: whether it is the
	// dialog's is the server's to say.
	if res, err := alice.Send(ctx, retagged(t, dlg, dlg.Target, "changed"), sip.MethodInfo, "application/dtmf-relay",
		[]byte("Signal=7\r\nDuration=160\r\n")); err != nil || res.StatusCode == 403 {
		t.Errorf("INFO with another From tag to the server's Contact: %v %+v, want it passed on", err, res)
	}
	res, err = alice.Send(ctx, dlg, sip.MethodInvite, "application/sdp", alice.MediaSDP(alice.MediaPort))
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("re-INVITE to the server: %v %+v", err, res)
	}
	ackDialog(t, alice, dlg)
	if res, err := alice.Send(ctx, dlg, sip.MethodUpdate, "", nil); err != nil || res.StatusCode != 200 {
		t.Fatalf("UPDATE to the server: %v %+v", err, res)
	}
	if res, err := alice.Send(ctx, dlg, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=1\r\nDuration=160\r\n")); err != nil || res.StatusCode != 200 {
		t.Fatalf("INFO after the re-INVITE: %v %+v", err, res)
	}
	// Last, as the P-CSCF ends its leg on any BYE it relays.
	refused(sip.MethodBye, "outside the core", "elsewhere in the core",
		"outside the core, From tag changed", "elsewhere in the core, From tag changed")
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE to the server: %v %+v", err, bye)
	}
	deadline := time.Now().Add(2 * time.Second)
	for _, live := a.Calls.Get(leg); live; _, live = a.Calls.Get(leg) {
		if time.Now().After(deadline) {
			t.Fatal("the BYE did not end the S-CSCF's leg")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Message waiting: the subscription is the server's own dialog too.
	mailbox := "sip:+" + alicePhone + "@" + testDomain
	res, err = alice.Subscribe(ctx, mailbox, "message-summary", "application/simple-message-summary", 600)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("message waiting subscription: %v %+v", err, res)
	}
	notified := func(what string) {
		t.Helper()
		select {
		case <-notifies:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: no NOTIFY", what)
		}
	}
	notified("subscription")
	sub := &ua.Dialog{CallID: res.CallID(), LocalTag: res.FromTag(), RemoteTag: res.ToTag(), Local: res.Get(sip.HdrFrom), Remote: res.Get(sip.HdrTo), CSeq: 1}
	if c, err := sip.ParseAddr(res.First(sip.HdrContact)); err == nil {
		sub.Target = c.URI.String()
	}
	rr := res.Values(sip.HdrRecordRoute)
	for i := len(rr) - 1; i >= 0; i-- {
		sub.RouteSet = append(sub.RouteSet, rr[i])
	}
	if _, ok := a.Calls.Get(calls.Key("scscf", sub.CallID, "as")); ok {
		t.Error("a subscription was taken for a call")
	}
	refresh := func(d *ua.Dialog, expires string) (*sip.Message, error) {
		return alice.Send(ctx, d, sip.MethodSubscribe, "", nil, sip.Header{Name: sip.HdrEvent, Value: "message-summary"},
			sip.Header{Name: sip.HdrExpires, Value: expires}, sip.Header{Name: sip.HdrAccept, Value: "application/simple-message-summary"},
			sip.Header{Name: sip.HdrContact, Value: "<" + alice.Contact + ">"})
	}
	if res, err := refresh(sub, "600"); err != nil || res.StatusCode != 200 {
		t.Fatalf("subscription refresh: %v %+v", err, res)
	}
	notified("refresh")
	if res, err := refresh(retargeted(sub, outsideProbe), "600"); err != nil || res.StatusCode != 403 {
		t.Errorf("subscription refresh with a rewritten Request-URI: %v %+v, want 403", err, res)
	}
	nothingAt(t, "subscription refresh outside the core", atOutside)
	if res, err := refresh(sub, "0"); err != nil || res.StatusCode != 200 {
		t.Fatalf("unsubscribe: %v %+v", err, res)
	}
	notified("unsubscribe")
}

// TestSCSCFTrunkDialogSwappedTags: across a trunk whose carrier does not
// record-route, a handset that swaps the dialog's tags in a target refresh
// (From with the carrier's tag, Contact an address of its choosing) is
// refused, and that address does not become the carrier's target: a
// request to it goes to the carrier. The handset's and the carrier's own
// requests still pass, on a call to the carrier (;trunk=) and on one from
// it (;ingress=), with this node's application server in the path as on
// a live node (PCSCF-R2-SWAP).
func TestSCSCFTrunkDialogSwappedTags(t *testing.T) {
	const border = "127.0.0.4:26061"
	sink, atSink := dialogPeer(t, "127.0.0.65:0", "sink")
	ctr, err := ua.Listen("127.0.0.2:0")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2: %v", err)
	}
	t.Cleanup(ctr.Close)
	// The carrier is the number dialled, so that the call reaches it;
	// requests for anyone else (the probe) are collected as strays.
	const number = "442079460000"
	carrier, err := ua.New(ctr, ua.Config{IMSI: number, Domain: "carrier.example", Password: "fixture-password", PCSCF: netip.MustParseAddrPort(border)})
	if err != nil {
		t.Fatal(err)
	}
	carrierRTP := udpOn(t, "127.0.0.2")
	carrier.MediaSDP = func(p int) []byte { return pcmaSDPAt("127.0.0.2", p, "sendrecv") }
	carrier.MediaPort = portOf(carrierRTP)
	atCarrier, strays := make(chan *sip.Message, 16), make(chan *sip.Message, 16)
	carrier.SetHooks(func(m *sip.Message) {
		select {
		case atCarrier <- m:
		default:
		}
	}, nil)
	ctr.SetHandler(func(m *sip.Message) {
		select {
		case strays <- m:
		default:
		}
		ctr.Respond(m, 200, "OK", "")
	})
	_, newUE := startTAS(t, func(c *config.Config) {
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
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	probe := "sip:probe@" + sink.Local().String()
	ok := func(t *testing.T, what string, res *sip.Message, err error) {
		t.Helper()
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("%s: %v %+v", what, err, res)
		}
	}
	// swap is the handset's two steps: an UPDATE with the dialog's tags
	// swapped and Contact the probe, then an INFO to the probe.
	swap := func(t *testing.T, d *ua.Dialog) {
		t.Helper()
		from, err := sip.ParseAddr(d.Remote)
		if err != nil {
			t.Fatal(err)
		}
		to, err := sip.ParseAddr(d.Local)
		if err != nil {
			t.Fatal(err)
		}
		from.SetParam("tag", d.RemoteTag)
		to.SetParam("tag", d.LocalTag)
		swapped := &ua.Dialog{CallID: d.CallID, Local: from.String(), Remote: to.String(), Target: d.Target, RouteSet: d.RouteSet, CSeq: d.CSeq + 20}
		res, err := alice.Send(ctx, swapped, sip.MethodUpdate, "", nil, sip.Header{Name: sip.HdrContact, Value: "<" + probe + ">"})
		if err != nil || res.StatusCode != 403 {
			t.Errorf("UPDATE with the tags swapped: %v %+v, want 403", err, res)
		}
		if _, err := alice.Send(ctx, retargeted(d, probe), sip.MethodInfo, "text/plain", []byte("probe")); err != nil {
			t.Fatal(err)
		}
		nothingAt(t, "INFO to the swapped request's Contact", atSink)
		if m := nextRequest(strays, sip.MethodInfo, 2*time.Second); m == nil || !strings.Contains(m.RequestURI, "probe@") {
			t.Fatalf("the INFO to the probe did not go to the carrier: %v", m)
		}
	}
	// own is each party's own target refresh and INFO in the dialog.
	own := func(t *testing.T, d, carrierSide *ua.Dialog) {
		t.Helper()
		res, err := alice.Send(ctx, d, sip.MethodInvite, "application/sdp", alice.MediaSDP(alice.MediaPort))
		ok(t, "the handset's re-INVITE", res, err)
		ackDialog(t, alice, d)
		res, err = alice.Send(ctx, d, sip.MethodUpdate, "", nil, sip.Header{Name: sip.HdrContact, Value: "<" + alice.Contact + ">"})
		ok(t, "the handset's UPDATE", res, err)
		res, err = alice.Send(ctx, d, sip.MethodInfo, "text/plain", []byte("handset"))
		ok(t, "the handset's INFO", res, err)
		if m := nextRequest(atCarrier, sip.MethodInfo, 2*time.Second); m == nil {
			t.Fatal("the handset's INFO did not reach the carrier")
		}
		res, err = carrier.Send(ctx, carrierSide, sip.MethodInvite, "application/sdp", carrier.MediaSDP(carrier.MediaPort))
		ok(t, "the carrier's re-INVITE", res, err)
		ackDialog(t, carrier, carrierSide)
		res, err = carrier.Send(ctx, carrierSide, sip.MethodUpdate, "", nil, sip.Header{Name: sip.HdrContact, Value: "<" + carrier.Contact + ">"})
		ok(t, "the carrier's UPDATE", res, err)
		res, err = carrier.Send(ctx, carrierSide, sip.MethodInfo, "text/plain", []byte("carrier"))
		ok(t, "the carrier's INFO", res, err)
	}
	hangup := func(t *testing.T, byHandset bool, d, carrierSide *ua.Dialog) {
		t.Helper()
		if byHandset {
			res, err := alice.Hangup(ctx, d)
			ok(t, "the handset's BYE", res, err)
			return
		}
		res, err := carrier.Hangup(ctx, carrierSide)
		ok(t, "the carrier's BYE", res, err)
	}
	// The handset's call to the carrier, and the carrier's call to the
	// handset; each party hangs up one of each.
	for _, byHandset := range []bool{true, false} {
		by := "the carrier"
		if byHandset {
			by = "the handset"
		}
		t.Run("to the carrier, ended by "+by, func(t *testing.T) {
			dlg, res, err := alice.Call(ctx, "tel:+"+number)
			ok(t, "call to the carrier", res, err)
			atCarrierSide := carrier.Dialog(dlg.CallID)
			if atCarrierSide == nil {
				t.Fatal("no dialog at the carrier")
			}
			swap(t, dlg)
			own(t, dlg, atCarrierSide)
			hangup(t, byHandset, dlg, atCarrierSide)
		})
		t.Run("from the carrier, ended by "+by, func(t *testing.T) {
			atCarrierSide, res, err := carrier.Call(ctx, "sip:"+alicePhone+"@"+border)
			ok(t, "call from the carrier", res, err)
			dlg := alice.Dialog(atCarrierSide.CallID)
			if dlg == nil {
				t.Fatal("no dialog at the handset")
			}
			swap(t, dlg)
			own(t, dlg, atCarrierSide)
			hangup(t, byHandset, dlg, atCarrierSide)
		})
	}
}
