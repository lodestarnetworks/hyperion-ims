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

// dialogPeer is a SIP user agent on its own address that answers calls
// without a Record-Route of its own (as a carrier or another domain's
// server may), so the S-CSCF is the last hop of the caller's route set.
// It passes on every request it gets.
func dialogPeer(t *testing.T, bind, user string) (*ua.Transport, chan *sip.Message) {
	t.Helper()
	tr, err := ua.Listen(bind)
	if err != nil {
		t.Skipf("cannot bind %s: %v", bind, err)
	}
	t.Cleanup(tr.Close)
	got := make(chan *sip.Message, 16)
	tr.SetHandler(func(m *sip.Message) {
		if m.StatusCode != 0 {
			return
		}
		select {
		case got <- m:
		default:
		}
		switch m.Method {
		case sip.MethodAck:
		case sip.MethodInvite:
			resp := sip.NewResponse(m, 200, "OK", user)
			for _, v := range m.GetAll(sip.HdrRecordRoute) {
				resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: v})
			}
			resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrContact, Value: "<sip:" + user + "@" + tr.Local().String() + ">"})
			resp.SetBody("application/sdp", pcmaSDP(41500))
			_ = tr.Send(resp, m.Recv.Src)
		default:
			tr.Respond(m, 200, "OK", "")
		}
	})
	return tr, got
}

// nextRequest returns the next request of a method a peer got, or nil.
func nextRequest(got chan *sip.Message, method string, wait time.Duration) *sip.Message {
	deadline := time.After(wait)
	for {
		select {
		case m := <-got:
			if m.Method == method {
				return m
			}
		case <-deadline:
			return nil
		}
	}
}

// TestSCSCFInDialogRequestURI: where the caller's route set ends at the
// S-CSCF (a carrier, or another domain's server, that does not
// record-route), a handset that rewrites the Request-URI of an in-dialog
// request does not get the core to send it there: across a trunk it
// reaches only the carrier, in another domain's dialog it is refused, and
// swapping the dialog's tags does not help. The dialog's own requests
// still reach the far end (PCSCF-R2).
func TestSCSCFInDialogRequestURI(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	carrier, atCarrier := dialogPeer(t, "127.0.0.2:0", "carrier")
	server, atServer := dialogPeer(t, "127.0.0.66:0", "server")
	sink, atSink := dialogPeer(t, "127.0.0.65:0", "sink")
	startTrustIMS(t, hss, func(c *config.Config) {
		c.Routing.Trunks = []config.Trunk{{ID: "a", Name: "Carrier", Enabled: true, Address: carrier.Local().String(),
			Transport: "udp", DialFormat: "e164", CLIFormat: "e164"}}
		c.Routing.Rules = []config.Rule{{ID: "uk", Name: "UK", Priority: 100, Enabled: true,
			Match: config.Match{Direction: "originating", Prefixes: []string{"44"}}, Action: "route", Trunks: []string{"a"}}}
	}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	alice := trustUE(t, "001010000000001", "127.0.0.64:0", false)
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	probe := "sip:probe@" + sink.Local().String()
	// rewritten is the dialog with another Request-URI, as the handset
	// may write it; the route set is the one the P-CSCF signed.
	rewritten := func(dlg *ua.Dialog, target string) *ua.Dialog {
		return &ua.Dialog{CallID: dlg.CallID, LocalTag: dlg.LocalTag, RemoteTag: dlg.RemoteTag, Local: dlg.Local, Remote: dlg.Remote,
			Target: target, RouteSet: dlg.RouteSet, CSeq: dlg.CSeq + 10, Caller: true}
	}
	noSink := func(what string) {
		t.Helper()
		if m := nextRequest(atSink, sip.MethodInfo, time.Second); m != nil {
			t.Fatalf("%s: the core sent %s %s to the address the handset wrote", what, m.Method, m.RequestURI)
		}
	}

	// Across a trunk: the carrier's dialog works, a rewritten Request-URI
	// goes to the carrier, not to the address written.
	dlg, res, err := alice.Call(ctx, "tel:+442079460000")
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("call through the trunk: %v %+v", err, res)
	}
	if res, err := alice.Send(ctx, dlg, sip.MethodInfo, "text/plain", []byte("dialog")); err != nil || res.StatusCode != 200 {
		t.Fatalf("INFO to the carrier: %v %+v", err, res)
	}
	if m := nextRequest(atCarrier, sip.MethodInfo, 2*time.Second); m == nil || !strings.HasPrefix(m.RequestURI, "sip:carrier@") {
		t.Fatalf("the carrier got %v", m)
	}
	if _, err := alice.Send(ctx, rewritten(dlg, probe), sip.MethodInfo, "text/plain", []byte("relayed")); err != nil {
		t.Fatal(err)
	}
	noSink("across the trunk")
	if m := nextRequest(atCarrier, sip.MethodInfo, 2*time.Second); m == nil || !strings.Contains(m.RequestURI, "probe@") {
		t.Fatalf("the rewritten INFO did not go to the carrier: %v", m)
	}
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 || nextRequest(atCarrier, sip.MethodBye, 2*time.Second) == nil {
		t.Fatalf("BYE to the carrier: %v %+v", err, bye)
	}

	// Another domain's server reached by DNS: only its Contact.
	dlg, res, err = alice.Call(ctx, "sip:server@"+server.Local().String())
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("call to another domain: %v %+v", err, res)
	}
	if res, err := alice.Send(ctx, dlg, sip.MethodInfo, "text/plain", []byte("dialog")); err != nil || res.StatusCode != 200 {
		t.Fatalf("INFO to the server: %v %+v", err, res)
	}
	if m := nextRequest(atServer, sip.MethodInfo, 2*time.Second); m == nil {
		t.Fatal("the INFO did not reach the server")
	}
	if res, err := alice.Send(ctx, rewritten(dlg, probe), sip.MethodInfo, "text/plain", []byte("relayed")); err != nil || res.StatusCode != 403 {
		t.Fatalf("INFO with a rewritten Request-URI: %v %+v, want 403", err, res)
	}
	noSink("in another domain's dialog")
	// The dialog's tags swapped, so a target refresh seems to come from
	// the server and its Contact to be the server's new target.
	from, err := sip.ParseAddr(dlg.Remote)
	if err != nil {
		t.Fatal(err)
	}
	to, err := sip.ParseAddr(dlg.Local)
	if err != nil {
		t.Fatal(err)
	}
	from.SetParam("tag", dlg.RemoteTag)
	to.SetParam("tag", dlg.LocalTag)
	swapped := &ua.Dialog{CallID: dlg.CallID, Local: from.String(), Remote: to.String(), Target: alice.Contact,
		RouteSet: dlg.RouteSet, CSeq: dlg.CSeq + 20, Caller: true}
	res, err = alice.Send(ctx, swapped, sip.MethodUpdate, "", nil, sip.Header{Name: sip.HdrContact, Value: "<" + probe + ">"})
	if err != nil || res.StatusCode != 403 {
		t.Fatalf("UPDATE with the tags swapped: %v %+v, want 403", err, res)
	}
	if res, err := alice.Send(ctx, rewritten(dlg, probe), sip.MethodInfo, "text/plain", []byte("relayed")); err != nil || res.StatusCode != 403 {
		t.Fatalf("INFO to the Contact of the swapped request: %v %+v, want 403", err, res)
	}
	noSink("after swapping tags")
	// The P-CSCF signs the Call-ID and the route set, not the tags: a
	// request whose From tag the handset changed is still the dialog's, and
	// goes to the server's Contact or nowhere (R4-TAGS).
	if res, err := alice.Send(ctx, retagged(t, dlg, dlg.Target, "changed"), sip.MethodInfo, "text/plain", []byte("retagged")); err != nil || res.StatusCode != 200 {
		t.Fatalf("INFO with another From tag to the server's Contact: %v %+v", err, res)
	}
	if nextRequest(atServer, sip.MethodInfo, 2*time.Second) == nil {
		t.Fatal("the INFO with another From tag did not reach the server")
	}
	for _, method := range []string{sip.MethodInfo, sip.MethodBye} {
		if res, err := alice.Send(ctx, retagged(t, dlg, probe, "changed"), method, "", nil); err != nil || res.StatusCode != 403 {
			t.Fatalf("%s with another From tag and a rewritten Request-URI: %v %+v, want 403", method, err, res)
		}
		nothingAt(t, method+" with another From tag", atSink)
	}
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 || nextRequest(atServer, sip.MethodBye, 2*time.Second) == nil {
		t.Fatalf("BYE to the server: %v %+v", err, bye)
	}
}
