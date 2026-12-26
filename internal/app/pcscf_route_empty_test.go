package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestPCSCFEmptyRouteValue: forwarding goes by the first value of the
// first Route field, and by the Request-URI when that is empty. A handset
// that writes an empty Route value into its route set does not get a
// P-CSCF to send its request to the Request-URI it wrote (R6-PARSE): the
// caller's P-CSCF drops the empty value as every node does
// (R7-EMPTY-ROUTE), so the request follows the rest of the route set; the
// callee's P-CSCF sends it, an ACK too, to the callee's registration as it
// does every request for the callee.
func TestPCSCFEmptyRouteValue(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	startTrustIMS(t, hss, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	alice := trustUE(t, "001010000000001", "127.0.0.64:0", false)
	bob := trustUE(t, "001010000000002", "127.0.0.62:0", false)
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
	}
	sink, atSink := dialogPeer(t, "127.0.0.65:0", "sink")
	probe := "sip:probe@" + sink.Local().String()
	// What reaches bob's address for no user of his: the probe's requests.
	atBob := make(chan *sip.Message, 8)
	bob.T.SetHandler(func(m *sip.Message) {
		select {
		case atBob <- m:
		default:
		}
		if m.Method != sip.MethodAck {
			bob.T.Respond(m, 200, "OK", "")
		}
	})
	dlg, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("call: %v %+v", err, res)
	}
	// The route set starts with the caller's P-CSCF entries and ends with
	// the callee's, each pair with a signed one facing the handset.
	rs, pcscf := dlg.RouteSet, trustIP+":25060"
	ahead := 0
	for ahead < len(rs) && strings.Contains(rs[ahead], pcscf) {
		ahead++
	}
	n := len(rs)
	if ahead != 2 || n < 5 || !strings.Contains(rs[0], ";rs=") || !strings.Contains(rs[n-1], ";rs=") || !strings.Contains(rs[n-2], pcscf) {
		t.Fatalf("route set %v", rs)
	}
	routes := func(parts ...[]string) []string {
		var out []string
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	cseq := dlg.CSeq
	to := func(target string, routeSet []string) *ua.Dialog {
		cseq += 10
		return &ua.Dialog{CallID: dlg.CallID, LocalTag: dlg.LocalTag, RemoteTag: dlg.RemoteTag, Local: dlg.Local, Remote: dlg.Remote,
			Target: target, RouteSet: routeSet, CSeq: cseq, Caller: true}
	}
	for _, tc := range []struct {
		what   string
		routes []string
	}{
		{"an empty Route field ahead of the route set", routes(rs[:ahead], []string{""}, rs[ahead:])},
		{"an empty Route value ahead of the route set", routes(rs[:ahead], []string{", " + rs[ahead]}, rs[ahead+1:])},
	} {
		if res, err := alice.Send(ctx, to(probe, tc.routes), sip.MethodInfo, "", nil); err != nil || res.StatusCode != 200 {
			t.Errorf("INFO with %s: %v %+v, want 200 from the callee", tc.what, err, res)
		}
		nothingAt(t, "INFO with "+tc.what, atSink)
		if m := nextRequest(atBob, sip.MethodInfo, 2*time.Second); m == nil {
			t.Errorf("INFO with %s: not sent along the route set to the callee's registration", tc.what)
		}
	}
	for _, tc := range []struct {
		what   string
		routes []string
	}{
		{"an empty Route field ahead of the callee's P-CSCF entry", routes(rs[:n-1], []string{""}, rs[n-1:])},
		{"an empty Route value ahead of the callee's P-CSCF entry", routes(rs[:n-1], []string{", " + rs[n-1]})},
	} {
		if _, err := alice.Send(ctx, to(probe, tc.routes), sip.MethodInfo, "", nil); err != nil {
			t.Fatal(err)
		}
		nothingAt(t, "INFO with "+tc.what, atSink)
		if m := nextRequest(atBob, sip.MethodInfo, 2*time.Second); m == nil {
			t.Errorf("INFO with %s: not sent to the callee's registration", tc.what)
		}
		ackDialog(t, alice, to(probe, tc.routes))
		nothingAt(t, "ACK with "+tc.what, atSink)
		if m := nextRequest(atBob, sip.MethodAck, 2*time.Second); m == nil {
			t.Errorf("ACK with %s: not sent to the callee's registration", tc.what)
		}
	}
	// The dialog's own requests still pass.
	infos := make(chan *sip.Message, 4)
	bob.SetHooks(func(m *sip.Message) { infos <- m }, nil)
	if res, err := alice.Send(ctx, dlg, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=1\r\nDuration=160\r\n")); err != nil || res.StatusCode != 200 {
		t.Fatalf("INFO in the dialog: %v %+v", err, res)
	}
	select {
	case <-infos:
	case <-time.After(2 * time.Second):
		t.Fatal("the INFO never reached the callee")
	}
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
}
