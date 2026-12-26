package app

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestICSCFInDialogNoRoute (R7-SWEEP): the I-CSCF never record-routes, so
// no dialog's route set ends at it. A request in a dialog that reaches it
// from the core with no Route left, as a core node relaying a handset's
// may, is refused 481 and such an ACK dropped, not sent to the
// Request-URI whoever wrote it chose.
func TestICSCFInDialogNoRoute(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	startIMS(t, hss, nil)
	core := trustSender(t) // 127.0.0.1: a core address in this rig
	sink, atSink := dialogPeer(t, "127.0.0.65:0", "sink")
	unspecified, atUnspecified := unspecifiedSink(t, "unspecified")
	icscf := netip.MustParseAddrPort("127.0.0.1:24060")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	inDialog := func(method, ruri string, cseq int, routes ...string) *sip.Message {
		m := proxy.NewRequest(method, ruri, "<sip:+"+alicePhone+"@"+testDomain+">;tag=a1", "<sip:+"+bobPhone+"@"+testDomain+">;tag=b1",
			sip.NewCallID(""), cseq)
		for _, r := range routes {
			m.Add(sip.HdrRoute, r)
		}
		return m
	}
	for _, tc := range []struct {
		what, ruri string
		routes     []string
	}{
		{"no Route", "sip:icscf@" + sink.Local().String(), nil},
		{"only the I-CSCF's own Route entry", "sip:icscf-entry@" + sink.Local().String(), []string{"<sip:" + icscf.String() + ";lr>"}},
		{"an empty Route field", unspecified, []string{""}},
	} {
		res, err := core.Do(ctx, inDialog(sip.MethodInfo, tc.ruri, 2, tc.routes...), icscf, nil)
		if err != nil || res.StatusCode != 481 {
			t.Fatalf("INFO with %s: %v %+v, want 481", tc.what, err, res)
		}
		ack := inDialog(sip.MethodAck, tc.ruri, 1, tc.routes...)
		ack.Prepend(sip.HdrVia, sip.FormatVia("UDP", "127.0.0.1", int(core.Local().Port()), sip.NewBranch(), true))
		if err := core.Send(ack, icscf); err != nil {
			t.Fatal(err)
		}
	}
	noneAt(t, 1500*time.Millisecond, atSink, atUnspecified)
}

// TestPCSCFHandsetRecordRoute (R7-SWEEP): a Record-Route entry a handset
// puts in its own INVITE ends up in the far end's route set beyond the
// entries the handset's P-CSCF signs for it (RFC 3261 §12.1). The far
// end's requests in the dialog come back from the core through that
// P-CSCF, which sends them, ACKs too, to the handset's registration as it
// does every request for the handset, not on to the address the handset
// wrote. (Its own requests go where it likes: the entry heads its own
// route set.)
func TestPCSCFHandsetRecordRoute(t *testing.T) {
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
	written := "<sip:" + sink.Local().String() + ";lr>"
	// What the core sends the sink; the caller's own ACK goes there too.
	fromCore := make(chan *sip.Message, 16)
	go func() {
		for m := range atSink {
			if m.Recv != nil && m.Recv.Src.Addr().String() == trustIP {
				fromCore <- m
			}
		}
	}()

	infos := make(chan *sip.Message, 4)
	alice.SetHooks(func(m *sip.Message) { infos <- m }, nil)
	reinvites := make(chan *sip.Message, 4)
	alice.SetOnReinvite(func(m *sip.Message) { reinvites <- m })
	dlg, res, err := alice.CallWith(ctx, "tel:+"+bobPhone, sip.Header{Name: sip.HdrRecordRoute, Value: written})
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("call: %v %+v", err, res)
	}
	callee := bob.Dialog(dlg.CallID)
	if callee == nil || len(callee.RouteSet) == 0 || !strings.Contains(callee.RouteSet[len(callee.RouteSet)-1], sink.Local().String()) {
		t.Fatalf("the callee's route set does not end with the entry the caller wrote: %+v", callee)
	}
	if res, err := bob.Send(ctx, callee, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=7\r\nDuration=160\r\n")); err != nil || res.StatusCode != 200 {
		t.Fatalf("the callee's INFO: %v %+v", err, res)
	}
	select {
	case m := <-infos:
		if !strings.Contains(string(m.Body), "Signal=7") {
			t.Fatalf("the caller got %q", m.Body)
		}
	case <-time.After(2 * time.Second):
		t.Error("the callee's INFO did not reach the caller's registration")
	}
	// A re-INVITE from the callee, and its ACK.
	if res, err := bob.Send(ctx, callee, sip.MethodInvite, "application/sdp", pcmaSDP(41700)); err != nil || res.StatusCode != 200 {
		t.Fatalf("the callee's re-INVITE: %v %+v", err, res)
	}
	select {
	case <-reinvites:
	case <-time.After(2 * time.Second):
		t.Error("the callee's re-INVITE did not reach the caller's registration")
	}
	ackDialog(t, bob, callee)
	noneAt(t, 1500*time.Millisecond, fromCore)

	if !strings.Contains(dlg.RouteSet[0], sink.Local().String()) {
		t.Fatalf("the caller's route set: %v", dlg.RouteSet)
	}
	dlg.RouteSet = dlg.RouteSet[1:]
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
}
