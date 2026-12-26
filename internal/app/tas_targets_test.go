package app

import (
	"context"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
)

// TestTASStoredTargetNotPlain (R7-TAS-TARGETS): a forwarding target that
// is not a plain URI, stored before such targets were refused or
// replicated from an older node, is skipped where it is used: the call
// reaches the subscriber as if it were not set, and nothing goes to the
// address hidden in it. The subscriber's other settings still change; a
// new such target is refused.
func TestTASStoredTargetNotPlain(t *testing.T) {
	a, newUE := startTAS(t, nil)
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	sink, atSink := dialogPeer(t, "127.0.0.65:0", "sink")
	hidden := "sip:+" + carolPhone + "@" + testDomain + ";x=<sip:" + sink.Local().String() + ">"
	svc, _ := a.T.Services(bobPhone)
	svc.Forwarding.Unconditional = hidden
	if err := a.T.Store.SetReplicated(bobPhone, svc); err != nil {
		t.Fatal(err)
	}
	setServices(t, a, bobPhone, func(s *tas.Services) { s.CallWaiting = !s.CallWaiting })
	again, _ := a.T.Services(bobPhone)
	again.Forwarding.Busy = "sip:+" + carolPhone + "@" + testDomain + ";y=<sip:" + sink.Local().String() + ">"
	if err := a.T.Store.Set(bobPhone, again); err == nil {
		t.Fatal("a new forwarding target that is not plain was taken")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dlg, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("call: %v %+v", err, res)
	}
	if bob.Dialog(dlg.CallID) == nil {
		t.Fatal("the call was not answered by the subscriber")
	}
	noneAt(t, time.Second, atSink)
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
}
