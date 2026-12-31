package tas

import (
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func TestRatedTransferGrantOwnership(t *testing.T) {
	as := &TAS{}
	in := proxy.NewRequest(sip.MethodInvite, "sip:b@example.test", "<sip:a@example.test>;tag=a1", "<sip:b@example.test>", "c1", 1)
	r := &proxy.Request{In: in}
	response := sip.NewResponse(in, 200, "OK", "b1")
	rc := &ratedCall{callID: "c1", id: "first", pending: r}
	as.rating.m.Store("c1", rc)
	pc := &proxiedCall{grant: as.grantAtAnswer(r, response)}
	if pc.grant != rc {
		t.Fatal("missed the reservation on the original transaction")
	}
	rc.pending = nil
	rc.dialog = r.CaptureDialog(nil, response)
	rc.fromTag, rc.toTag = "a1", "b1"
	if as.grantAtAnswer(r, sip.NewResponse(in, 200, "OK", "other")) != nil {
		t.Fatal("late fork answer inherited the reservation")
	}
	for _, change := range []func(*takeover){
		func(tk *takeover) { tk.party = "other" },
		func(tk *takeover) { tk.own = "other" },
		func(tk *takeover) { tk.d.callID = "other" },
	} {
		_, tk := takeoverCall(takeoverPending)
		change(tk)
		if pc.bindGrant(tk) || rc.transfer != nil {
			t.Fatal("a different dialog acquired the grant")
		}
	}
	_, first := takeoverCall(takeoverPending)
	_, second := takeoverCall(takeoverPending)
	if !pc.bindGrant(first) || pc.bindGrant(second) {
		t.Fatal("the same grant must serve only one active takeover")
	}
	first.state.Store(takeoverDropped)
	if !pc.bindGrant(second) || second.rated != rc.dialog {
		t.Fatal("a failed attempt prevented a valid retry")
	}
	// Repeated release must cancel pending work once and prevent a bridge.
	as.stopRatedTransfer(first)
	if second.left() {
		t.Fatal("stale release affected the retry")
	}
	as.stopRatedTransfer(second)
	as.stopRatedTransfer(second)
	if !second.left() || second.state.CompareAndSwap(takeoverPending, takeoverReady) {
		t.Fatal("a pending transfer survived release")
	}
	// The existing call record is tied to the original grant even if
	// every SIP identifier is reused after settlement.
	rc.done.Store(true)
	next := &ratedCall{callID: rc.callID, id: "next", dialog: rc.dialog, fromTag: "a1", toTag: "b1"}
	as.rating.m.Store("c1", next)
	_, late := takeoverCall(takeoverPending)
	if pc.bindGrant(late) || next.transfer != nil {
		t.Fatal("stale transfer acquired another reservation")
	}
	next.revoked = true
	pc.grant = next
	if pc.bindGrant(late) {
		t.Fatal("already revoked credit permitted a transfer")
	}
	t.Run("end hooks", func(t *testing.T) {
		d := as.newDialog("leg")
		ran := 0
		d.whenEnded(func(string) {
			if !d.done() {
				t.Error("end hook ran before the close was visible")
			}
			ran++
		})
		d.end("tas")
		// A cut-off may already have closed a consultation by the
		// time the transfer registers its bridge hook.
		d.whenEnded(func(string) { ran++ })
		d.end("remote")
		if !d.done() || ran != 1 || len(d.onEnd) != 0 {
			t.Fatal("ended dialog retained or repeated a bridge hook")
		}
	})
}
