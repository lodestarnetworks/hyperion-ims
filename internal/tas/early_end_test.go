package tas

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// placedOutcome is what invite returned.
type placedOutcome struct {
	code int
	err  error
}

// placeRinging makes a call (invite, with ctx) through the stand-in s
// and returns its dialog, its INVITE as the stand-in got it, and invite's
// outcome once it comes. The stand-in rings it from the device of tag
// callee (180), which the TAS has taken when placeRinging returns.
func placeRinging(ctx context.Context, t *testing.T, as *TAS, s *placedSCSCF) (*dialog, crossedInvite, <-chan placedOutcome) {
	t.Helper()
	d := as.newDialog("leg")
	d.callID = "early-" + sip.NewTag() + "@ims.example.test"
	rung := make(chan struct{}, 1)
	out := make(chan placedOutcome, 1)
	go func() {
		code, err := as.invite(ctx, d, "<tel:+"+placedParty+">", "tel:"+crossedNumber, "tel:+"+placedParty, crossedSDP, func(code int) {
			if code == 180 {
				select {
				case rung <- struct{}{}:
				default:
				}
			}
		})
		out <- placedOutcome{code, err}
	}()
	if callID := s.ringing(t); callID != d.callID {
		t.Fatalf("the S-CSCF got the INVITE of %s, want %s", callID, d.callID)
	}
	s.mu.Lock()
	inv := s.invites[d.callID]
	s.mu.Unlock()
	s.send(sip.NewResponse(inv.m, 180, "", "callee"), inv.from)
	select {
	case <-rung:
	case <-time.After(10 * time.Second):
		t.Fatal("the TAS did not take the 180")
	}
	return d, inv, out
}

// placedResult waits for invite's outcome.
func placedResult(t *testing.T, out <-chan placedOutcome) placedOutcome {
	t.Helper()
	select {
	case o := <-out:
		return o
	case <-time.After(20 * time.Second):
		t.Fatal("invite did not return")
		return placedOutcome{}
	}
}

// TestPlacedEndedBeforeAnswer (A3): dialogFor matches a request to the
// TAS's Contact by its user part alone, so a BYE can end the dialog of a
// call the TAS makes before the call is answered. The call is then
// cancelled, as a hang-up cancels it, and an answer that still comes, as
// one crossing the CANCEL does, is acknowledged and hung up: one BYE, in
// the dialog the answer made. invite reports the call not answered (487),
// and the records the TAS's entry in the call made of the answer as it
// passed there end as for any hang-up: its parties' busy count, the
// reservation of the rated call (settled once) and the call's record.
// Before, invite took the answer on the ended dialog and nothing hung it
// up: the far end stayed connected, the reservation ran on until its
// time limit, and the busy count until the six-hour sweep. A hang-up
// before the answer, the call cancelled and answered 487 or with an
// answer crossing the CANCEL, goes as before.
func TestPlacedEndedBeforeAnswer(t *testing.T) {
	dir := t.TempDir()
	s := newPlacedSCSCF(t, false) // it rings nothing and answers nothing itself
	as := placedTAS(t, s, nil, "", func(cfg *config.Config) {
		cfg.TAS.Rating.Command = []string{"/bin/sh", "-c", `case "$1" in authorize) printf 'ALLOW\tfixture\t0\n';; complete) echo "$2 $3" >> "$0/result";; esac`, dir}
	})
	s.whenAnswered(func(callID string) { as.busy.start(callID, placedParty) })
	at := placedAt(as)
	const callee = "<tel:" + crossedNumber + ">"
	cancelled := func(t *testing.T, callID string) bool {
		t.Helper()
		return placedEventually(func() bool { return len(s.requests(callID, sip.MethodCancel, "")) == 1 })
	}
	// hungUp checks the answer of the device of tag callee was
	// acknowledged and hung up: one BYE, to its Contact by the route set
	// its 2xx gave, in its dialog.
	hungUp := func(t *testing.T, inv crossedInvite) {
		t.Helper()
		callID := inv.m.CallID()
		s.waitFor(t, 1, callID, sip.MethodBye, "callee")
		time.Sleep(500 * time.Millisecond) // any second BYE
		if n := len(s.requests(callID, sip.MethodAck, "callee")); n == 0 {
			t.Error("the answer was not acknowledged")
		}
		byes := s.requests(callID, sip.MethodBye, "")
		if len(byes) != 1 {
			t.Fatalf("%d BYEs, want 1", len(byes))
		}
		bye := byes[0]
		if n, method, _ := bye.CSeq(); bye.RequestURI != crossedCallee || len(bye.Values(sip.HdrRoute)) != 1 || bye.First(sip.HdrRoute) != "<"+s.uri()+";lr>" ||
			method != sip.MethodBye || n < 2 || bye.FromTag() != inv.m.FromTag() || bye.ToTag() != "callee" {
			t.Fatalf("the BYE: %s, Route %q, CSeq %d %s, tags %q %q", bye.RequestURI, bye.Values(sip.HdrRoute), n, method, bye.FromTag(), bye.ToTag())
		}
	}

	// Each call's busy count is checked against the count before it: a
	// call left counted by a subtest that failed does not fail the next.
	t.Run("a BYE to the TAS's Contact before the answer", func(t *testing.T) {
		base := as.busy.active(placedParty)
		d, inv, out := placeRinging(context.Background(), t, as, s)
		callID := d.callID
		// The TAS's entry in the call: the call authorized as an off-net
		// call the served user makes, with no time limit.
		r := &proxy.Request{Ctx: context.Background(), In: inv.m}
		if !as.authorizeCall(r, served{key: placedParty}, "442079460000") {
			t.Fatal("the call was not authorized")
		}
		v, _ := as.rating.m.Load(callID)
		rc := v.(*ratedCall)
		// A BYE to the TAS's Contact, in no dialog the call has.
		if res := s.do(t, at, sip.MethodBye, "sip:"+d.id+"@"+at.String(), callee+";tag=x1", inv.m.Get(sip.HdrFrom), callID, 2); res.StatusCode != 200 {
			t.Fatalf("the BYE to the TAS's Contact: %d", res.StatusCode)
		}
		if !placedEventually(d.done) {
			t.Fatal("the BYE did not end the dialog")
		}
		if !cancelled(t, callID) {
			t.Error("the INVITE was not cancelled when its dialog ended")
		}
		// The callee answers all the same, its 2xx crossing the CANCEL:
		// the entry answers the reservation, makes the call's record and
		// counts its parties busy as the 2xx passes there.
		ok := s.ok200(inv, "callee")
		r.OnReply(nil, ok)
		r.OnDone(ok)
		pd := &proxy.Dialog{CallID: callID, Caller: proxy.DialogSide{To: inv.m.Get(sip.HdrFrom)}, Callee: proxy.DialogSide{To: callee + ";tag=callee"}}
		as.proxied.put(callID+"|o", &proxiedCall{pd: pd, s: served{uri: "tel:+" + placedParty, key: placedParty, orig: true}, caller: true, since: time.Now()})
		s.late(callID, "callee")
		if o := placedResult(t, out); o.code != 487 || !errors.Is(o.err, errEndedEarly) {
			t.Errorf("invite returned %d %v, want 487 and the dialog's early end", o.code, o.err)
		}
		hungUp(t, inv)
		if n := as.busy.active(placedParty); n != base {
			t.Errorf("counted busy %d times after the answer was hung up, want %d", n, base)
		}
		if as.proxied.get(callID+"|o") != nil {
			t.Error("the call's record outlived the call")
		}
		if _, held := as.rating.m.Load(callID); held || !rc.done.Load() {
			t.Fatal("the reservation was not settled")
		}
		var got []string
		placedEventually(func() bool {
			b, _ := os.ReadFile(filepath.Join(dir, "result"))
			got = got[:0]
			for _, line := range strings.Split(string(b), "\n") {
				if id, secs, ok := strings.Cut(line, " "); ok && id == rc.id {
					got = append(got, secs)
				}
			}
			return len(got) > 0
		})
		if len(got) != 1 {
			t.Fatalf("settled %d times (for %q s), want once", len(got), got)
		}
		if secs, err := strconv.Atoi(got[0]); err != nil || secs < 1 || secs > 10 {
			t.Fatalf("settled for %q s, want the time the call lasted", got[0])
		}
		placedReleased(t, as)
	})

	t.Run("a hang-up before the answer, answered 487", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		d, inv, out := placeRinging(ctx, t, as, s)
		cancel()
		if !cancelled(t, d.callID) {
			t.Fatal("the INVITE was not cancelled")
		}
		s.send(sip.NewResponse(inv.m, 487, "", "callee"), inv.from)
		if o := placedResult(t, out); o.code != 487 || !errors.Is(o.err, context.Canceled) {
			t.Fatalf("invite returned %d %v, want 487 and the context's cancellation", o.code, o.err)
		}
		if d.done() {
			t.Fatal("invite ended the dialog of a call that was not answered: its caller does")
		}
		d.end("tas")
		time.Sleep(300 * time.Millisecond) // any BYE
		if n := len(s.requests(d.callID, sip.MethodBye, "")); n != 0 {
			t.Fatalf("%d BYEs for a call that was not answered", n)
		}
		placedReleased(t, as)
	})

	t.Run("a hang-up before the answer, the answer crossing the CANCEL", func(t *testing.T) {
		base := as.busy.active(placedParty)
		ctx, cancel := context.WithCancel(context.Background())
		d, inv, out := placeRinging(ctx, t, as, s)
		cancel()
		if !cancelled(t, d.callID) {
			t.Fatal("the INVITE was not cancelled")
		}
		s.late(d.callID, "callee")
		if o := placedResult(t, out); o.code != 487 || !errors.Is(o.err, context.Canceled) {
			t.Fatalf("invite returned %d %v, want 487 and the context's cancellation", o.code, o.err)
		}
		if !d.done() {
			t.Fatal("the dialog of the answer hung up had not ended when invite returned")
		}
		hungUp(t, inv)
		if n := as.busy.active(placedParty); n != base {
			t.Fatalf("counted busy %d times after the answer was hung up, want %d", n, base)
		}
		placedReleased(t, as)
	})
}

// TestAnswerAfterCancelProvisional (VF14A-3): once invite has cancelled a
// call, as its caller hung up or its dialog ended, a provisional response
// in the wait for the CANCEL's outcome takes it back to its first select.
// There the call's end and a 2xx queued behind the provisional are both
// ready, and either may be taken. The 2xx is hung up all the same, as an
// answer that crossed the CANCEL is: invite reports the call not answered
// (487), and the answer gets its ACK and one BYE. Before, when its caller
// had hung up, invite took that 2xx as the call's answer about half the
// time, and reported the call answered: the callee stayed connected to
// nobody, and no BYE went. Here, in many rounds of each, three 183s and
// the 2xx come back to back once the CANCEL has gone.
func TestAnswerAfterCancelProvisional(t *testing.T) {
	s := newPlacedSCSCF(t, false) // it rings nothing and answers nothing itself
	as := placedTAS(t, s, nil, "", nil)
	at := placedAt(as)
	const callee = "<tel:" + crossedNumber + ">"
	for _, c := range []struct {
		what string
		// end gives the call up: d is its dialog, inv its INVITE, cancel
		// ends the context invite was given.
		end func(t *testing.T, d *dialog, inv crossedInvite, cancel context.CancelFunc)
		why error // invite's error
	}{
		{"its caller hangs up", func(t *testing.T, _ *dialog, _ crossedInvite, cancel context.CancelFunc) { cancel() }, context.Canceled},
		{"a BYE to the TAS's Contact", func(t *testing.T, d *dialog, inv crossedInvite, _ context.CancelFunc) {
			t.Helper()
			if res := s.do(t, at, sip.MethodBye, "sip:"+d.id+"@"+at.String(), callee+";tag=x1", inv.m.Get(sip.HdrFrom), d.callID, 2); res.StatusCode != 200 {
				t.Fatalf("the BYE to the TAS's Contact: %d", res.StatusCode)
			}
		}, errEndedEarly},
	} {
		t.Run(c.what, func(t *testing.T) {
			var calls []crossedInvite
			for round := range 30 {
				ctx, cancel := context.WithCancel(context.Background())
				d, inv, out := placeRinging(ctx, t, as, s)
				calls = append(calls, inv)
				c.end(t, d, inv, cancel)
				if !placedEventually(func() bool { return len(s.requests(d.callID, sip.MethodCancel, "")) == 1 }) {
					t.Fatalf("round %d: the INVITE was not cancelled", round)
				}
				for range 3 {
					s.send(sip.NewResponse(inv.m, 183, "", "callee"), inv.from)
				}
				s.send(s.ok200(inv, "callee"), inv.from)
				o := placedResult(t, out)
				cancel()
				if o.code != 487 || !errors.Is(o.err, c.why) {
					d.hangup("")
					t.Fatalf("round %d: invite returned %d %v once the call was cancelled, want 487 and %v", round, o.code, o.err, c.why)
				}
				if !d.done() {
					t.Fatalf("round %d: the dialog of the answer hung up had not ended when invite returned", round)
				}
				s.waitFor(t, 1, d.callID, sip.MethodBye, "callee")
				placedReleased(t, as)
			}
			time.Sleep(300 * time.Millisecond) // any second ACK or BYE
			for round, inv := range calls {
				callID := inv.m.CallID()
				acks, byes := s.requests(callID, sip.MethodAck, "callee"), s.requests(callID, sip.MethodBye, "")
				if len(acks) != 1 || len(byes) != 1 {
					t.Fatalf("round %d: %d ACKs and %d BYEs, want one each", round, len(acks), len(byes))
				}
				if bye := byes[0]; bye.RequestURI != crossedCallee || bye.FromTag() != inv.m.FromTag() || bye.ToTag() != "callee" {
					t.Fatalf("round %d: the BYE: %s, tags %q %q", round, bye.RequestURI, bye.FromTag(), bye.ToTag())
				}
			}
		})
	}
}
