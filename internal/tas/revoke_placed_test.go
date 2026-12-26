package tas

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// revokeFar is the host of the callee's Contact in TestRevokePlacedRated's
// calls, where the entry's BYE to the callee leg goes: a name only the
// test's resolver knows.
const revokeFar = "callee.revoke.example.test"

// TestRevokePlacedRated (VF13A-4): the rating helper's uuid_kill of a rated
// call the TAS makes has the TAS's entry in the call send a BYE to both
// legs (revokeRatedCall). The caller's leg is the TAS's own dialog, which
// the BYE ends: its end (placedOver) still ends the call's busy count and
// its record at the entry, but leaves the reservation to the revocation.
// The revocation settles it once when both legs confirm the BYE. When the
// callee's leg does not (its Contact's host does not resolve), the
// reservation stays and uuid_exists says so, and the helper's next pass
// completes it, the TAS answering 481 for its own leg, which has gone.
// The TAS's leg may end after the revocation's attempt is over (its end
// hooks take a while): the reservation stays all the same. An ordinary
// hang-up of the call still settles it once, for the time the call
// lasted (VF14A-4). Before, the end of the TAS's leg settled the
// reservation the revocation was releasing: a callee leg that had not
// confirmed the BYE was never revoked again, as uuid_exists already said
// false.
//
// VF14A-1: nor does a BYE in the call that passes the TAS's entry settle
// a reservation the helper has revoked, as the revocation's attempt is
// under way or once it is over: the TAS's own, from its side (as it hangs
// up an answer that came after its dialog ended, invite's crossed), or
// the far end's. Nor does the end of the TAS's dialog in a rated call it
// took over by a transfer (release). Each leaves the reservation to the
// helper's next pass, which settles it once. Before, each settled it,
// though the callee's leg had not confirmed the revocation's BYE. Such a
// call taken over and ended as any is still settled once.
func TestRevokePlacedRated(t *testing.T) {
	dir := t.TempDir()
	s := newPlacedSCSCF(t, false)
	logs := &placedLog{}
	// Each call has an allowance of an hour: a reservation settled at its
	// allowance, or at none, is not one settled for the time it lasted.
	as := placedTAS(t, s, logs.logger(), "", func(cfg *config.Config) {
		cfg.TAS.Rating.Command = []string{"/bin/sh", "-c", `case "$1" in authorize) printf 'ALLOW\tfixture\t3600\n';; complete) echo "$2 $3" >> "$0/result";; esac`, dir}
	})
	at := placedAt(as)
	// The callee's Contact resolves, as a name the resolver is given (a
	// pool's), to the stand-in S-CSCF, which answers the callee leg's BYE
	// 200, once resolves is set. Until then it does not resolve, and the
	// callee's leg cannot confirm the BYE. While hold is set, its lookup
	// waits for hold to close (holding counts the lookups waiting).
	var (
		resolves atomic.Bool
		hold     atomic.Pointer[chan struct{}]
		holding  atomic.Int32
	)
	far := s.conn.LocalAddr().(*net.UDPAddr).AddrPort()
	as.Node.E.Res.SetPools(func(host string, _ int, proto, _ string) ([]transport.Target, bool) {
		if host != revokeFar {
			return nil, false
		}
		if h := hold.Load(); h != nil {
			holding.Add(1)
			<-*h
			holding.Add(-1)
		}
		if !resolves.Load() {
			return nil, true
		}
		return []transport.Target{{Proto: proto, Addr: far}}, true
	})
	const caller, callee = "<tel:+" + placedParty + ">", "<tel:" + crossedNumber + ">"
	// entry holds a call at the TAS's entry in it as an off-net call the
	// served user makes (its tag a1, the callee's b1), the caller's Contact
	// contact, with its allowance: authorized and answered there, its
	// record made and its parties counted busy. The entry's BYE to the
	// caller goes to contact, its BYE to the callee to the callee's
	// Contact.
	entry := func(t *testing.T, callID, contact string) (*proxiedCall, *ratedCall) {
		t.Helper()
		inv := proxy.NewRequest(sip.MethodInvite, "tel:"+crossedNumber, caller+";tag=a1", callee, callID, 1)
		inv.Add(sip.HdrContact, contact)
		r := &proxy.Request{Ctx: context.Background(), In: inv}
		if !as.authorizeCall(r, served{key: placedParty}, "442079460000") {
			t.Fatal("the call was not authorized")
		}
		v, _ := as.rating.m.Load(callID)
		rc := v.(*ratedCall)
		ok := sip.NewResponse(inv, 200, "OK", "b1")
		ok.Add(sip.HdrContact, "<sip:callee@"+revokeFar+">")
		r.OnReply(nil, ok)
		r.OnDone(ok)
		pd := &proxy.Dialog{CallID: callID, Caller: proxy.DialogSide{To: caller + ";tag=a1"}, Callee: proxy.DialogSide{To: callee + ";tag=b1"}}
		pc := &proxiedCall{pd: pd, s: served{uri: "tel:+" + placedParty, key: placedParty, orig: true}, caller: true, since: time.Now()}
		as.proxied.put(callID+"|o", pc)
		as.busy.start(callID, placedParty)
		return pc, rc
	}
	// rated is a call the TAS makes (its tag a1, the callee's b1), held at
	// the TAS's entry in it (entry): the entry's BYE to the caller goes to
	// the TAS's Contact.
	rated := func(t *testing.T) (*dialog, *ratedCall) {
		t.Helper()
		callID := "revoke-" + sip.NewTag() + "@ims.example.test"
		d := placedLeg(as, callID, "<"+s.uri()+";lr>", true)
		_, rc := entry(t, callID, d.contact)
		return d, rc
	}
	// takenOver is a call the TAS proxies, held at the TAS's entry in it
	// (entry) and taken over by a transfer: the TAS's dialog with the
	// transferee (the callee, b1) in the transferor's name (a1), whose end
	// releases the call (release), as runTransfer has it. The entry's BYE
	// to the caller goes to the transferor's Contact, at the stand-in,
	// which answers it.
	takenOver := func(t *testing.T) (*dialog, *ratedCall) {
		t.Helper()
		callID := "taken-" + sip.NewTag() + "@ims.example.test"
		pc, rc := entry(t, callID, "<sip:transferor@"+far.String()+">")
		db := placedLeg(as, callID, "<"+s.uri()+";lr>", false)
		tk := newTakeover(db, "o", []string{"<sip:transferor.example.test;lr>"})
		tk.state.Store(takeoverReady)
		pc.held.Store(tk)
		pc.taken.Store(true)
		db.whenEnded(func(string) { as.release(pc, tk) })
		return db, rc
	}
	// completions lists what the rating program was told of rc's
	// reservation: the seconds it lasted, once for each completion.
	completions := func(rc *ratedCall) []string {
		b, _ := os.ReadFile(filepath.Join(dir, "result"))
		var got []string
		for _, line := range strings.Split(string(b), "\n") {
			if id, secs, ok := strings.Cut(line, " "); ok && id == rc.id {
				got = append(got, secs)
			}
		}
		return got
	}
	// settledOnce waits for rc's reservation to be settled, checks it is
	// once, and returns the seconds it was settled for.
	settledOnce := func(t *testing.T, rc *ratedCall) int {
		t.Helper()
		if !placedEventually(func() bool { return len(completions(rc)) > 0 }) {
			t.Fatal("the reservation was not settled")
		}
		time.Sleep(300 * time.Millisecond) // any second completion
		got := completions(rc)
		if len(got) != 1 {
			t.Fatalf("settled %d times (for %q s), want once", len(got), got)
		}
		secs, err := strconv.Atoi(got[0])
		if err != nil {
			t.Fatal(err)
		}
		if as.ratingControl("uuid_exists", rc.id) != "false\n" {
			t.Fatal("uuid_exists true once settled")
		}
		return secs
	}
	held := func(t *testing.T, rc *ratedCall, what string) {
		t.Helper()
		if _, ok := as.rating.m.Load(rc.callID); !ok || rc.done.Load() || len(completions(rc)) != 0 {
			t.Fatalf("the reservation was settled %s", what)
		}
		if got := as.ratingControl("uuid_exists", rc.id); got != "true\n" {
			t.Fatalf("uuid_exists %q %s, want true", got, what)
		}
	}
	releasing := func(rc *ratedCall) bool {
		rc.mu.Lock()
		defer rc.mu.Unlock()
		return rc.releasing
	}
	// attempted waits for the revocation's attempt to be over: both legs
	// answered the BYE, or the wait for them ended.
	attempted := func(t *testing.T, rc *ratedCall) {
		t.Helper()
		if !placedEventually(func() bool { return !releasing(rc) }) {
			t.Fatal("the revocation did not end")
		}
	}
	// kill asks for rc's revocation, as the rating helper's uuid_kill does.
	kill := func(t *testing.T, rc *ratedCall) {
		t.Helper()
		if got := as.ratingControl("uuid_kill", rc.id+" NORMAL_CLEARING"); got != "+OK\n" {
			t.Fatalf("uuid_kill: %q", got)
		}
	}
	// revoke is kill, and waits for the attempt to be over (attempted).
	revoke := func(t *testing.T, rc *ratedCall) {
		t.Helper()
		kill(t, rc)
		attempted(t, rc)
	}
	// entryOver waits for the call's busy count and record at the TAS's
	// entry to end, as the TAS's leg ends (placedOver, release).
	entryOver := func(t *testing.T, d *dialog) {
		t.Helper()
		if !placedEventually(func() bool { return as.proxied.get(d.callID+"|o") == nil && as.busy.active(placedParty) == 0 }) {
			t.Fatalf("at the entry after the TAS's leg ended: the record kept %v, counted busy %d times",
				as.proxied.get(d.callID+"|o") != nil, as.busy.active(placedParty))
		}
		if !d.done() {
			t.Fatal("the TAS's leg did not end")
		}
	}
	// unconfirmed lists the warnings that a revocation was not confirmed
	// by both legs.
	unconfirmed := func() []string {
		var out []string
		for _, line := range strings.Split(logs.String(), "\n") {
			if strings.Contains(line, "rating revocation not confirmed by both call legs") {
				out = append(out, line)
			}
		}
		return out
	}
	// oneUnconfirmed checks one more warning than warned, the caller's leg
	// 200 and the callee's none.
	oneUnconfirmed := func(t *testing.T, warned int) {
		t.Helper()
		got := unconfirmed()
		if len(got) != warned+1 || !strings.Contains(got[len(got)-1], "caller_status=200") || !strings.Contains(got[len(got)-1], "callee_status=0") {
			t.Fatalf("the warnings of revocations not confirmed: %q, want one more, the caller's leg 200 and the callee's none", got[warned:])
		}
	}
	// throughEntry has a BYE in the rated call of d's Call-ID pass the
	// TAS's entry in the call on its way, from the TAS's side (its tag a1)
	// to the callee's Contact, or from the far end's (b1) to the TAS's
	// Contact, as the stand-in S-CSCF hands it there; the entry relays it
	// to the stand-in, which answers it.
	throughEntry := func(t *testing.T, d *dialog, fromTAS bool, cseq int) {
		t.Helper()
		ruri, from, to := "sip:callee@"+revokeFar, caller+";tag=a1", callee+";tag=b1"
		if !fromTAS {
			ruri, from, to = "sip:"+d.id+"@"+at.String(), callee+";tag=b1", caller+";tag=a1"
		}
		res := s.do(t, at, sip.MethodBye, ruri, from, to, d.callID, cseq, "<sip:"+at.String()+";lr;tas=o>", "<"+s.uri()+";lr>")
		if res.StatusCode != 200 {
			t.Fatalf("the BYE through the entry: %d", res.StatusCode)
		}
		if n := len(s.requests(d.callID, sip.MethodBye, tagOf(to))); n == 0 {
			t.Fatal("the entry did not relay the BYE")
		}
	}

	t.Run("both legs confirm", func(t *testing.T) {
		resolves.Store(true)
		d, rc := rated(t)
		warned := len(unconfirmed())
		revoke(t, rc)
		settledOnce(t, rc)
		entryOver(t, d)
		if n := len(unconfirmed()) - warned; n != 0 {
			t.Fatalf("%d revocations not confirmed", n)
		}
	})

	t.Run("the callee leg does not confirm", func(t *testing.T) {
		resolves.Store(false)
		d, rc := rated(t)
		warned := len(unconfirmed())
		revoke(t, rc)
		entryOver(t, d)
		held(t, rc, "though the callee's leg did not confirm the BYE")
		oneUnconfirmed(t, warned)
		// The TAS's leg has gone: the BYE of the helper's next pass gets
		// 481 there, as this one does.
		if res := s.do(t, at, sip.MethodBye, "sip:"+d.id+"@"+at.String(), callee+";tag=b1", caller+";tag=a1", d.callID, 9); res.StatusCode != 481 {
			t.Fatalf("a BYE to the TAS's ended leg: %d, want 481", res.StatusCode)
		}
		// The helper's next pass, the callee's Contact resolving now.
		resolves.Store(true)
		revoke(t, rc)
		settledOnce(t, rc)
		if n := len(unconfirmed()) - warned; n != 1 {
			t.Fatalf("%d revocations not confirmed, want only the first", n)
		}
	})

	t.Run("the TAS's leg ends after the attempt", func(t *testing.T) {
		resolves.Store(false)
		d, rc := rated(t)
		// The leg's end hooks run before its end at the entry (placedOver),
		// here until the revocation's attempt is over: its end comes after
		// that, as it may when its hooks take a while.
		d.whenEnded(func(string) { placedEventually(func() bool { return !releasing(rc) }) })
		revoke(t, rc)
		entryOver(t, d)
		held(t, rc, "as the TAS's leg ended after the revocation's attempt")
		resolves.Store(true)
		revoke(t, rc)
		settledOnce(t, rc)
	})

	t.Run("a BYE through the entry during the attempt", func(t *testing.T) {
		resolves.Store(false)
		d, rc := rated(t)
		warned := len(unconfirmed())
		gate := make(chan struct{})
		hold.Store(&gate)
		open := func() {
			if hold.CompareAndSwap(&gate, nil) {
				close(gate)
			}
		}
		t.Cleanup(open)
		kill(t, rc)
		// The revocation's BYE has ended the TAS's leg, and its BYE to the
		// callee's leg waits for its next hop.
		if !placedEventually(func() bool { return d.done() && holding.Load() > 0 }) {
			t.Fatalf("the TAS's leg ended %v, %d lookups of the callee's Contact waiting", d.done(), holding.Load())
		}
		entryOver(t, d)
		// The TAS's BYE in the call, as it sends one hanging up an answer
		// that came after its dialog had ended (invite's crossed), passes
		// the entry while the revocation's attempt is under way.
		throughEntry(t, d, true, 3)
		if !releasing(rc) {
			t.Fatal("the revocation's attempt was over before the BYE passed the entry")
		}
		held(t, rc, "by a BYE from the TAS's side that passed the entry during the revocation's attempt")
		// The callee's leg does not confirm the revocation's BYE.
		open()
		attempted(t, rc)
		held(t, rc, "though the callee's leg did not confirm the revocation's BYE")
		oneUnconfirmed(t, warned)
		// The helper's next pass.
		resolves.Store(true)
		revoke(t, rc)
		settledOnce(t, rc)
	})

	t.Run("the far end's BYE through the entry after the attempt", func(t *testing.T) {
		resolves.Store(false)
		d, rc := rated(t)
		warned := len(unconfirmed())
		revoke(t, rc)
		entryOver(t, d)
		oneUnconfirmed(t, warned)
		throughEntry(t, d, false, 5)
		held(t, rc, "by the far end's BYE that passed the entry after the revocation's attempt")
		resolves.Store(true)
		revoke(t, rc)
		settledOnce(t, rc)
	})

	t.Run("a call the TAS took over, revoked", func(t *testing.T) {
		resolves.Store(false)
		db, rc := takenOver(t)
		warned := len(unconfirmed())
		revoke(t, rc)
		oneUnconfirmed(t, warned)
		// The TAS's dialog with the transferee ends: it hangs up, as when
		// the target hangs up (runTransfer).
		db.hangup("")
		entryOver(t, db)
		held(t, rc, "as the TAS's dialog in the call it took over ended")
		resolves.Store(true)
		revoke(t, rc)
		settledOnce(t, rc)
	})

	t.Run("a call the TAS took over, ended as any", func(t *testing.T) {
		resolves.Store(true)
		db, rc := takenOver(t)
		db.hangup("")
		entryOver(t, db)
		if secs := settledOnce(t, rc); secs < 1 || secs > 3 {
			t.Fatalf("settled for %d s, want the time the call lasted", secs)
		}
	})

	t.Run("an ordinary hang-up", func(t *testing.T) {
		resolves.Store(true)
		d, rc := rated(t)
		// The call lasts 2.1 s: settled for 3 (rounded up), a little more
		// on a slow machine; neither none nor its allowance.
		time.Sleep(2100 * time.Millisecond)
		d.hangup("")
		if secs := settledOnce(t, rc); secs < 3 || secs > 5 {
			t.Fatalf("settled for %d s, want the 3 the call lasted", secs)
		}
		entryOver(t, d)
		if got := as.ratingControl("uuid_kill", rc.id+" NORMAL_CLEARING"); !strings.HasPrefix(got, "-ERR No such channel") {
			t.Fatalf("uuid_kill once settled: %q", got)
		}
	})
	placedReleased(t, as)
}
