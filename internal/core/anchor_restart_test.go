package core

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// TestAnchorLegKeyAgain (R10-CORE-ANCHOR-RACE): a call leg ends, and a
// new one with the same key (the same Call-ID and leg) is anchored before
// the release of the ended one has run. The new leg gets a session of its
// own, which the release of the ended leg leaves alone: it carries the new
// call's media both ways after that release. The ended leg's session is
// gone with its ports, its traffic recorded on its own record, and once
// both legs end nothing of them is left on the relay.
func TestAnchorLegKeyAgain(t *testing.T) {
	e := relayEnv(t)
	relay := e.Anchor("builtin").(*media.Relay)
	all := relay.FreePorts()
	ctx := context.Background()
	const callID = "again@test"
	key := calls.Key("accounts", callID, "t")
	// call sets a leg's call up: where the caller sends its media, and
	// where the callee does.
	call := func(ml *MediaLeg, caller, callee *rtpPeer) (callerSends, calleeSends netip.AddrPort) {
		t.Helper()
		offer, err := ml.Pass(ctx, SDPOffer, true, "caller-tag", audioSDP("127.0.0.1", caller.port()))
		if err != nil {
			t.Fatal(err)
		}
		answer, err := ml.Pass(ctx, SDPAnswer, false, "callee-tag", audioSDP("127.0.0.1", callee.port()))
		if err != nil {
			t.Fatal(err)
		}
		return relayAt(t, answer), relayAt(t, offer)
	}
	flows := func(from, to *rtpPeer, at netip.AddrPort) bool {
		t.Helper()
		for range 5 {
			from.send(t, at)
			if ssrc, _, ok := to.recv(200 * time.Millisecond); ok && ssrc == from.ssrc {
				return true
			}
		}
		return false
	}

	// The first leg, with its call's media flowing. The first of its
	// releases waits until the test lets it go on, so that the leg's
	// anchoring is released only after the new leg has been anchored.
	e.Calls.Start(&calls.Call{Key: key, CallID: callID, FromTag: "caller-tag"})
	releasing, goOn := make(chan struct{}), make(chan struct{})
	e.Calls.OnCleanup(key, func(*calls.Call) {
		close(releasing)
		<-goOn
	})
	first := e.AnchorLeg("builtin", key, callID, "caller-tag", MediaOptions{})
	if first == nil {
		t.Fatal("the first leg was not anchored")
	}
	caller1, callee1 := newRTPPeer(t, "127.0.0.1", 0x1111), newRTPPeer(t, "127.0.0.1", 0x2222)
	callerSends1, _ := call(first, caller1, callee1)
	if !flows(caller1, callee1, callerSends1) {
		t.Fatal("no media in the first call")
	}
	ended := make(chan calls.Call, 1)
	go func() {
		rec, _ := e.Calls.End(key, 200, "", "party")
		ended <- rec
	}()
	<-releasing

	// The first leg is out of the table and its anchoring not released:
	// the same key starts a new leg, anchored and set up.
	e.Calls.Start(&calls.Call{Key: key, CallID: callID, FromTag: "caller-tag"})
	second := e.AnchorLeg("builtin", key, callID, "caller-tag", MediaOptions{})
	if second == nil {
		t.Fatal("the new leg was not anchored")
	}
	caller2, callee2 := newRTPPeer(t, "127.0.0.1", 0x3333), newRTPPeer(t, "127.0.0.1", 0x4444)
	callerSends2, calleeSends2 := call(second, caller2, callee2)
	close(goOn)
	var rec calls.Call
	select {
	case rec = <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the first leg's release did not finish")
	}

	// The release of the first leg left the new leg's session.
	if s := relay.Sessions(); len(s) != 1 || s[0].Key != key {
		t.Fatalf("relay sessions after the first leg's release: %+v", s)
	}
	if !flows(caller2, callee2, callerSends2) || !flows(callee2, caller2, calleeSends2) {
		t.Fatal("the new call's media does not flow both ways after the first leg's release")
	}
	// The first leg's session went with its ports, and what it relayed is
	// on its own record.
	if free := relay.FreePorts(); free != all-2 {
		t.Errorf("%d of %d port pairs free, want all but the new call's 2", free, all)
	}
	if rec.MediaStats == nil || rec.MediaStats.FromCaller.Packets == 0 {
		t.Errorf("the first leg's record has no media statistics: %+v", rec.MediaStats)
	}
	if flows(caller1, callee1, callerSends1) {
		t.Error("the first call's media is still relayed")
	}

	// The new leg's own release deletes its session and forgets its
	// anchoring.
	e.Calls.End(key, 200, "", "party")
	if s := relay.Sessions(); len(s) != 0 || relay.FreePorts() != all {
		t.Errorf("after both legs: sessions %+v, %d of %d port pairs free", s, relay.FreePorts(), all)
	}
	e.anchorMu.Lock()
	left := len(e.anchorings)
	e.anchorMu.Unlock()
	if left != 0 {
		t.Errorf("%d anchorings kept after both legs ended", left)
	}
}

// TestAnchorLegTwice: anchoring a live leg again (a function's second
// INVITE for it) goes on with the leg's session, which its release
// deletes once.
func TestAnchorLegTwice(t *testing.T) {
	e := relayEnv(t)
	relay := e.Anchor("builtin").(*media.Relay)
	all := relay.FreePorts()
	ctx := context.Background()
	key := calls.Key("pcscf", "twice@test", "orig")
	ml := leg(t, e, key, "twice@test")
	offer, err := ml.Pass(ctx, SDPOffer, true, "caller-tag", audioSDP("127.0.0.1", 4000))
	if err != nil {
		t.Fatal(err)
	}
	again := e.AnchorLeg("builtin", key, "twice@test", "caller-tag", MediaOptions{})
	if again == nil {
		t.Fatal("the leg was not anchored again")
	}
	answer, err := again.Pass(ctx, SDPAnswer, false, "callee-tag", audioSDP("127.0.0.1", 4002))
	if err != nil {
		t.Fatal(err)
	}
	if len(relay.Sessions()) != 1 || relay.FreePorts() != all-2 || relayAt(t, offer) == relayAt(t, answer) {
		t.Fatalf("the leg anchored again did not go on with its session: %d sessions, %d of %d port pairs free", len(relay.Sessions()), relay.FreePorts(), all)
	}
	e.Calls.End(key, 200, "", "party")
	if len(relay.Sessions()) != 0 || relay.FreePorts() != all {
		t.Errorf("after the leg: %d sessions, %d of %d port pairs free", len(relay.Sessions()), relay.FreePorts(), all)
	}
}
