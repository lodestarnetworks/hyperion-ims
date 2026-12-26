package core

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// TestAnchorLegStaleOwner (R11-CORE-STALE-ANCHOR): an AnchorLeg call finds
// a leg in the call table, and before it registers its anchoring the leg
// ends and a new one with the same key is anchored and carries media. The
// stale call gets no anchoring, and the new leg's anchoring, session and
// media are left as they were; the new leg's own release still deletes
// its session and forgets its anchoring. A stale call that finds no
// anchoring at all registers none either.
func TestAnchorLegStaleOwner(t *testing.T) {
	e := relayEnv(t)
	relay := e.Anchor("builtin").(*media.Relay)
	all := relay.FreePorts()
	ctx := context.Background()
	const callID = "stale@test"
	key := calls.Key("pcscf", callID, "orig")
	id := relay.Name() + "|" + key
	registered := func() *anchoring {
		e.anchorMu.Lock()
		defer e.anchorMu.Unlock()
		return e.anchorings[id]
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

	// The leg the stale call found ends before its anchoring is
	// registered: with none registered, the stale call registers none.
	e.Calls.Start(&calls.Call{Key: key, CallID: callID, FromTag: "caller-tag"})
	stale, ok := e.Calls.Get(key)
	if !ok {
		t.Fatal("the first leg did not start")
	}
	e.Calls.End(key, 487, "Request Terminated", "network")
	if h := e.anchoringOf(relay, key, stale); h != nil {
		t.Error("a leg that has ended was given an anchoring")
		_, _ = e.releaseAnchoring(h)
	}

	// A new leg with the same key is anchored and carries media.
	second := leg(t, e, key, callID)
	caller, callee := newRTPPeer(t, "127.0.0.1", 0x5151), newRTPPeer(t, "127.0.0.1", 0x5252)
	offer, err := second.Pass(ctx, SDPOffer, true, "caller-tag", audioSDP("127.0.0.1", caller.port()))
	if err != nil {
		t.Fatal(err)
	}
	answer, err := second.Pass(ctx, SDPAnswer, false, "callee-tag", audioSDP("127.0.0.1", callee.port()))
	if err != nil {
		t.Fatal(err)
	}
	callerSends, calleeSends := relayAt(t, answer), relayAt(t, offer)
	own := registered()
	if own == nil || own.owner == stale {
		t.Fatal("the new leg's anchoring is not registered")
	}
	if !flows(caller, callee, callerSends) || !flows(callee, caller, calleeSends) {
		t.Fatal("no media in the new leg")
	}

	// The stale call reaches the anchorings with the leg that ended.
	if h := e.anchoringOf(relay, key, stale); h != nil {
		t.Error("a leg that has ended was given an anchoring beside the new leg's")
	}
	if registered() != own {
		t.Error("the stale call replaced the new leg's anchoring")
	}
	if s := relay.Sessions(); len(s) != 1 || s[0].Key != key {
		t.Fatalf("relay sessions after the stale call: %+v", s)
	}
	if !flows(caller, callee, callerSends) || !flows(callee, caller, calleeSends) {
		t.Fatal("the new leg's media does not flow both ways after the stale call")
	}

	// The new leg's own release deletes its session and forgets its
	// anchoring.
	e.Calls.End(key, 200, "", "party")
	if s := relay.Sessions(); len(s) != 0 || relay.FreePorts() != all {
		t.Errorf("after the new leg: sessions %+v, %d of %d port pairs free", s, relay.FreePorts(), all)
	}
	if registered() != nil {
		t.Error("the new leg's anchoring was kept after its release")
	}
}
