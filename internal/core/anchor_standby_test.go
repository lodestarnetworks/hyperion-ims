package core

import (
	"net/netip"
	"slices"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// The node that set up the trunk leg still writes its record after a drain.
// The successor reports the end of the media and the dialog independently.
func TestEndServingStandby(t *testing.T) {
	const callID = "drained@test"
	key := calls.Key("scscf", callID, "exit")
	addr := netip.MustParseAddr("127.0.0.1")
	parts := []media.RecordingPart{
		{Node: "core-a", File: "first.wav"},
		{Node: "core-b", File: "second.wav"},
	}
	// Only the recording mark is needed. No sockets or audio files.
	setup := func(t *testing.T, anchored bool) (*Env, *media.Relay) {
		t.Helper()
		e := relayEnv(t)
		r := e.Anchor("builtin").(*media.Relay)
		if anchored {
			leg(t, e, key, callID)
			e.Calls.Answer(key, "callee-tag")
		}
		if err := r.Restore(media.Snapshot{
			Key: key, CallID: callID, Addr: addr, Answered: true,
			Recording: &media.RecordingMark{On: true, Parts: parts},
		}); err != nil {
			t.Fatal(err)
		}
		return e, r
	}
	finish := func(t *testing.T, e *Env, r *media.Relay) {
		t.Helper()
		c, ok := e.Calls.End(key, 200, "", "caller")
		if !ok || c.MediaStats == nil || !slices.Equal(c.MediaStats.RecordingParts, parts) {
			t.Fatalf("ended=%v, call record missing recording parts: %+v", ok, c.MediaStats)
		}
		if sessions := r.Sessions(); len(sessions) != 0 {
			t.Fatalf("sessions left after hang-up: %+v", sessions)
		}
	}

	t.Run("media first", func(t *testing.T) {
		e, r := setup(t, true)
		if st, ok := e.EndServingStandby(r, key); !ok || !slices.Equal(st.RecordingParts, parts) {
			t.Fatalf("standby ended=%v, stats=%+v", ok, st)
		}
		if _, ok := e.EndServingStandby(r, key); ok {
			t.Fatal("the same standby ended twice")
		}
		finish(t, e, r)
	})
	t.Run("media during dialog cleanup", func(t *testing.T) {
		e, r := setup(t, true)
		owner, _ := e.Calls.Get(key)
		var retired bool
		// Run after removal from the live table but before anchor release.
		// At this point a call-table update would lose both recording parts.
		if !e.Calls.AttachFirst(key, owner, func(*calls.Call) {}, func(*calls.Call) {
			_, retired = e.EndServingStandby(r, key)
		}) {
			t.Fatal("could not attach cleanup")
		}
		finish(t, e, r)
		if !retired {
			t.Fatal("standby not retired during cleanup")
		}
	})
	t.Run("dialog first", func(t *testing.T) {
		e, r := setup(t, true)
		finish(t, e, r)
		if _, ok := e.EndServingStandby(r, key); ok {
			t.Fatal("standby survived dialog cleanup")
		}
	})
	t.Run("active session", func(t *testing.T) {
		e, r := setup(t, true)
		r.Activate(addr)
		if _, ok := e.EndServingStandby(r, key); ok || !r.Carries(key) {
			t.Fatal("standby deletion disturbed the live session")
		}
		finish(t, e, r)
	})
	t.Run("media returns to the same leg", func(t *testing.T) {
		e, r := setup(t, true)
		if _, ok := e.EndServingStandby(r, key); !ok {
			t.Fatal("standby did not end")
		}
		newer := append(slices.Clone(parts), media.RecordingPart{Node: "core-a", File: "third.wav"})
		if err := r.Restore(media.Snapshot{
			Key: key, CallID: callID, Addr: addr, Answered: true,
			Recording: &media.RecordingMark{On: true, Parts: newer},
		}); err != nil {
			t.Fatal(err)
		}
		r.Activate(addr)
		c, ok := e.Calls.End(key, 200, "", "caller")
		if !ok || c.MediaStats == nil || !slices.Equal(c.MediaStats.RecordingParts, newer) || r.Carries(key) {
			t.Fatalf("returned session not released with its latest recording: %+v", c.MediaStats)
		}
	})
	t.Run("copy without a local leg", func(t *testing.T) {
		e, r := setup(t, false)
		if _, ok := e.EndServingStandby(r, key); !ok || len(r.Sessions()) != 0 {
			t.Fatal("orphaned standby copy")
		}
	})
}
