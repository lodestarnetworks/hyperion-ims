package app

import (
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

func TestMediaReleaseAcrossTicks(t *testing.T) {
	pending := make(mediaReleases)
	const id = "first|call"
	q := media.Quiet{Key: calls.Key("pcscf", id, "orig")}
	block := make(chan struct{})
	released := false
	defer func() {
		if !released {
			close(block)
		}
	}()
	pending.start(q, func(media.Quiet) { <-block })
	first := pending[id]
	if first == nil {
		t.Fatal("missing first release")
	}
	other := media.Quiet{Key: calls.Key("scscf", id, "term")}
	for range 4 {
		pending.reap()
		pending.start(other, func(media.Quiet) { t.Error("duplicate BYE while blocked") })
		if len(pending) != 1 || pending[id] != first {
			t.Fatal("lost in-flight release")
		}
	}
	await := func(id string) {
		t.Helper()
		select {
		case <-pending[id]:
		case <-time.After(time.Second):
			t.Fatal("release stalled", id)
		}
	}
	pending.start(media.Quiet{Key: calls.Key("pcscf", "second", "term")}, func(media.Quiet) {})
	await("second")
	pending.reap()
	if len(pending) != 1 {
		t.Fatal("independent call retained")
	}
	close(block)
	released = true
	await(id)
	pending.start(other, func(media.Quiet) { t.Error("duplicate BYE within one sweep") })
	if pending[id] != first {
		t.Fatal("claim cleared too soon")
	}
	pending.reap()
	if len(pending) != 0 {
		t.Fatal("completed releases retained")
	}
	// A remaining orphan can be retried on the following sweep.
	pending.start(other, func(media.Quiet) {})
	await(id)
}
