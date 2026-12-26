package core

import (
	"context"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// faultyAnchor is an anchor that panics on an offer while fault is set, as
// a relay that cannot take a description would, and else takes it as it
// is.
type faultyAnchor struct {
	media.Anchor
	fault *atomic.Bool
}

func (faultyAnchor) Name() string { return "faulty" }

func (a faultyAnchor) Offer(_ context.Context, d media.SDP) ([]byte, error) {
	if a.fault.Load() {
		panic("relay fault")
	}
	return d.Body, nil
}

func (faultyAnchor) Answer(_ context.Context, d media.SDP) ([]byte, error) { return d.Body, nil }

// TestPassFromPanicFreesLeg (round 11b, P1): a panic in the anchor as a
// description passes it ends the request that carried it, recovered and
// counted where that request is handled (safe.Run), and does not leave
// the leg locked: the leg's next offer and answer pass. Before, the leg's
// lock was let go without defer and stayed held for good, and every later
// description of the call waited on it.
func TestPassFromPanicFreesLeg(t *testing.T) {
	fault := new(atomic.Bool)
	ml := &MediaLeg{anchor: faultyAnchor{fault: fault}, key: "faulty-leg", callID: "faulty@test"}
	offer := []byte("v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n")
	pass := func(kind int, fromCaller bool) error {
		done := make(chan error, 1)
		go func() {
			_, err := ml.PassFrom(context.Background(), kind, fromCaller, "", offer, netip.Addr{})
			done <- err
		}()
		select {
		case err := <-done:
			return err
		case <-time.After(2 * time.Second):
			t.Fatal("the leg's next description waits on the leg's lock")
			return nil
		}
	}

	fault.Store(true)
	before := safe.Panics()
	if safe.Run(slog.New(slog.DiscardHandler), "test request", func() {
		_, _ = ml.PassFrom(context.Background(), SDPOffer, true, "caller-tag", offer, netip.Addr{})
	}) {
		t.Fatal("the anchor's panic did not reach the request's handler")
	}
	if got := safe.Panics() - before; got != 1 {
		t.Fatalf("%d panics counted, want 1", got)
	}
	if !ml.mu.TryLock() {
		t.Fatal("the leg is left locked after a recovered panic in its anchor")
	}
	ml.mu.Unlock()

	fault.Store(false)
	if err := pass(SDPOffer, true); err != nil {
		t.Fatalf("the leg's next offer: %v", err)
	}
	if err := pass(SDPAnswer, false); err != nil {
		t.Fatalf("its answer: %v", err)
	}
	if ml.pending != 0 {
		t.Errorf("after an offer and its answer, the leg waits for an answer from side %d", ml.pending)
	}
}
