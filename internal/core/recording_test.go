package core

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// hangingDisk is an anchor whose recordings' disk does not answer: whoever wants
// to know the file waits.
type hangingDisk struct {
	faultyAnchor
	asked chan string
}

func (a hangingDisk) Offer(ctx context.Context, d media.SDP) ([]byte, error) {
	if d.Record {
		a.asked <- d.Why
	}
	return a.faultyAnchor.Offer(ctx, d)
}

func (a hangingDisk) Answer(ctx context.Context, d media.SDP) ([]byte, error) {
	return a.Offer(ctx, d)
}

func (hangingDisk) StartRecording(string) (string, error) { select {} }

// TestCallDoesNotWaitForItsRecording: a call that is to be recorded is set up
// while the disk hangs.
func TestCallDoesNotWaitForItsRecording(t *testing.T) {
	a := hangingDisk{faultyAnchor{fault: new(atomic.Bool)}, make(chan string, 8)}
	ml := &MediaLeg{anchor: a, key: "k", callID: "c", o: MediaOptions{Record: true}, why: media.RecordRule}
	done := make(chan error, 1)
	go func() {
		_, err := ml.PassFrom(context.Background(), SDPOffer, true, "caller", audioSDP("192.0.2.10", 5000), netip.Addr{})
		if err == nil {
			_, err = ml.PassFrom(context.Background(), SDPAnswer, false, "callee", audioSDP("192.0.2.11", 5000), netip.Addr{})
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil || len(a.asked) != 2 || <-a.asked != media.RecordRule {
			t.Errorf("set up with %v, and asked for the recording %d times more", err, len(a.asked))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the call waits for the disk")
	}
}
