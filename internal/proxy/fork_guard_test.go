package proxy

import (
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func TestMayForkWhileResolving(t *testing.T) {
	for _, code := range []int{180, 200, 202, 480, 503, 603} {
		r := &Request{}
		r.post(event{kind: evResponse, resp: &sip.Message{StatusCode: code}})
		if r.MayFork() != (code/100 != 2 && code/100 != 6) {
			t.Errorf("unexpected decision for queued %d", code)
		}
	}
	r := &Request{}
	r.CancelPending()
	if r.MayFork() {
		t.Fatal("started a branch after queued CANCEL")
	}
	for _, r := range []*Request{{replied: 200}, {cancelled: true}, {discarded: true}} {
		if r.MayFork() {
			t.Fatal("started a branch after termination")
		}
	}
}

func TestForkTimerSerialized(t *testing.T) {
	r := &Request{sig: make(chan struct{}, 1)}
	called := false
	timer := r.AfterFunc(0, func() { called = true })
	defer timer.Stop()
	select {
	case <-r.sig:
	case <-time.After(time.Second):
		t.Fatal("no timer event")
	}
	if called || len(r.q) != 1 {
		t.Fatal("timer did not wait for the request loop")
	}
	r.handle(r.q[0])
	if !called {
		t.Fatal("loop lost timer callback")
	}
}
