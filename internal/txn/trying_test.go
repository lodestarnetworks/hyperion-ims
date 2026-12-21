package txn

import (
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// A slow application leaves the INVITE unanswered until the timer fires.
// Run under -race to check publication of the timer to its own callback.
func TestAutomaticTrying(t *testing.T) {
	l := NewLayer(transport.NewManager(nil), nil)
	defer l.TM.Close()
	h := &holdHandler{make(chan *ServerTx, 1), make(chan struct{})}
	defer close(h.release)
	l.Receive(h, request("INVITE", "sip:alice@example.invalid", "slow"))
	deadline := time.After(3 * time.Second)
	var st *ServerTx
	select {
	case st = <-h.hit:
	case <-deadline:
		t.Fatal("INVITE was not dispatched")
	}
	// Let the callback run before the test itself acquires the transaction lock.
	time.Sleep(250 * time.Millisecond)
	for {
		st.mu.Lock()
		code, armed := st.lastCode, st.trying != nil
		st.mu.Unlock()
		if code != 0 {
			if code != 100 || armed {
				t.Fatalf("got code %d with timer armed=%t", code, armed)
			}
			return
		}
		select {
		case <-deadline:
			t.Fatal("no automatic 100 Trying")
		case <-time.After(10 * time.Millisecond):
		}
	}
}
