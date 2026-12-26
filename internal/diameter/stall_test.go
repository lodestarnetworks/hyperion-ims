package diameter

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// stalledPeer adds to n an open connection to hss.test whose far end has
// stopped reading. A net.Pipe holds no data, so a write to it blocks until
// the far end reads.
func stalledPeer(t *testing.T, n *Node) *Peer {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { b.Close() })
	p := newPeer(n, a, "tcp", true, &PeerConfig{Host: "hss.test", Realm: "test"})
	p.mu.Lock()
	p.host, p.realm, p.apps, p.openedAt = "hss.test", "test", map[uint32]bool{AppCx: true}, time.Now()
	p.mu.Unlock()
	p.setState(StateOpen)
	n.addPeer(p)
	return p
}

// TestQueuedSendsKeepTheirDeadlines: while one write to a peer is stuck,
// the requests queued behind it give up when their callers' contexts end,
// and the stuck write fails at WriteTimeout and closes the connection.
func TestQueuedSendsKeepTheirDeadlines(t *testing.T) {
	n := NewNode(Config{OriginHost: "scscf.test", OriginRealm: "test", Logger: quietLog(), WriteTimeout: 2 * time.Second,
		Routes: []Route{{Realm: "test", Peers: []string{"hss.test"}}}})
	defer n.Close(t.Context())
	p := stalledPeer(t, n)
	const calls = 20
	var inTime atomic.Int32
	var wg sync.WaitGroup
	start := time.Now()
	for range calls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			m := NewRequest(CmdMultimediaAuth, AppCx)
			m.Add(SessionID.Str(n.NewSessionID()), DestinationRealm.Str("test"))
			_, _ = n.Send(ctx, m)
			if time.Since(start) < time.Second {
				inTime.Add(1)
			}
		}()
	}
	time.Sleep(1200 * time.Millisecond)
	// One request is being written; every other one is waiting its turn.
	if got := inTime.Load(); got != calls-1 {
		t.Errorf("%d of %d requests returned by their 300 ms deadline, want %d", got, calls, calls-1)
	}
	select {
	case <-p.done:
		t.Error("the connection was closed before its write timed out")
	default:
	}
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		t.Fatal("the connection whose write is stuck was not closed")
	}
	wg.Wait()
	if n.OpenPeers() != 0 {
		t.Fatalf("%d open peers after the stuck write", n.OpenPeers())
	}
}

// TestCloseIsBoundedByItsContext: Close does not wait for a stalled peer
// to take its DPR for longer than its context allows, and closes it.
func TestCloseIsBoundedByItsContext(t *testing.T) {
	n := NewNode(Config{OriginHost: "scscf.test", OriginRealm: "test", Logger: quietLog()})
	p := stalledPeer(t, n)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	n.Close(ctx)
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("Close took %v with a 500 ms context", d)
	}
	select {
	case <-p.done:
	case <-time.After(time.Second):
		t.Fatal("the stalled connection is still open after Close")
	}
}
