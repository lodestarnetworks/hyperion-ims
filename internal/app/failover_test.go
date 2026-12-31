package app

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// TestFloatingFailover: two cores share a floating address. The preferred
// one takes it once the cluster settles; a call's media session on it is
// copied to the other as it goes. When the holder stops, it gives the
// address up and the other takes it, making its copy live (and copying it
// on as the new holder). Moving the address itself is faked here (it
// needs root): what is checked is who moves it, and when.
func TestFloatingFailover(t *testing.T) {
	var mu sync.Mutex
	var moves []string
	floatActions.acquire = func(a failover.Address) error {
		mu.Lock()
		moves = append(moves, "take "+a.Prefix.String())
		mu.Unlock()
		return nil
	}
	floatActions.release = func(a failover.Address) error {
		mu.Lock()
		moves = append(moves, "give "+a.Prefix.String())
		mu.Unlock()
		return nil
	}
	// The interface is the fake one above: lo has 127.0.0.1 for real.
	floatActions.present = func(failover.Address) (bool, error) { return false, nil }
	floatActions.usable = func(failover.Address) bool { return true }
	floatActions.refresh = func(failover.Address) error { return nil }
	defer func() {
		floatActions.acquire, floatActions.release, floatActions.refresh = failover.Acquire, failover.Release, failover.Acquire
		floatActions.present = failover.Present
	}()
	defer failover.SetFloating(nil)
	vip := netip.MustParseAddr("127.0.0.1")
	node := func(addr string, prio int) func(*config.Config) {
		return func(c *config.Config) {
			c.Media.Builtin.Address = addr
			c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 36000, 36099
			c.Cluster.Floating = []config.FloatingAddress{{Address: "127.0.0.1/8", Interface: "lo", Priority: prio}}
		}
	}
	hss := &fakeHSS{}
	hss.start(t)
	n1 := clusterNode(t, hss, "fo-1", "leeds", "core", 24411, nil, node("127.0.0.1", 200))
	n2 := clusterNode(t, hss, "fo-2", "leeds", "core", 24421, n1, node("127.0.0.2", 100))
	eventuallyApp(t, "fo-1 holds the address", func() bool { return n1.float.holds(vip) })
	if n2.float.holds(vip) {
		t.Fatal("both nodes hold the address")
	}
	// A call's media on the floating address, at the holder.
	r1 := n1.relay.Load()
	a, b := rtpSocket(t), rtpSocket(t)
	body := func(c *net.UDPConn) []byte {
		return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n",
			c.LocalAddr().(*net.UDPAddr).Port))
	}
	ctx := context.Background()
	if _, err := r1.Offer(ctx, media.SDP{Key: "call-1", CallID: "c1", FromCaller: true, Body: body(a)}); err != nil {
		t.Fatal(err)
	}
	ans, err := r1.Answer(ctx, media.SDP{Key: "call-1", CallID: "c1", FromCaller: false, Body: body(b)})
	if err != nil {
		t.Fatal(err)
	}
	eventuallyApp(t, "a standby copy at fo-2", func() bool {
		s := n2.relay.Load().Sessions()
		return len(s) == 1 && s[0].Standby && s[0].Key == "call-1"
	})
	// The holder stops: the other node takes the address and the call.
	n1.Close()
	eventuallyApp(t, "fo-2 takes over", func() bool {
		s := n2.relay.Load().Sessions()
		return n2.float.holds(vip) && len(s) == 1 && !s[0].Standby
	})
	eventuallyApp(t, "fo-2 copies the call on", func() bool {
		it, ok := n2.Cluster.Get(NSMedia, "call-1")
		return ok && !it.Del && it.Node == "fo-2"
	})
	// The copy relays at the standby's address, on the same port.
	port := sdpTarget(t, ans).Port()
	pkt := make([]byte, 172)
	pkt[0], pkt[1] = 0x80, 8 // RTP: the relay relays media only
	if _, err := a.WriteToUDPAddrPort(pkt, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), port)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _, err := b.ReadFromUDPAddrPort(buf); err != nil || n != 172 {
		t.Fatalf("media through the new holder: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(moves) != 3 || moves[0] != "take 127.0.0.1/8" || moves[1] != "give 127.0.0.1/8" || moves[2] != "take 127.0.0.1/8" {
		t.Fatalf("address moves %v", moves)
	}
}
