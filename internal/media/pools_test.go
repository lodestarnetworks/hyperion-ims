package media

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

// TestInterfacePortRanges: an interface with its own range takes its ports
// from that range alone and gives them back there; the others share the
// relay's range.
func TestInterfacePortRanges(t *testing.T) {
	lo := netip.MustParseAddr("127.0.0.1")
	r, err := NewRelay([]Interface{{Name: "core", Bind: lo}, {Name: "access6", Bind: lo, PortMin: 47150, PortMax: 47159}},
		47000, 47019, time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if n := r.FreePorts(); n != 10+5 {
		t.Fatalf("%d free pairs, want 15", n)
	}
	if n := r.PortPairs(); n != 15 {
		t.Fatalf("%d pairs in all, want 15: an interface's own range counts too", n)
	}
	var held [][2]*leg
	for i := 0; i < 5; i++ {
		p, err := r.allocPair(r.iface("access6"))
		if err != nil {
			t.Fatalf("pair %d: %v", i, err)
		}
		if p[0].port < 47150 || p[1].port > 47159 || p[0].pool != "47150-47159" {
			t.Fatalf("access6 got ports %d/%d from %q", p[0].port, p[1].port, p[0].pool)
		}
		held = append(held, p)
	}
	if _, err := r.allocPair(r.iface("access6")); err != ErrNoPorts {
		t.Fatalf("a full interface range must refuse, got %v", err)
	}
	c, err := r.allocPair(r.iface("core"))
	if err != nil || c[0].port < 47000 || c[0].port > 47018 || c[0].pool != "" {
		t.Fatalf("core pair %v %v", c, err)
	}
	for _, p := range append(held, c) {
		p[0].conn.Close()
		p[1].conn.Close()
		r.release(p[0].pool, p[0].port)
	}
	if n := r.FreePorts(); n != 15 {
		t.Fatalf("%d free pairs after release, want 15", n)
	}
	if got := len(r.free["47150-47159"]); got != 5 {
		t.Fatalf("access6 pool has %d pairs back", got)
	}
}

// TestMediaDSCP: the relay's sockets carry the configured mark (46,
// expedited forwarding, for voice), and none without it.
func TestMediaDSCP(t *testing.T) {
	lo := netip.MustParseAddr("127.0.0.1")
	r, err := NewRelay([]Interface{{Name: "core", Bind: lo, DSCP: 46}, {Name: "plain", Bind: lo, PortMin: 47250, PortMax: 47259}},
		47200, 47219, time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	marked, err := r.allocPair(r.iface("core"))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := r.allocPair(r.iface("plain"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, l := range []*leg{marked[0], marked[1], plain[0], plain[1]} {
			l.conn.Close()
		}
	}()
	if dscpOf(marked[0].conn) < 0 {
		t.Skip("socket marks cannot be read on this system")
	}
	if got := dscpOf(marked[0].conn); got != 46 {
		t.Fatalf("RTP socket DSCP %d, want 46", got)
	}
	if got := dscpOf(marked[1].conn); got != 46 {
		t.Fatalf("RTCP socket DSCP %d, want 46", got)
	}
	if got := dscpOf(plain[0].conn); got != 0 {
		t.Fatalf("unmarked interface has DSCP %d", got)
	}
}

// Both RTP and RTCP must bind. An external service holding either socket
// can occupy a long run at the start of a configured range.
func TestAllocPairPastOccupiedPorts(t *testing.T) {
	const first, available = 21600, 21666
	bind := netip.MustParseAddr("127.0.0.9")
	f := Interface{Bind: bind}
	r, err := NewRelay([]Interface{f}, first, available+1, time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for port := first; port < available; port += 2 {
		blocked := port + ((port-first)/2)%2
		c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(bind, uint16(blocked))))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
	}
	pair, err := r.allocPair(f)
	if err != nil {
		t.Fatalf("one usable pair remains: %v", err)
	}
	for i, leg := range pair {
		t.Cleanup(func() { leg.conn.Close() })
		addr := leg.conn.LocalAddr().(*net.UDPAddr)
		if addr.Port != available+i {
			t.Fatalf("bound port %d, want %d", addr.Port, available+i)
		}
	}
	if _, err := r.allocPair(f); !errors.Is(err, ErrNoPorts) {
		t.Fatalf("all RTP/RTCP pairs are occupied, got %v", err)
	}
}

func TestAllocPairKeepsBindError(t *testing.T) {
	r := relay(t)
	before := r.FreePorts()
	// A missing bind address produces an address error independent of the port.
	_, err := r.allocPair(Interface{})
	var addressError *net.AddrError
	if !errors.As(err, &addressError) {
		t.Fatalf("want original address error, got %v", err)
	}
	if got := r.FreePorts(); got != before {
		t.Fatalf("bind failure lost a pair: %d free, want %d", got, before)
	}
}
