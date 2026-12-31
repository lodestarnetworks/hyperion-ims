//go:build linux

package app

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

const groundEdgeVIP6 = "2001:db8:92::10"

func (s lossSpec) floats6() failover.Address {
	return failover.Address{Prefix: netip.MustParsePrefix(groundEdgeVIP6 + "/64"), Interface: s.Name}
}

// dualEdge keeps the core on IPv4. The IPv6 handset has distinct protected
// ports, SPIs and relay ports so a fallback to the first side is visible.
func (s lossSpec) dualEdge(c *config.Config) {
	at := s.floats6()
	c.Cluster.Floating = append(c.Cluster.Floating, config.FloatingAddress{
		Address: at.Prefix.String(), Interface: at.Interface, Priority: s.Priority, Preempt: s.Role.Preempt,
	})
	c.Listeners = append(c.Listeners, config.Listener{Name: "pcscf6", Proto: "udp", Address: "[" + groundEdgeVIP6 + "]:5060"})
	c.PCSCF.Listeners = append(c.PCSCF.Listeners, "pcscf6")
	c.PCSCF.CoreListener = "pcscf"
	c.Media.Builtin.Interfaces = []config.MediaInterface{
		{Name: "access", Address: s.Role.Float},
		{Name: "core", Address: s.Role.Float},
		{Name: "access6", Address: groundEdgeVIP6, PortMin: 34000, PortMax: 34399},
	}
	if ip := &c.PCSCF.IPsec; ip.Enabled {
		ip.Addresses = append(ip.Sides(), config.IPsecAddress{Address: groundEdgeVIP6, PortC: 5200, PortS: 5201, SPIMin: 9000, SPIMax: 13000})
		ip.Address = ""
	}
}

func (g *lossGround) phoneAddress6(t *testing.T, i int) string {
	t.Helper()
	ip := fmt.Sprintf("2001:db8:92::%d", 40+i)
	addr, err := netlink.ParseAddr(ip + "/64")
	lossCheck(t, err)
	addr.Flags = unix.IFA_F_NODAD
	lossCheck(t, netlink.AddrAdd(g.bridge, addr))
	return ip
}

// Remove just the IPv6 address from the live edge. Its IPv4 address and
// cluster links stay up, so the holder should put IPv6 back without sending
// the phones to the standby. A successful AddrDel confirms the fault even
// when the address watcher has restored it before the first poll.
func (n *lossNode) loseIPv6(t *testing.T) {
	t.Helper()
	f := n.face(t)
	addr, err := netlink.ParseAddr(n.floats6().Prefix.String())
	lossCheck(t, err)
	lossCheck(t, f.h.AddrDel(f.link, addr))
	eventuallyApp(t, "IPv6 restored at the original holder", func() bool {
		st := n.look(t)
		if !st.Holds || st.Phones != 2 || st.Relays != 2 {
			t.Fatalf("while restoring IPv6, holder IPv4=%v, phones=%d, relays=%d", st.Holds, st.Phones, st.Relays)
		}
		return st.Holds6
	})
	t.Logf("DUAL %s restored %s with IPv4 and both phones still present", n.Name, addr)
}

// TestSiteLossEdgeDual uses the same isolated Ethernet and the same checks
// as TestSiteLossEdge, with one IPv4 and one IPv6 handset on a single call.
// Run each group in a fresh test process, as for TestSiteLossEdgeProtected.
func TestSiteLossEdgeDual(t *testing.T) {
	requireLossNamespace(t)
	for _, tc := range []edgeLoss{
		{name: "healthy4to6", ipv6: 2, ends: "callee", policy: "rx"},
		{name: "healthy6to4IPsec", ipv6: 1, ends: "caller", policy: "n5", ipsec: true},
		{name: "killed4to6", ipv6: 2, how: "killed", ends: "caller", policy: "n5"},
		{name: "killed6to4", ipv6: 1, how: "killed", ends: "caller", policy: "rx"},
		{name: "killed4to6IPsec", ipv6: 2, how: "killed", ends: "callee", policy: "rx", ipsec: true},
		{name: "killed6to4IPsec", ipv6: 1, how: "killed", ends: "callee", policy: "n5", ipsec: true},
		{name: "restore6IPsec", ipv6: 2, how: "IPv6 removed", ends: "callee", policy: "rx", ipsec: true},
		{name: "stopped4to6IPsec", ipv6: 2, how: "stopped", ends: "callee", policy: "n5", ipsec: true},
		{name: "cutOff6to4IPsec", ipv6: 1, how: "cut off", ends: "network", policy: "rx", ipsec: true},
	} {
		tc.cores, tc.phones = 1, true
		t.Run(tc.name, func(t *testing.T) { runEdgeLoss(t, tc, phonesFindings) })
	}
}

// Check the actual interface addresses and the two media anchors together.
// The standard loss trial also verifies the source, sequence and contents
// of packets in each direction before and after losing the first edge.
func checkDualEdge(t *testing.T, holder, spare *lossNode, tc edgeLoss, id string, alice, bob *lossMobile) {
	t.Helper()
	if st := holder.look(t); !st.Holds || !st.Holds6 || st.Relays != 2 {
		t.Fatalf("%s holds IPv4=%v IPv6=%v with %d media anchors", holder.Name, st.Holds, st.Holds6, st.Relays)
	}
	if spare != holder {
		if st := spare.look(t); st.Holds || st.Holds6 {
			t.Fatalf("%s already holds IPv4=%v IPv6=%v", spare.Name, st.Holds, st.Holds6)
		}
	}
	for i, p := range []*lossMobile{alice, bob} {
		d := p.Dialog(id)
		if d == nil || len(d.RouteSet) == 0 {
			t.Fatalf("%s has no route set for the call", p.name)
		}
		route, err := sip.ParseAddr(d.RouteSet[0])
		lossCheck(t, err)
		ip, ok := route.URI.IP()
		hop := netip.AddrPortFrom(ip, uint16(route.URI.PortOrDefault()))
		if !ok || hop != p.Cfg.PCSCF {
			t.Errorf("%s would send in-dialog requests to %s, want %s", p.name, hop, p.Cfg.PCSCF)
		}
		vip, media, protected := groundEdgeVIP, uint16(32000), uint16(5101)
		low, high := uint32(4096), uint32(8192)
		if tc.ipv6 == i+1 {
			vip, media, protected = groundEdgeVIP6, 34000, 5201
			low, high = 9000, 13000
		}
		if p.to.Addr() != netip.MustParseAddr(vip) || p.to.Port() < media || p.to.Port() >= media+400 {
			t.Fatalf("%s uses relay %s, want %s on ports %d to %d", p.name, p.to, vip, media, media+399)
		}
		if tc.ipsec {
			if p.sa == nil || p.agreed != 1 || p.Cfg.PCSCF != netip.AddrPortFrom(p.to.Addr(), protected) {
				t.Fatalf("%s did not keep its original association on %s port %d", p.name, vip, protected)
			}
			// The test phone installs the reciprocal association. Its UE
			// fields describe the protected side at the P-CSCF.
			if s := p.sa; s.UE != p.to.Addr() || s.SPIUC < low || s.SPIUC > high || s.SPIUS < low || s.SPIUS > high {
				t.Errorf("%s has the wrong association for %s (SPIs %d and %d)", p.name, vip, s.SPIUC, s.SPIUS)
			}
			var turn uint32
			if spare == holder {
				turn = 1 // both phones have exchanged protected messages with the successor
			}
			if n, refused := p.heardUpTo(t, p.sa); n == 0 || n>>24 != turn || refused != 0 {
				t.Errorf("%s has heard ESP up to %#x and refused %d packets, want turn %d", p.name, n, refused, turn)
			}
		}
		t.Logf("DUAL %s %s SIP=%v RTP=%v", holder.Name, p.name, p.Cfg.PCSCF, p.to)
	}
}
