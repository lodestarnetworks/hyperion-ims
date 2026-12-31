//go:build linux

package app

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestSiteLossEdgeGateway repeats the protected IPv6-to-IPv4 crash with a
// routed access leg. The simulated router and IPv6 phone are distinct IPs
// on the bridge stack. This tests next-hop discovery, not transit forwarding.
// The cold control delays the first lookup. The prepared case uses the
// standby's own address to reach the router before anything fails.
func TestSiteLossEdgeGateway(t *testing.T) {
	requireLossNamespace(t)
	if os.Getenv("HYPERION_LOSS_GATEWAY") != "1" {
		t.Skip("opt in with HYPERION_LOSS_GATEWAY=1 in a disposable namespace with python3, ip, nft and ping")
	}
	for _, warm := range []bool{false, true} {
		name := "cold"
		if warm {
			name = "prepared"
		}
		t.Run(name, func(t *testing.T) {
			tc := edgeLoss{name: name, ipv6: 1, how: "killed", ends: "callee", policy: "n5", ipsec: true, cores: 1, phones: true}
			runEdgeWithPath(t, tc, phonesFindings, func(spare *lossNode) { lossGateway(t, spare.face(t), warm) })
		})
	}
}

func lossGateway(t *testing.T, f *lossFace, warm bool) {
	t.Helper()
	br, err := netlink.LinkByName("hxlab")
	lossCheck(t, err)
	if br.Attrs().HardwareAddr.String() != "02:92:00:00:00:21" || f.link.Attrs().Name != "edge-b" {
		t.Fatal("expected isolated bridge and standby")
	}
	const gateway = "2001:db8:94::1"
	const source = "2001:db8:94::2"
	const reference = "2001:db8:92::41"
	gw, err := netlink.ParseAddr(gateway + "/64")
	lossCheck(t, err)
	gw.Flags = unix.IFA_F_NODAD
	lossCheck(t, netlink.AddrAdd(br, gw))
	local, err := netlink.ParseAddr(source + "/64")
	lossCheck(t, err)
	local.Flags = unix.IFA_F_NODAD
	lossCheck(t, f.h.AddrAdd(f.link, local))
	_, dst, err := net.ParseCIDR(reference + "/128")
	lossCheck(t, err)
	lossCheck(t, f.h.RouteAdd(&netlink.Route{LinkIndex: f.link.Attrs().Index, Dst: dst, Gw: gw.IP}))

	check := func(active bool) bool {
		args := []string{"-IB", "../../deploy/lab/standby_gateway.py", "--interface", "edge-b", "--source", source, "--gateway", gateway, "--reference", reference}
		if active {
			args = append(args, "--warm")
		}
		out, err := f.run("python3", args...)
		if err != nil && !bytes.HasPrefix(out, []byte("Gateway unconfirmed")) {
			t.Fatalf("gateway tool: %v %s", err, out)
		}
		t.Logf("gateway warm=%v %s", active, bytes.TrimSpace(out))
		return err == nil
	}
	if check(false) {
		t.Fatal("gateway unexpectedly warm")
	}
	if warm && (!check(true) || !check(false)) {
		t.Fatal("could not prepare gateway")
	}
	// Only this namespace's link, only one solicited multicast address,
	// only the first solicitation. No RTP packets are filtered.
	rule := `add table ip6 hxsim; add chain ip6 hxsim testout { type filter hook output priority 0; policy accept; }; add rule ip6 hxsim testout oifname "edge-b" ip6 daddr ff02::1:ff00:1 icmpv6 type nd-neighbor-solicit limit rate 1/minute burst 1 packets counter drop`
	if out, err := f.run("nft", rule); err != nil {
		t.Fatalf("fixture not applied: %v %s", err, out)
	}
	t.Cleanup(func() {
		out, err := f.run("nft", "list", "chain", "ip6", "hxsim", "testout")
		lossCheck(t, err)
		expected := 1
		if warm {
			expected = 0
		}
		if !strings.Contains(string(out), fmt.Sprintf("counter packets %d ", expected)) {
			t.Errorf("unexpected discovery loss count: %s", out)
		}
		if !check(false) {
			t.Error("gateway unconfirmed after the move")
		}
		t.Logf("GATEWAY prepared=%t expected_drops=%d", warm, expected)
	})
}
