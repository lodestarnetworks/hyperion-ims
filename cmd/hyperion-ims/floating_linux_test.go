//go:build linux

package main

import (
	"bytes"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

// TestReleaseFloating needs root in a network namespace of its own:
//
//	unshare --user --map-root-user --net -- env HYPERION_BPF_NETNS=1 go test -count=1 -run '^TestReleaseFloating$' ./cmd/hyperion-ims
//
// Of the addresses on the interface only those go that the configuration
// names and that the service had taken: not one that an operator or DHCP put
// there, nor one of another configuration, nor any while a process runs.
func TestReleaseFloating(t *testing.T) {
	if os.Getenv("HYPERION_BPF_NETNS") != "1" || os.Geteuid() != 0 {
		t.Skip("needs root in a dedicated network namespace (HYPERION_BPF_NETNS=1)")
	}
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "hxleft"}}
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatal(err)
	}
	defer netlink.LinkDel(link)
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	const taken4, taken6, operator, dhcp, other = "192.0.2.10/24", "2001:db8::10/64", "192.0.2.11/24", "192.0.2.12/24", "192.0.2.13/24"
	path, data := floatingConfig(t, true, taken4+" hxleft", operator+" hxleft", dhcp+" hxleft", "192.0.2.14/24 hxnone", taken6+" hxleft")
	at := func(prefix string) failover.Address {
		return failover.Address{Prefix: netip.MustParsePrefix(prefix), Interface: "hxleft"}
	}
	add := func(prefix string, left int) {
		t.Helper()
		ip, err := netlink.ParseIPNet(prefix)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.AddrAdd(link, &netlink.Addr{IPNet: ip, ValidLft: left, PreferedLft: left}); err != nil {
			t.Fatal(err)
		}
	}
	take := func(prefix string) {
		t.Helper()
		a := at(prefix)
		a.Keep = failover.KeepFor(5 * time.Second) // the default dead_after
		if err := failover.Acquire(a); err != nil {
			t.Fatal(err)
		}
	}
	add(operator, 0)
	add(dhcp, 3600)
	run := func(want map[string]bool, says string) {
		t.Helper()
		var out bytes.Buffer
		releaseFloating(path, &out)
		if out.String() != says {
			t.Errorf("said %q, want %q", out.String(), says)
		}
		for prefix, there := range want {
			if failover.Held(at(prefix)) != there {
				t.Errorf("%s there: %v, want %v", prefix, !there, there)
			}
		}
	}
	lock, err := lockInstance(data)
	if err != nil {
		t.Fatal(err)
	}
	take(taken4)
	run(map[string]bool{taken4: true}, "hyperion-ims: floating addresses left to the process that runs with the data directory "+data+"\n")
	lock.Close()
	take(taken4)
	take(taken6)
	take(other)
	run(map[string]bool{taken4: false, taken6: false, operator: true, dhcp: true, other: true},
		"hyperion-ims: floating address 192.0.2.10/24 removed from hxleft\nhyperion-ims: floating address 2001:db8::10/64 removed from hxleft\n")
	run(map[string]bool{operator: true, dhcp: true}, "") // after a clean stop, say
}
