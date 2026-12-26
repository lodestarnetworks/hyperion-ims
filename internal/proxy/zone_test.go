package proxy

import (
	"net/netip"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func TestFromCore(t *testing.T) {
	e := &Engine{}
	recv := func(src string, loop bool) *sip.Message {
		return &sip.Message{Method: "INVITE", Recv: &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort(src), Loopback: loop}}
	}
	if e.FromCore(nil) {
		t.Fatal("nil message is core")
	}
	if !e.FromCore(&sip.Message{Method: "INVITE"}) {
		t.Fatal("a message built by this process is not core")
	}
	if !e.FromCore(recv("192.0.2.9:5060", true)) {
		t.Fatal("in-memory hand-over from a co-located function is not core")
	}
	if e.FromCore(recv("10.45.0.7:5060", false)) {
		t.Fatal("a handset is core before SetCore")
	}
	e.SetCore([]netip.Prefix{netip.MustParsePrefix("192.0.2.2/32"), netip.MustParsePrefix("2001:db8:1::/64"), {}})
	for src, want := range map[string]bool{
		"192.0.2.2:4060":           true,
		"[::ffff:192.0.2.2]:4060":  true, // v4-mapped on a dual-stack socket
		"192.0.2.3:4060":           false,
		"10.45.0.7:5060":           false,
		"[2001:db8:1::99]:5060":    true,
		"[2001:db8:2::1]:5060":     false,
		"[::ffff:10.45.0.7]:31000": false,
	} {
		if got := e.FromCore(recv(src, false)); got != want {
			t.Errorf("FromCore(from %s) = %v, want %v", src, got, want)
		}
	}
	// A v4-mapped prefix is matched as plain IPv4.
	e.SetCore([]netip.Prefix{netip.MustParsePrefix("::ffff:198.51.100.0/120")})
	if !e.CoreAddr(netip.MustParseAddr("198.51.100.7")) {
		t.Fatal("v4-mapped core prefix not matched")
	}
	e.SetCore(nil)
	if e.CoreAddr(netip.MustParseAddr("192.0.2.2")) {
		t.Fatal("SetCore(nil) kept an address")
	}
}
