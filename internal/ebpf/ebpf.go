// Package ebpf runs Hyperion's in-kernel media forwarding: small TC
// programs (bpf/forward.c, built into bpf/forward.o) attached with tcx
// links to the relay's Ethernet interfaces and to interfaces carrying bare
// IP packets (a packet core's tun device, IP tunnels), and their table of
// streams. For a stream the relay hands it, the kernel rewrites each
// packet's addresses and ports to the other leg's, in IPv4 or IPv6 (and
// between the two), and sends it on, so the relay's own process no longer
// touches it. The links detach when the process ends, whatever the
// reason, so nothing is left forwarding behind it.
package ebpf

import (
	"errors"
	"net/netip"
)

// Key is a packet as it arrives: to the relay's leg (Dst) from the party
// (Src).
type Key struct {
	Dst, Src netip.AddrPort
}

// Rule is what the packet becomes: from the relay's other leg (Src) to
// the other party (Dst), sent out of interface Ifindex.
type Rule struct {
	Src, Dst netip.AddrPort
	Ifindex  int
}

// Counters are the packets and bytes forwarded for a key.
type Counters struct {
	Packets, Bytes uint64
}

// ErrUnsupported explains that this system cannot forward in the kernel.
var ErrUnsupported = errors.New("ebpf: in-kernel forwarding needs Linux 6.6 or later (tcx) and CAP_BPF with CAP_NET_ADMIN")
