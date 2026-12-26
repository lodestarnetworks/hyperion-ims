package trace

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"net/netip"
	"strings"
)

// Health probes. The liveness check (internal/api) sends each SIP UDP
// listener an OPTIONS from an address of this host, every few seconds
// while /healthz or /readyz is polled. They are not the network's
// traffic: they are answered before any function sees them
// (internal/app), and the trace does not keep them, where they would push
// calls out of the ring. They are known by a Call-ID that begins with a
// prefix drawn when the process starts. It is written nowhere a sender
// could read it (probes go from the node to itself, untraced), so no one
// can make their own messages pass for probes, to keep them out of the
// trace or for anything else.
var probePrefix = func() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b) + "."
}()

// ProbeCallID returns a new Call-ID for a health probe.
func ProbeCallID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return probePrefix + hex.EncodeToString(b)
}

// IsProbe reports whether a Call-ID is that of one of this process's
// health probes.
func IsProbe(callID string) bool { return strings.HasPrefix(callID, probePrefix) }

// isProbeTraffic reports whether a captured message is a health probe or
// its answer: a probe's Call-ID, between two addresses of this host.
func isProbeTraffic(local, remote netip.AddrPort, data []byte) bool {
	if r := remote.Addr().Unmap(); !r.IsLoopback() && r != local.Addr().Unmap() {
		return false
	}
	return bytes.Contains(data, []byte(probePrefix)) && IsProbe(headerValue(data, "call-id", "i"))
}
