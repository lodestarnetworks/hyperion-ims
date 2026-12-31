//go:build linux

package app

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

// Both relay processes operate on sockets in the waiting worker's network
// namespace. Those counters survive the other process's abrupt death.
// Only media crosses this namespace. An extra local UDP hop contributes
// one receive and one send. A direct hop contributes neither extra count.
// Read once before setup and once after all sockets have closed.
type drillUDP struct {
	InDatagrams, OutDatagrams, NoPorts, InErrors, RcvbufErrors, SndbufErrors, InCsumErrors uint64
}

func drillUDPRead(t *testing.T) drillUDP {
	t.Helper()
	raw, err := os.ReadFile("/proc/self/net/snmp")
	lossCheck(t, err)
	u, err := drillUDPParse(string(raw))
	lossCheck(t, err)
	return u
}

func drillUDPParse(raw string) (drillUDP, error) {
	var u drillUDP
	var header []string
	for line := range strings.Lines(raw) {
		f := strings.Fields(line)
		if len(f) < 1 || f[0] != "Udp:" {
			continue
		}
		if header == nil {
			header = f
			continue
		}
		if len(f) != len(header) {
			return drillUDP{}, fmt.Errorf("mismatched UDP counter columns")
		}
		fields := map[string]*uint64{
			"InDatagrams": &u.InDatagrams, "OutDatagrams": &u.OutDatagrams,
			"NoPorts": &u.NoPorts, "InErrors": &u.InErrors, "RcvbufErrors": &u.RcvbufErrors,
			"SndbufErrors": &u.SndbufErrors, "InCsumErrors": &u.InCsumErrors,
		}
		seen := make(map[string]bool)
		for i, key := range header {
			dst := fields[key]
			if dst == nil {
				continue
			}
			n, err := strconv.ParseUint(f[i], 10, 64)
			if err != nil || seen[key] {
				return drillUDP{}, fmt.Errorf("invalid UDP counter %s", key)
			}
			*dst = n
			seen[key] = true
		}
		if len(seen) != len(fields) {
			return drillUDP{}, fmt.Errorf("incomplete UDP counters")
		}
		return u, nil
	}
	return drillUDP{}, fmt.Errorf("missing UDP counters")
}

func (u drillUDP) log(t *testing.T, ns, phase string) {
	t.Helper()
	t.Logf("UDP ns=%s phase=%s in=%d out=%d no_ports=%d input_errors=%d rcvbuf=%d sndbuf=%d checksum=%d", ns, phase, u.InDatagrams, u.OutDatagrams, u.NoPorts, u.InErrors, u.RcvbufErrors, u.SndbufErrors, u.InCsumErrors)
}

func TestDrillUDPAccounting(t *testing.T) {
	const header = "Udp: NoPorts InDatagrams Other OutDatagrams InErrors SndbufErrors RcvbufErrors InCsumErrors\n"
	const row = "Udp: 7 8001 89 7999 5 32 34 2\n"
	u, err := drillUDPParse("Ip: Test\nIp: 1\n" + header + row + "UdpLite: Other\n")
	lossCheck(t, err)
	if u != (drillUDP{InDatagrams: 8001, OutDatagrams: 7999, NoPorts: 7, InErrors: 5, RcvbufErrors: 34, SndbufErrors: 32, InCsumErrors: 2}) {
		t.Fatal("wrong UDP counters")
	}
	for _, bad := range []string{"", header, header + "Udp: 1 2\n", header + strings.Replace(row, "8001", "-3", 1), strings.Replace(header, "NoPorts", "Missing", 1) + row, strings.Replace(header, "Other", "NoPorts", 1) + row} {
		if _, err := drillUDPParse(bad); err == nil {
			t.Fatal("accepted invalid counters")
		}
	}
}
