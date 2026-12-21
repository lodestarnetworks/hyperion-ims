package ipsec

import (
	"net/netip"
	"testing"
)

// TestSPIRanges: each UE-facing address allocates from its own range, and
// an SPI is never handed out twice across ranges.
func TestSPIRanges(t *testing.T) {
	m := &Manager{min: 4096, max: 8192, next: map[[2]uint32]uint32{}, used: map[uint32]bool{}, Disabled: true}
	v4c, v4s, err := m.AllocSPIsIn(65536, 65540)
	if err != nil || v4c < 65536 || v4s >= 65540 || v4c == v4s {
		t.Fatalf("IPv4 range: %d %d %v", v4c, v4s, err)
	}
	v6c, v6s, err := m.AllocSPIsIn(67616, 68615)
	if err != nil || v6c < 67616 || v6s >= 68615 {
		t.Fatalf("IPv6 range: %d %d %v", v6c, v6s, err)
	}
	// Two pairs fill a range of four; the next allocation fails without
	// keeping half a pair.
	if _, _, err := m.AllocSPIsIn(65536, 65540); err != nil {
		t.Fatalf("second IPv4 pair: %v", err)
	}
	if _, _, err := m.AllocSPIsIn(65536, 65540); err == nil {
		t.Fatal("a full range must refuse")
	}
	m.ReleaseSPIs(v4c, v4s)
	if c, s, err := m.AllocSPIsIn(65536, 65540); err != nil || !(c == v4c || c == v4s) || !(s == v4c || s == v4s) {
		t.Fatalf("released SPIs are not reused: %d %d %v", c, s, err)
	}
	// The default range is still the manager's.
	if c, _, err := m.AllocSPIs(); err != nil || c < 4096 || c >= 8192 {
		t.Fatalf("default range: %d %v", c, err)
	}
}

// TestReqidIsSPI: every state and policy template carries its SPI as the
// request id, as Kamailio's ims_ipsec_pcscf does, for firewall rules
// written as "ipsec in reqid <SPI range>".
func TestReqidIsSPI(t *testing.T) {
	sa := &SA{UE: netip.MustParseAddr("2001:db8:6:1800::5"), PCSCF: netip.MustParseAddr("2001:db8:6:166::3"),
		PortUC: 6100, PortUS: 6101, SPIUC: 30001, SPIUS: 30002, PortPC: 15100, PortPS: 16100, SPIPC: 67616, SPIPS: 67617,
		Alg: "hmac-sha-1-96", EAlg: "null", IK: make([]byte, 16), CK: make([]byte, 16)}
	states, err := sa.states()
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range states {
		if st.Reqid != st.Spi || st.Reqid == 0 {
			t.Fatalf("state SPI %d has reqid %d", st.Spi, st.Reqid)
		}
	}
	for _, p := range sa.policies() {
		for _, tm := range p.Tmpls {
			if tm.Reqid != tm.Spi {
				t.Fatalf("policy template SPI %d has reqid %d", tm.Spi, tm.Reqid)
			}
		}
	}
	// What arrives protected is decrypted by the P-CSCF's own SAs, whose
	// SPIs (so reqids) come from the configured range.
	in := 0
	for _, st := range states {
		if dst := st.Dst.String(); dst == "2001:db8:6:166::3" {
			in++
			if st.Reqid < 67616 || st.Reqid >= 68615 {
				t.Fatalf("inbound reqid %d outside the range", st.Reqid)
			}
		}
	}
	if in != 2 {
		t.Fatalf("%d inbound states", in)
	}
}
