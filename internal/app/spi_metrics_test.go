package app

import (
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
)

func TestSPIMetrics(t *testing.T) {
	m, _ := ipsec.NewManager(10000, 10002)
	m.Disabled = true
	cfg := config.IPsec{Enabled: true, Addresses: []config.IPsecAddress{
		{Address: "192.0.2.1", SPIMin: 10000, SPIMax: 10002},
		{Address: "192.0.2.2", SPIMin: 11000, SPIMax: 11010},
		{Address: "2001:db8::1", SPIMin: 12000, SPIMax: 12006},
	}}
	if _, _, err := m.AllocSPIs(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.AllocSPIs(); err == nil {
		t.Fatal("expected exhaustion")
	}
	m.Reserve(11003, 11004)
	var b strings.Builder
	writeSPIMetrics(&b, m, cfg)
	for _, line := range []string{
		`ims_pcscf_ipsec_spis{family="ipv4",state="allocated"} 4`,
		`ims_pcscf_ipsec_spis{family="ipv4",state="all"} 12`,
		`ims_pcscf_ipsec_spis{family="ipv6",state="allocated"} 0`,
		`ims_pcscf_ipsec_spis{family="ipv6",state="all"} 6`,
		`ims_pcscf_ipsec_spi_exhaustions_total{family="ipv4"} 1`,
		`ims_pcscf_ipsec_spi_exhaustions_total{family="ipv6"} 0`,
	} {
		if strings.Count(b.String(), line+"\n") != 1 {
			t.Errorf("missing or duplicated %s\n%s", line, b.String())
		}
	}
	for _, s := range []string{"192.0.2.", "2001:db8:", "10000", "11003"} {
		if strings.Contains(b.String(), s) {
			t.Fatal("address or SPI in metrics")
		}
	}
	b.Reset()
	cfg.Enabled = false
	writeSPIMetrics(&b, m, cfg)
	if b.Len() != 0 {
		t.Fatal("metrics reported when disabled")
	}
}
