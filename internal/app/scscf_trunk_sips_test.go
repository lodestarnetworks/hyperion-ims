package app

import (
	"log/slog"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// scscfLiveLayoutTrunks are trunks laid out as the live node's are: UDP to
// the carrier's host name, a UDP relay by address, TLS to the host name on
// 5061, every one anchoring media.
const scscfLiveLayoutTrunks = `routing:
  trunks:
    - id: carrier
      name: Carrier
      enabled: true
      address: sbc.carrier.example
      transport: udp
      inbound_ips: ["203.0.113.10", "203.0.113.11"]
      anchor_media: true
    - id: carrier-relay
      name: Carrier relay
      enabled: true
      address: "203.0.113.10:5060"
      transport: udp
      anchor_media: true
    - id: carrier-secure
      name: Carrier encrypted
      enabled: true
      address: sbc.carrier.example:5061
      transport: tls
      inbound_ips: ["203.0.113.10", "203.0.113.11"]
      anchor_media: true
`

// TestSCSCFTrunkSIPSWarning: as the configuration loads, the transport's
// TLS settings (applyTransport: tlsPolicy) log a warning that names a
// trunk whose address is a sips: URI but which is reached over another
// transport, as one with no transport written is (udp), and a TLS trunk
// and plain sip: UDP trunks laid out as the live node's are get none
// (R10-SIPS-TRANSPORT).
func TestSCSCFTrunkSIPSWarning(t *testing.T) {
	warned := func(doc string) []string {
		t.Helper()
		cfg, err := config.Parse([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		var logs strings.Builder
		tlsPolicy(cfg, slog.New(slog.NewTextHandler(&logs, nil)), nil)
		var w []string
		for _, line := range strings.Split(logs.String(), "\n") {
			if strings.Contains(line, "level=WARN") && strings.Contains(line, "not over TLS") {
				w = append(w, line)
			}
		}
		return w
	}
	if w := warned(scscfLiveLayoutTrunks); len(w) != 0 {
		t.Errorf("the live layout: warnings %q, want none", w)
	}
	w := warned(scscfLiveLayoutTrunks + `    - id: vm
      name: Voicemail
      enabled: true
      address: "sips:vm.example"
`)
	if len(w) != 1 || !strings.Contains(w[0], "trunk vm is reached over udp") || !strings.Contains(w[0], "set transport: tls if TLS is meant") {
		t.Errorf("a sips: trunk with no transport: warnings %q, want one naming trunk vm, reached over udp", w)
	}
}
