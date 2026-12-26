package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// The certificate of a trunk's TLS server is checked unless the trunk opts
// out, against its own authorities when it names them (none loaded: none
// trusted). Another server reached by name is checked against that name;
// the network's own nodes and servers known by address only are not.
func TestTLSPolicy(t *testing.T) {
	off := false
	cfg := &config.Config{}
	cfg.Routing.Trunks = []config.Trunk{
		{ID: "carrier", Enabled: true, Address: "sip:sbc.carrier.example:5061", Transport: "tls"},
		{ID: "lab", Enabled: true, Address: "192.0.2.10", Transport: "tls", TLSVerify: &off},
		{ID: "private", Enabled: true, Address: "198.51.100.7:5061", Transport: "tls", TLSCA: filepath.Join(t.TempDir(), "missing.pem"),
			TLSServerName: "sbc.private.example", InboundIPs: []string{"198.51.100.0/28"}},
		{ID: "old", Enabled: false, Address: "203.0.113.1", Transport: "tls", TLSVerify: &off},
	}
	core := func(ip netip.Addr) bool { return ip == netip.MustParseAddr("10.0.0.5") }
	policy := tlsPolicy(cfg, slog.Default(), core)
	target := func(addr, name string) transport.Target {
		return transport.Target{Proto: "TLS", Addr: netip.MustParseAddrPort(addr), ServerName: name}
	}
	for _, tc := range []struct {
		name   string
		t      transport.Target
		check  bool // a check is made
		skip   bool
		roots  bool
		server string
	}{
		{"trunk by name", target("203.0.113.50:5061", "SBC.carrier.example."), true, false, false, ""},
		{"trunk opted out", target("192.0.2.10:5061", ""), true, true, false, ""},
		{"trunk with its own CA", target("198.51.100.7:5061", ""), true, false, true, "sbc.private.example"},
		{"trunk by the addresses it calls from", target("198.51.100.9:5061", ""), true, false, true, "sbc.private.example"},
		{"disabled trunk", target("203.0.113.1:5061", ""), false, false, false, ""},
		{"other network by name", target("192.0.2.99:5061", "ims.other.example"), true, false, false, ""},
		{"own node", target("10.0.0.5:5061", "scscf.home.example"), false, false, false, ""},
		{"address only", target("192.0.2.98:5061", ""), false, false, false, ""},
	} {
		c := policy(tc.t)
		if (c != nil) != tc.check {
			t.Errorf("%s: check %+v", tc.name, c)
			continue
		}
		if c == nil {
			continue
		}
		if c.Skip != tc.skip || (c.Roots != nil) != tc.roots || c.ServerName != tc.server {
			t.Errorf("%s: check %+v", tc.name, c)
		}
	}
	on := true
	cfg.Routing.TLSVerifyPeers = &on
	if tlsPolicy(cfg, slog.Default(), core)(target("192.0.2.99:5061", "ims.other.example")) == nil {
		t.Error("tls_verify_peers: true does not check")
	}
	off2 := false
	cfg.Routing.TLSVerifyPeers = &off2
	if c := tlsPolicy(cfg, slog.Default(), core)(target("192.0.2.99:5061", "ims.other.example")); c != nil {
		t.Errorf("tls_verify_peers: false checks %+v", c)
	}
}

// carrierTrunks is a carrier reached as on the edge node: a UDP trunk to
// its host name with the addresses it calls from, a UDP relay by address,
// and after them a TLS trunk to the same host name and the same addresses.
// tls adjusts the TLS trunk, udp the first UDP one.
func carrierTrunks(tls, udp func(*config.Trunk)) *config.Config {
	from := []string{"203.0.113.10", "203.0.113.11", "198.51.100.20", "198.51.100.21"}
	cfg := &config.Config{}
	cfg.Routing.Trunks = []config.Trunk{
		{ID: "carrier", Enabled: true, Address: "sbc.carrier.example", Transport: "udp", InboundIPs: from},
		{ID: "carrier-relay", Enabled: true, Address: "203.0.113.10:5060", Transport: "udp"},
		{ID: "carrier-secure", Enabled: true, Address: "sbc.carrier.example:5061", Transport: "tls", InboundIPs: from},
	}
	if udp != nil {
		udp(&cfg.Routing.Trunks[0])
	}
	if tls != nil {
		tls(&cfg.Routing.Trunks[2])
	}
	return cfg
}

// A TLS trunk's server is checked as that trunk says, even when a UDP
// trunk to the same carrier host comes first in the list: whether it is
// reached by name (the first INVITE), or by one of the carrier's
// addresses (a BYE or re-INVITE to its Contact or Record-Route), when it
// is checked against the trunk's host name, not the address. A UDP
// trunk's TLS settings decide nothing.
func TestTLSPolicyCarrierLayout(t *testing.T) {
	off := false
	byName := transport.Target{Proto: "TLS", Addr: netip.MustParseAddrPort("203.0.113.10:5061"), ServerName: "sbc.carrier.example"}
	byAddr := transport.Target{Proto: "TLS", Addr: netip.MustParseAddrPort("198.51.100.21:5061")}
	missing := filepath.Join(t.TempDir(), "missing.pem")
	for _, tc := range []struct {
		name     string
		tls, udp func(*config.Trunk)
		skip     bool
		roots    bool
		server   string // the name the certificate must carry
	}{
		{"defaults", nil, nil, false, false, "sbc.carrier.example"},
		{"tls trunk opts out", func(tr *config.Trunk) { tr.TLSVerify = &off }, nil, true, false, ""},
		{"tls trunk's authorities", func(tr *config.Trunk) { tr.TLSCA = missing }, nil, false, true, "sbc.carrier.example"},
		{"tls trunk's name", func(tr *config.Trunk) { tr.TLSServerName = "edge.carrier.example" }, nil, false, false, "edge.carrier.example"},
		{"udp trunk opts out", nil, func(tr *config.Trunk) { tr.TLSVerify = &off }, false, false, "sbc.carrier.example"},
		{"udp trunk's settings", nil, func(tr *config.Trunk) { tr.TLSCA, tr.TLSServerName = missing, "other.carrier.example" }, false, false,
			"sbc.carrier.example"},
	} {
		policy := tlsPolicy(carrierTrunks(tc.tls, tc.udp), slog.Default(), nil)
		for _, target := range []transport.Target{byName, byAddr} {
			c := policy(target)
			if c == nil {
				t.Errorf("%s: %v not checked", tc.name, target.Addr)
				continue
			}
			if c.Skip != tc.skip || (c.Roots != nil) != tc.roots {
				t.Errorf("%s: %v: check %+v", tc.name, target.Addr, c)
			}
			if !tc.skip && c.NameFor(target) != tc.server {
				t.Errorf("%s: %v checked against %q, want %q", tc.name, target.Addr, c.NameFor(target), tc.server)
			}
		}
	}
	// An address no TLS trunk knows, reached without a name, is not
	// checked, as before.
	policy := tlsPolicy(carrierTrunks(nil, nil), slog.Default(), nil)
	if c := policy(transport.Target{Proto: "TLS", Addr: netip.MustParseAddrPort("192.0.2.77:5061")}); c != nil {
		t.Errorf("unknown address checked: %+v", c)
	}
}

// Two TLS trunks to one host: the one whose address gives the port the
// server is reached on decides, then one that gives no port, whatever
// their order. A trunk's host name reached on another port is still that
// trunk's; its address on another port is not.
func TestTLSPolicyPrefersThePort(t *testing.T) {
	off := false
	fixed := config.Trunk{ID: "fixed", Enabled: true, Address: "sbc.carrier.example:5061", Transport: "tls",
		TLSCA: filepath.Join(t.TempDir(), "missing.pem")}
	srv := config.Trunk{ID: "srv", Enabled: true, Address: "sips:sbc.carrier.example", TLSVerify: &off}
	for _, order := range [][]config.Trunk{{fixed, srv}, {srv, fixed}} {
		cfg := &config.Config{}
		cfg.Routing.Trunks = order
		policy := tlsPolicy(cfg, slog.Default(), nil)
		if c := policy(transport.Target{Proto: "TLS", Addr: netip.MustParseAddrPort("192.0.2.5:5061"), ServerName: "sbc.carrier.example"}); c == nil || c.Skip || c.Roots == nil {
			t.Errorf("%s first: port 5061 checked %+v, want the fixed trunk's", order[0].ID, c)
		}
		if c := policy(transport.Target{Proto: "TLS", Addr: netip.MustParseAddrPort("192.0.2.5:5071"), ServerName: "sbc.carrier.example"}); c == nil || !c.Skip {
			t.Errorf("%s first: port 5071 checked %+v, want the other trunk's", order[0].ID, c)
		}
	}
	cfg := &config.Config{}
	cfg.Routing.Trunks = []config.Trunk{fixed, {ID: "byaddr", Enabled: true, Address: "192.0.2.9:5061", Transport: "tls", TLSVerify: &off}}
	policy := tlsPolicy(cfg, slog.Default(), nil)
	if c := policy(transport.Target{Proto: "TLS", Addr: netip.MustParseAddrPort("192.0.2.5:5071"), ServerName: "sbc.carrier.example"}); c == nil || c.Roots == nil {
		t.Errorf("the host name on another port checked %+v, want the fixed trunk's", c)
	}
	if c := policy(transport.Target{Proto: "TLS", Addr: netip.MustParseAddrPort("192.0.2.9:5071")}); c != nil {
		t.Errorf("the address on another port checked %+v, want none", c)
	}
}

// A TLS trunk whose address gives no port takes, on the port another TLS
// trunk to the same host gives, that trunk's check (as above). Where the
// two check the certificate differently, the settings are applied as
// before and a warning names both trunks and the port; where they agree,
// or the other trunk is not reached over TLS, nothing is said.
func TestTLSPolicyWarnsPortlessTrunk(t *testing.T) {
	off := false
	fixed := config.Trunk{ID: "fixed", Enabled: true, Address: "sbc.carrier.example:5061", Transport: "tls"}
	srv := config.Trunk{ID: "srv", Enabled: true, Address: "sips:sbc.carrier.example", TLSVerify: &off}
	warnings := func(trunks ...config.Trunk) ([]string, transport.TLSClientFunc) {
		cfg := &config.Config{}
		cfg.Routing.Trunks = trunks
		var logs strings.Builder
		policy := tlsPolicy(cfg, slog.New(slog.NewTextHandler(&logs, nil)), nil)
		var w []string
		for _, line := range strings.Split(logs.String(), "\n") {
			if strings.Contains(line, "level=WARN") && strings.Contains(line, "srv") && strings.Contains(line, "fixed") {
				w = append(w, line)
			}
		}
		return w, policy
	}
	w, policy := warnings(srv, fixed)
	if len(w) != 1 || !strings.Contains(w[0], "5061") {
		t.Fatalf("warnings %q, want one naming both trunks and the port", w)
	}
	if c := policy(transport.Target{Proto: "TLS", Addr: netip.MustParseAddrPort("192.0.2.5:5061"), ServerName: "sbc.carrier.example"}); c == nil || c.Skip {
		t.Errorf("port 5061 checked %+v, want the fixed trunk's", c)
	}
	if c := policy(transport.Target{Proto: "TLS", Addr: netip.MustParseAddrPort("192.0.2.5:5071"), ServerName: "sbc.carrier.example"}); c == nil || !c.Skip {
		t.Errorf("port 5071 checked %+v, want the other trunk's", c)
	}
	agree := srv
	agree.TLSVerify = nil
	udp := srv
	udp.Address, udp.Transport = "sbc.carrier.example", "udp"
	for _, trunks := range [][]config.Trunk{{agree, fixed}, {udp, fixed}} {
		if w, _ := warnings(trunks...); len(w) != 0 {
			t.Errorf("%s and %s: warnings %q", trunks[0].Address, trunks[1].Address, w)
		}
	}
}

// The network's own nodes are not checked, even inside the addresses a
// trunk calls from; a trunk's own address is, even when it is a node's.
func TestTLSPolicyCoreInsideTrunkAddresses(t *testing.T) {
	cfg := &config.Config{}
	cfg.Routing.Trunks = []config.Trunk{
		{ID: "wide", Enabled: true, Address: "sbc.carrier.example", Transport: "tls", InboundIPs: []string{"192.0.2.0/24"}},
		{ID: "local", Enabled: true, Address: "192.0.2.9:5061", Transport: "tls", TLSServerName: "sbc.local.example"},
	}
	core := func(ip netip.Addr) bool {
		return ip == netip.MustParseAddr("192.0.2.5") || ip == netip.MustParseAddr("192.0.2.9")
	}
	policy := tlsPolicy(cfg, slog.Default(), core)
	if c := policy(transport.Target{Proto: "TLS", Addr: netip.MustParseAddrPort("192.0.2.5:5061")}); c != nil {
		t.Errorf("a node inside a trunk's addresses checked: %+v", c)
	}
	if c := policy(transport.Target{Proto: "TLS", Addr: netip.MustParseAddrPort("192.0.2.9:5061")}); c == nil || c.ServerName != "sbc.local.example" {
		t.Errorf("a trunk at a node's address checked %+v", c)
	}
	if c := policy(transport.Target{Proto: "TLS", Addr: netip.MustParseAddrPort("192.0.2.6:5061")}); c == nil || c.Host != "sbc.carrier.example" {
		t.Errorf("a trunk's address checked %+v", c)
	}
}

// trunkCertificate makes a certificate for the name only (no address), as
// carriers' are, trusted by itself, and writes it to a CA file.
func trunkCertificate(t *testing.T, name string) (*tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "carrier-ca.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, file
}

// A BYE to the carrier's address on the TLS trunk, with a UDP trunk to the
// same host first in the list: the connection is checked against the
// trunk's host name, which is sent as SNI, with the TLS trunk's
// authorities. The carrier's certificate names its host and not its
// address, and the call is hung up.
func TestTLSTrunkReachedByAddress(t *testing.T) {
	cert, caFile := trunkCertificate(t, "sbc.carrier.example")
	sni := make(chan string, 4)
	srv := transport.NewManager(nil)
	defer srv.Close()
	got := make(chan *sip.Message, 4)
	l, err := srv.Listen(transport.ListenerConfig{Name: "carrier", Proto: "TLS", Addr: netip.MustParseAddrPort("127.0.0.1:0"),
		TLS: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			sni <- h.ServerName
			return cert, nil
		}}}, func(m *sip.Message) { got <- m })
	if err != nil {
		t.Fatal(err)
	}
	bye := func(id string) []byte {
		return []byte("BYE sip:+15550100@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/TLS 127.0.0.1:5061;branch=z9hG4bK" + id + "\r\nMax-Forwards: 70\r\n" +
			"From: <sip:+15550101@ims.example>;tag=1\r\nTo: <sip:+15550100@sbc.carrier.example>;tag=2\r\nCall-ID: " + id +
			"\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n")
	}
	for i, tc := range []struct {
		name string
		tls  func(*config.Trunk)
		ok   bool
	}{
		{"trunk's host name", func(tr *config.Trunk) { tr.TLSCA = caFile }, true},
		{"another name required", func(tr *config.Trunk) { tr.TLSCA, tr.TLSServerName = caFile, "other.carrier.example" }, false},
		{"system authorities", nil, false},
	} {
		cfg := carrierTrunks(tc.tls, nil)
		for j := range cfg.Routing.Trunks {
			cfg.Routing.Trunks[j].InboundIPs = []string{"127.0.0.1"}
		}
		cfg.Routing.Trunks[2].Address = "sbc.carrier.example:" + strconv.Itoa(int(l.LocalAddr().Port()))
		m := transport.NewManager(nil)
		m.SetTLSClient(tlsPolicy(cfg, slog.Default(), nil))
		udp, err := m.Listen(transport.ListenerConfig{Name: "s", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = m.SendBytes(udp, bye(strconv.Itoa(i)), transport.Target{Proto: "TLS", Addr: l.LocalAddr()})
		if tc.ok != (err == nil) {
			t.Errorf("%s: send error %v", tc.name, err)
		}
		select {
		case name := <-sni:
			if name != "sbc.carrier.example" && tc.ok {
				t.Errorf("%s: SNI %q", tc.name, name)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("%s: no handshake", tc.name)
		}
		if tc.ok && err == nil {
			select {
			case <-got:
			case <-time.After(3 * time.Second):
				t.Errorf("%s: the BYE did not arrive", tc.name)
			}
		}
		m.Close()
	}
}

// The responses the transaction layer drops and the datagram answers it
// takes are metrics, registered once however often settings are applied.
func TestTransactionCountsExported(t *testing.T) {
	cfg := config.Default()
	cfg.Data.Dir = t.TempDir()
	cfg.HTTP.Listen = "127.0.0.1:0"
	cfg.ApplyDefaults()
	a, err := New(cfg, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	a.applyTransport(cfg)
	a.applyTransport(cfg)
	a.TL.Stats.StrayResponses.Add(3)
	a.TL.Stats.DatagramAnswers.Add(2)
	var b strings.Builder
	a.Env.M.Reg.WriteProm(&b)
	for name, want := range map[string]int{"ims_transaction_stray_responses": 3, "ims_transaction_datagram_answers": 2} {
		if n := strings.Count(b.String(), "# TYPE "+name+" "); n != 1 {
			t.Errorf("%s registered %d times", name, n)
		}
		if v, ok := metric(t, a, name); !ok || v != want {
			t.Errorf("%s = %d (%v), want %d", name, v, ok, want)
		}
	}
}

func TestSplitTrunkAddress(t *testing.T) {
	for in, want := range map[string]struct {
		host string
		port uint16
	}{
		"sbc.example":                    {"sbc.example", 0},
		"sbc.example:5061":               {"sbc.example", 5061},
		"sips:sbc.example;transport=tls": {"sbc.example", 0},
		"sip:user@192.0.2.1:5080":        {"192.0.2.1", 5080},
		"[2001:db8::1]:5061":             {"2001:db8::1", 5061},
		"2001:db8::1":                    {"2001:db8::1", 0},
	} {
		host, port := config.TrunkHostPort(in)
		if host != want.host || port != want.port {
			t.Errorf("%q: %q %d, want %q %d", in, host, port, want.host, want.port)
		}
	}
}
