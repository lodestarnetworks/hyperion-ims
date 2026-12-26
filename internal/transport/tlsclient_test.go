package transport

import (
	"crypto/tls"
	"crypto/x509"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// A server known by name and reached by address alone (a carrier's
// Contact) is checked against its Host, which is sent as SNI, instead of
// the address; a name the destination was resolved from comes first.
func TestTLSClientChecksHostOfAddress(t *testing.T) {
	srvConf, cert := selfSigned(t) // names sip.test and 127.0.0.1
	sni := make(chan string, 8)
	srvConf.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		sni <- h.ServerName
		return nil, nil
	}
	srv := NewManager(nil)
	defer srv.Close()
	got := make(chan *sip.Message, 8)
	l, err := srv.Listen(ListenerConfig{Name: "tls", Proto: "TLS", Addr: netip.MustParseAddrPort("127.0.0.1:0"), TLS: srvConf},
		func(m *sip.Message) { got <- m })
	if err != nil {
		t.Fatal(err)
	}
	trusted := x509.NewCertPool()
	trusted.AddCert(cert)
	for i, tc := range []struct {
		name     string
		check    *TLSCheck
		resolved string
		sni      string
		ok       bool
	}{
		{"by address", &TLSCheck{Roots: trusted}, "", "", true},
		{"by address, host", &TLSCheck{Roots: trusted, Host: "sip.test"}, "", "sip.test", true},
		{"by address, another host", &TLSCheck{Roots: trusted, Host: "other.test"}, "", "other.test", false},
		{"by name, host", &TLSCheck{Roots: trusted, Host: "other.test"}, "sip.test", "sip.test", true},
		{"server name first", &TLSCheck{Roots: trusted, ServerName: "sip.test", Host: "other.test"}, "other.test", "sip.test", true},
	} {
		m := NewManager(nil)
		check := tc.check
		m.SetTLSClient(func(Target) *TLSCheck { return check })
		udp, err := m.Listen(ListenerConfig{Name: "u", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, nil)
		if err != nil {
			t.Fatal(err)
		}
		id := strconv.Itoa(i)
		err = m.SendBytes(udp, []byte("OPTIONS sip:x@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/TLS 127.0.0.1:5061;branch=z9hG4bKh"+id+
			"\r\nMax-Forwards: 70\r\nFrom: <sip:a@x>;tag=1\r\nTo: <sip:x@x>\r\nCall-ID: h"+id+"\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"),
			Target{Proto: "TLS", Addr: l.LocalAddr(), ServerName: tc.resolved})
		if tc.ok != (err == nil) {
			t.Errorf("%s: send error %v", tc.name, err)
		}
		select {
		case name := <-sni:
			if name != tc.sni {
				t.Errorf("%s: SNI %q, want %q", tc.name, name, tc.sni)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("%s: no handshake", tc.name)
		}
		if tc.ok && err == nil {
			select {
			case <-got:
			case <-time.After(3 * time.Second):
				t.Errorf("%s: nothing arrived", tc.name)
			}
		}
		m.Close()
	}
}
