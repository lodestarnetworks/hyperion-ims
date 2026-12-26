package transport

import (
	"crypto/tls"
	"crypto/x509"
)

// TLSCheck says how the certificate of a TLS server this node connects to
// is checked.
type TLSCheck struct {
	// Skip accepts any certificate. It is for a lab, or a peer whose
	// certificate cannot be checked (self-signed): anyone on the path can
	// then read and change what is sent.
	Skip bool
	// Roots are the certificate authorities trusted (nil: the system's).
	Roots *x509.CertPool
	// ServerName is the name the certificate must carry (default: the
	// target's ServerName, then Host, otherwise its IP address).
	ServerName string
	// Host is the name of a server known by name when it is reached by
	// address alone: a trunk's host name for one of its addresses in a
	// Contact or Record-Route. Its certificate names the host, not the
	// address, so the host is checked and sent as SNI.
	Host string
}

// NameFor returns the name the certificate of the server at t must carry:
// ServerName, else the name t was resolved from (RFC 5922 §4), else Host,
// else t's IP address, which a certificate carries as an IP SAN.
func (c *TLSCheck) NameFor(t Target) string {
	switch {
	case c.ServerName != "":
		return c.ServerName
	case t.ServerName != "":
		return t.ServerName
	case c.Host != "":
		return c.Host
	}
	return t.Addr.Addr().Unmap().String()
}

// TLSClientFunc returns how a TLS server this node connects to is checked;
// nil leaves it unchecked.
type TLSClientFunc func(t Target) *TLSCheck

// SetTLSClient installs (or with nil removes) the policy for the TLS
// connections this node opens. Without one, no server certificate is
// checked. It applies to connections opened afterwards.
func (m *Manager) SetTLSClient(f TLSClientFunc) {
	if f == nil {
		m.tlsClient.Store(nil)
		return
	}
	m.tlsClient.Store(&f)
}

// clientTLS returns the configuration of a TLS connection from l to t:
// the listener's own settings, as before, with the server check the
// policy asks for.
func (m *Manager) clientTLS(l *Listener, t Target) *tls.Config {
	conf := &tls.Config{}
	if l != nil && l.Cfg.TLS != nil {
		conf = l.Cfg.TLS.Clone()
	}
	conf.MinVersion = max(conf.MinVersion, tls.VersionTLS12)
	var check *TLSCheck
	if p := m.tlsClient.Load(); p != nil {
		check = (*p)(t)
	}
	if check == nil || check.Skip {
		conf.InsecureSkipVerify = true
		return conf
	}
	conf.InsecureSkipVerify = false
	conf.RootCAs = check.Roots
	// A name is also sent as SNI; an IP address is not (RFC 6066 §3).
	conf.ServerName = check.NameFor(t)
	return conf
}
