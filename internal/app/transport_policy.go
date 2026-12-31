package app

import (
	"crypto/x509"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"unicode"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// applyTransport sets what the SIP transport enforces from configuration:
// how long an idle stream connection is kept, how many others may open and
// how long they have to send a first message, which web pages may open a
// WebSocket, and how the TLS servers this node connects to are checked. It
// runs after applyCore: the network's own nodes are neither limited nor,
// as before, checked.
func (a *App) applyTransport(cfg *config.Config) {
	a.TM.SetIdleTimeout(cfg.Performance.StreamIdle.Duration)
	a.TM.SetStreamLimits(transport.StreamLimits{Total: cfg.Performance.MaxStreams, PerSource: cfg.Performance.MaxStreamsPerSource,
		Exempt: a.Engine.CoreAddr, FirstMessage: cfg.Performance.StreamFirstMessage.Duration})
	origins := map[string][]string{}
	for _, l := range cfg.Listeners {
		if o := strings.FieldsFunc(l.Origins, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }); len(o) > 0 {
			origins[l.Name] = o
		}
	}
	a.TM.SetWebOrigins(func(listener string) []string { return origins[listener] })
	a.TM.SetTLSClient(tlsPolicy(cfg, a.Log, a.Engine.CoreAddr))
	// The responses the transaction layer drops, and the datagram answers
	// to requests sent over a connection it takes, can be watched: a
	// handset that answers in a way the layer does not believe shows here.
	a.TL.ExportOnce(func() {
		st := &a.TL.Stats
		a.Env.M.Reg.Gauge("ims_transaction_stray_responses",
			"Responses dropped since start because no client transaction took them: late copies, or not answers to what this node sent from where it went",
			func() float64 { return float64(st.StrayResponses.Load()) })
		a.Env.M.Reg.Gauge("ims_transaction_datagram_answers",
			"Responses taken since start although they came as datagrams to requests sent over a connection, from the address the request went to",
			func() float64 { return float64(st.DatagramAnswers.Load()) })
		a.Env.M.Reg.Gauge("ims_transaction_ack_pending",
			"End-to-end SIP acknowledgements queued or running in this process",
			func() float64 { return float64(a.TL.PendingACKs()) })
		a.Env.M.Reg.Gauge("ims_transaction_ack_yields",
			"Times an in-process sender yielded CPU to pending SIP acknowledgements since startup",
			func() float64 { return float64(st.ACKYields.Load()) })
		a.Env.M.Reg.Gauge("ims_transaction_ack_wait_expired",
			"Waits since startup that reached the 500 ms limit with a SIP acknowledgement still outstanding",
			func() float64 { return float64(st.ACKWaitExpired.Load()) })
		a.Env.M.Reg.Gauge("ims_transaction_connection_resent",
			"Requests sent again since start on a new connection, as the one they went on closed before anything came back",
			func() float64 { return float64(st.ConnResent.Load()) })
		a.Env.M.Reg.Gauge("ims_transaction_connection_lost",
			"Requests given up since start because their connection closed before anything came back and they could not be sent again",
			func() float64 { return float64(st.ConnLost.Load()) })
		a.Env.M.Reg.Gauge("ims_transaction_peer_gone",
			"Requests ended since start because the cluster node they were sent to had failed",
			func() float64 { return float64(st.PeerGone.Load()) })
	})
}

// trunkTLS is how the TLS server of one trunk is recognised and checked.
type trunkTLS struct {
	name    string     // host name in the trunk's address, lower case
	ip      netip.Addr // or its address
	port    uint16     // and port, if the address gives one
	inbound []netip.Prefix
	peers   []netip.AddrPort // inbound_ips entries naming one peer (ip:port)
	check   *transport.TLSCheck
}

// tlsPolicy decides how the certificate of a TLS server this node connects
// to is checked (RFC 5922, RFC 5246 §7.4.2). Only trunks reached over TLS
// take part: a UDP or TCP trunk to the same carrier host never decides
// how its TLS server is checked. Such a trunk's server is checked unless
// the trunk says tls_verify: false, against tls_ca (default: the system's
// authorities) and tls_server_name. Without tls_server_name, the name
// checked is the one the server was resolved from; reached by address
// (the carrier's Contact or Record-Route), a trunk known by name is
// checked against the host in its address and one known by address
// against the address. A trunk is recognised by the name it was resolved
// from or its address (one that gives the port before one that gives
// none, and a name on another port after both), then by the addresses it
// calls from. Another server reached by
// name (another network, an application server) is checked against that
// name unless routing.tls_verify_peers is false. The network's own nodes
// (unless one is a trunk's own address) and other servers reached by
// address alone are not checked: there is no name to check.
func tlsPolicy(cfg *config.Config, log *slog.Logger, core func(netip.Addr) bool) transport.TLSClientFunc {
	var trunks []trunkTLS
	for _, t := range cfg.Routing.Trunks {
		if !t.Enabled {
			continue
		}
		if !t.UsesTLS() {
			if t.TLSVerify != nil || t.TLSCA != "" || t.TLSServerName != "" {
				log.Info("this trunk is not reached over TLS: its tls_verify, tls_ca and tls_server_name are not used", "trunk", t.ID)
			}
			continue
		}
		tt := trunkTLS{check: &transport.TLSCheck{ServerName: t.TLSServerName}}
		host, port := config.TrunkHostPort(t.Address)
		if ip, err := netip.ParseAddr(host); err == nil {
			tt.ip = ip.Unmap()
		} else {
			tt.name = strings.ToLower(strings.TrimSuffix(host, "."))
			tt.check.Host = tt.name
		}
		tt.port = port
		for _, c := range t.InboundIPs {
			if ap, err := netip.ParseAddrPort(c); err == nil {
				tt.peers = append(tt.peers, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
			} else if p, err := config.ParsePrefix(c); err == nil {
				tt.inbound = append(tt.inbound, p)
			}
		}
		switch {
		case t.TLSVerify != nil && !*t.TLSVerify:
			tt.check.Skip = true
			log.Warn("the certificate of this trunk's TLS server is not checked (tls_verify: false): anyone on the path can read and change its calls",
				"trunk", t.ID)
		case t.TLSCA != "":
			pool, err := loadCAs(t.TLSCA)
			if err != nil {
				// Fail closed: no authority is trusted, so no connection to
				// the trunk is made until the file is fixed.
				log.Error("trunk CA file not loaded; TLS connections to the trunk will fail", "trunk", t.ID, "file", t.TLSCA, "err", err)
				pool = x509.NewCertPool()
			}
			tt.check.Roots = pool
		}
		trunks = append(trunks, tt)
	}
	// trunkAt prefers a trunk that gives the port to one that gives none:
	// where the two check the certificate differently, the second's
	// settings are not used on that port.
	for _, w := range cfg.TrunkTLSWarnings() {
		log.Warn(w)
	}
	peers := cfg.Routing.TLSVerifyPeers == nil || *cfg.Routing.TLSVerifyPeers
	if !peers {
		log.Warn("the certificates of TLS servers of other networks are not checked (routing.tls_verify_peers: false)")
	}
	return func(t transport.Target) *transport.TLSCheck {
		ip, port := t.Addr.Addr().Unmap(), t.Addr.Port()
		name := strings.ToLower(strings.TrimSuffix(t.ServerName, "."))
		if name != "" {
			if c := trunkAt(trunks, port, true, func(tt *trunkTLS) bool { return tt.name == name }); c != nil {
				return c
			}
		}
		if c := trunkAt(trunks, port, false, func(tt *trunkTLS) bool { return tt.ip.IsValid() && tt.ip == ip }); c != nil {
			return c
		}
		// A node of the network is not checked, even inside the addresses
		// a trunk calls from.
		if core != nil && core(ip) {
			return nil
		}
		if c := trunkFrom(trunks, ip, port); c != nil {
			return c
		}
		if name == "" || !peers {
			return nil
		}
		return &transport.TLSCheck{}
	}
}

// trunkAt returns the check of the first trunk that match accepts and
// whose address gives port, else of the first it accepts whose address
// gives no port (its server is found through DNS, on any port), else, with
// other set, of the first it accepts on another port: a server reached by
// a trunk's host name is that trunk's whatever the port.
func trunkAt(trunks []trunkTLS, port uint16, other bool, match func(*trunkTLS) bool) *transport.TLSCheck {
	var anyPort, otherPort *transport.TLSCheck
	for i := range trunks {
		tt := &trunks[i]
		switch {
		case !match(tt):
		case tt.port == port:
			return tt.check
		case tt.port == 0:
			if anyPort == nil {
				anyPort = tt.check
			}
		case other && otherPort == nil:
			otherPort = tt.check
		}
	}
	if anyPort != nil {
		return anyPort
	}
	return otherPort
}

// trunkFrom returns the check of the trunk that calls from ip: the first
// that names it with port as a peer, else the first whose inbound
// addresses contain it, preferring one whose address gives port, then one
// that gives none. In-dialog requests go to the carrier's Contact or
// Record-Route, often one of these addresses rather than its name.
func trunkFrom(trunks []trunkTLS, ip netip.Addr, port uint16) *transport.TLSCheck {
	ap := netip.AddrPortFrom(ip, port)
	for i := range trunks {
		if slices.Contains(trunks[i].peers, ap) {
			return trunks[i].check
		}
	}
	var best *transport.TLSCheck
	rank := -1
	for i := range trunks {
		tt := &trunks[i]
		if !slices.ContainsFunc(tt.inbound, func(p netip.Prefix) bool { return p.Contains(ip) }) {
			continue
		}
		r := 0
		switch tt.port {
		case port:
			r = 2
		case 0:
			r = 1
		}
		if r > rank {
			best, rank = tt.check, r
		}
	}
	return best
}

// loadCAs reads a PEM file of certificate authorities.
func loadCAs(file string) (*x509.CertPool, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("no certificate in the file")
	}
	return pool, nil
}
