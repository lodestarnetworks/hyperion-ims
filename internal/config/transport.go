package config

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// UsesTLS reports whether the trunk is reached over TLS: its transport is
// tls, or its address is a sips: URI or names transport=tls. Only such a
// trunk says how the certificate of its server is checked.
func (t Trunk) UsesTLS() bool {
	if strings.EqualFold(strings.TrimSpace(t.Transport), "tls") {
		return true
	}
	addr := strings.TrimSpace(t.Address)
	if len(addr) >= 5 && strings.EqualFold(addr[:5], "sips:") {
		return true
	}
	_, params, _ := strings.Cut(addr, ";")
	for _, p := range strings.Split(params, ";") {
		k, v, _ := strings.Cut(p, "=")
		if strings.EqualFold(strings.TrimSpace(k), "transport") && strings.EqualFold(strings.TrimSpace(v), "tls") {
			return true
		}
	}
	return false
}

// TrunkHostPort returns the host and port of a trunk's address (host[:port]
// or a SIP URI); the port is 0 when the address gives none.
func TrunkHostPort(addr string) (string, uint16) {
	addr = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(addr), "sips:"), "sip:")
	if i := strings.LastIndexByte(addr, '@'); i >= 0 {
		addr = addr[i+1:]
	}
	addr, _, _ = strings.Cut(addr, ";")
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ap.Addr().String(), ap.Port()
	}
	if host, port, err := net.SplitHostPort(addr); err == nil {
		p, _ := strconv.ParseUint(port, 10, 16)
		return strings.Trim(host, "[]"), uint16(p)
	}
	return strings.Trim(addr, "[]"), 0
}

// trunkServer is the TLS server a trunk reaches, as its address gives it.
type trunkServer struct {
	host string // a name in lower case, or an address
	port uint16 // 0: the address gives none
}

// trunkCheck is how a trunk checks its server's certificate, with the
// defaults applied.
type trunkCheck struct {
	verify   bool
	ca, name string
}

func serverOf(t Trunk) trunkServer {
	host, port := TrunkHostPort(t.Address)
	if ip, err := netip.ParseAddr(host); err == nil {
		return trunkServer{ip.Unmap().String(), port}
	}
	return trunkServer{strings.ToLower(strings.TrimSuffix(host, ".")), port}
}

func checkOf(t Trunk, s trunkServer) trunkCheck {
	if t.TLSVerify != nil && !*t.TLSVerify {
		return trunkCheck{}
	}
	name := strings.ToLower(strings.TrimSuffix(t.TLSServerName, "."))
	if _, err := netip.ParseAddr(s.host); name == "" && err != nil {
		name = s.host
	}
	return trunkCheck{verify: true, ca: t.TLSCA, name: name}
}

// validateTransport checks the settings of the SIP transport. Two enabled
// TLS trunks to the same server (host or address, and port) must check its
// certificate alike: a connection to it could not tell whose settings
// apply. A trunk that is not reached over TLS never decides for one that
// is, so a UDP and a TLS trunk to the same carrier host may differ. A
// trunk whose address gives no port and one that gives the port of the
// same host may differ too, with a warning (TrunkTLSWarnings).
func (c *Config) validateTransport(add func(string, ...any)) {
	if d := c.Performance.StreamFirstMessage.Duration; d < 0 || d > 0 && d < time.Second {
		add("performance.stream_first_message must be at least 1s")
	}
	first := map[trunkServer]Trunk{}
	for _, t := range c.Routing.Trunks {
		if !t.Enabled || !t.UsesTLS() || strings.TrimSpace(t.Address) == "" {
			continue
		}
		s := serverOf(t)
		prev, seen := first[s]
		if !seen {
			first[s] = t
			continue
		}
		if checkOf(prev, s) != checkOf(t, s) {
			where := s.host
			if s.port != 0 {
				where = net.JoinHostPort(s.host, strconv.Itoa(int(s.port)))
			}
			add("trunks %s and %s reach the same TLS server %s but check its certificate differently: give them the same tls_verify, tls_ca and tls_server_name",
				prev.ID, t.ID, where)
		}
	}
}

// TrunkTLSWarnings lists, for the log, the TLS trunks whose settings do
// not all do what they say. One is an enabled TLS trunk whose certificate
// settings are not used on every port of its server. A trunk whose
// address gives no port reaches its server on the port the address
// resolves to (an SRV record's for a name, else 5061; RFC 3263 §4.2), and
// on a port that another TLS trunk to the same host or address gives, the
// transport takes the settings of that trunk, which names the port. Where
// the two check the certificate differently, the warning names both. The
// other is a trunk taken for a TLS trunk that is not reached over TLS
// (plainTLS). Unlike two trunks to the same host and port, neither is
// refused: configurations that loaded before must go on loading, and work
// as they did.
func (c *Config) TrunkTLSWarnings() []string {
	// The first trunk to a server decides for it, as in the transport.
	var portless, ported []Trunk
	seen := map[trunkServer]bool{}
	for _, t := range c.Routing.Trunks {
		if !t.Enabled || !t.UsesTLS() || strings.TrimSpace(t.Address) == "" {
			continue
		}
		s := serverOf(t)
		if seen[s] {
			continue
		}
		seen[s] = true
		if s.port == 0 {
			portless = append(portless, t)
		} else {
			ported = append(ported, t)
		}
	}
	var warnings []string
	for _, a := range portless {
		as := serverOf(a)
		for _, b := range ported {
			bs := serverOf(b)
			if bs.host != as.host || checkOf(a, as) == checkOf(b, bs) {
				continue
			}
			warnings = append(warnings, fmt.Sprintf("trunks %[1]s and %[2]s reach TLS server %[3]s but check its certificate differently: "+
				"%[1]s gives no port, so its connections on port %[4]d, which %[2]s gives, are checked as %[2]s says; "+
				"give them the same tls_verify, tls_ca and tls_server_name", a.ID, b.ID, as.host, bs.port))
		}
	}
	for _, t := range c.Routing.Trunks {
		if w := plainTLS(t, c.Hosts); w != "" {
			warnings = append(warnings, w)
		}
	}
	return warnings
}

// What decides the transport a trunk is reached over (reachedOver).
const (
	byAddress = "address" // a transport parameter of its address
	bySetting = "setting" // its transport setting
	byHosts   = "hosts"   // the protocol of a hosts entry for its name
)

// reachedOver is the transport a trunk is reached over, in lower case, and
// what decides it. A transport parameter of the address comes first in the
// URI the S-CSCF reaches the trunk at, so it decides (RFC 3263 §4.1); else
// the trunk's transport setting does, which loading sets to udp when none
// is written (ApplyDefaults), and is "" before. A sips: scheme changes
// neither: the trunk is reached at its address written as a sip: URI.
// That URI names no transport when the setting is udp or "", and then the
// resolver reaches each address of a hosts entry for the trunk's name over
// the protocol its prefix gives (tls:, tcp:, udp:), or over the setting's
// when it has none. With tls: on every address the trunk is reached over
// TLS; otherwise the first address that has another prefix, or none, says
// what over.
func reachedOver(t Trunk, hosts []HostEntry) (transport, by string) {
	_, params, _ := strings.Cut(strings.TrimSpace(t.Address), ";")
	for _, p := range strings.Split(params, ";") {
		k, v, _ := strings.Cut(p, "=")
		if strings.EqualFold(strings.TrimSpace(k), "transport") {
			return strings.ToLower(strings.TrimSpace(v)), byAddress
		}
	}
	setting := strings.ToLower(strings.TrimSpace(t.Transport))
	if setting != "" && setting != "udp" {
		return setting, bySetting
	}
	host := serverOf(t).host
	if _, err := netip.ParseAddr(host); err == nil {
		return setting, bySetting // an address is not looked up
	}
	found := false
	for _, e := range hosts {
		// The resolver's key for a name (hostKey in internal/proxy).
		if strings.TrimSuffix(strings.ToLower(e.Host), ".") != host {
			continue
		}
		for _, a := range e.Addresses {
			proto, ok := hostsProtocol(a)
			switch {
			case !ok:
				continue // not an address: the resolver skips it
			case proto == "":
				return setting, bySetting
			case proto != "tls":
				return proto, byHosts
			}
			found = true
		}
	}
	if found {
		return "tls", byHosts
	}
	return setting, bySetting
}

// hostsProtocol is the protocol prefix of an address of a hosts entry, in
// lower case ("" for none), and whether the resolver takes it as an
// address at all (parseStatic in internal/proxy reads it the same way).
func hostsProtocol(s string) (string, bool) {
	s = strings.TrimSpace(s)
	proto := ""
	if p, rest, ok := strings.Cut(s, ":"); ok && (strings.EqualFold(p, "udp") || strings.EqualFold(p, "tcp") || strings.EqualFold(p, "tls")) {
		proto, s = strings.ToLower(p), rest
	}
	if _, err := netip.ParseAddrPort(s); err == nil {
		return proto, true
	}
	if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return proto, true
	}
	return "", false
}

// plainTLS is the warning for a trunk, enabled or not, that is taken for a
// TLS trunk (UsesTLS: by the TLS policy and validateTransport) but is not
// reached over TLS (reachedOver), or "". A sips: address with another
// transport setting is reached over that transport, a transport its
// address names over that one, and a name whose hosts entry gives a
// protocol over that one, whatever the scheme and the setting say. Such a
// trunk goes on being reached as before: one that works keeps working. An
// address that names transport=tls, or a hosts entry that gives tls: to
// every address, is reached over TLS, and a trunk whose transport is not
// set yet says nothing unless its hosts entry does.
func plainTLS(t Trunk, hosts []HostEntry) string {
	if !t.UsesTLS() || strings.TrimSpace(t.Address) == "" {
		return ""
	}
	over, by := reachedOver(t, hosts)
	switch {
	case over == "" || over == "tls":
		return ""
	case by == byAddress:
		return fmt.Sprintf("trunk %s is reached over %s, which its address names, not over TLS: "+
			"remove transport=%s from its address and set transport: tls if TLS is meant", t.ID, over, over)
	case by == byHosts:
		return fmt.Sprintf("trunk %s is reached over %s, which the hosts entry for %s gives, not over TLS: "+
			"give that entry's addresses the tls: prefix, or set transport: tls, if TLS is meant", t.ID, over, serverOf(t).host)
	default:
		return fmt.Sprintf("trunk %s is reached over %s, its transport setting, not over TLS: a sips: address alone does not make it TLS; "+
			"set transport: tls if TLS is meant", t.ID, over)
	}
}
