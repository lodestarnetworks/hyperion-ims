package app

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/turn"
)

// reconcileTURN starts, restarts or stops the TURN server.
func (a *App) reconcileTURN(cfg *config.Config) {
	t := cfg.TURN
	sig := ""
	var ranges []turn.PeerRange
	var denied []netip.Prefix
	var own []netip.Addr
	if t.Enabled {
		ranges, denied, own = turnPeers(cfg)
		sig = fmt.Sprintf("%+v %v %v %v", t, ranges, denied, own)
	}
	if sig == a.turnCfg {
		return
	}
	a.turnCfg = sig
	if old := a.TURN.Swap(nil); old != nil {
		old.Close()
	}
	if !t.Enabled {
		return
	}
	secret, err := TURNSecret(cfg)
	if err != nil {
		a.Log.Error("TURN not started", "err", err)
		return
	}
	relay, _ := netip.ParseAddr(t.Relay)
	adv, _ := netip.ParseAddr(t.Advertise)
	users := map[string]string{}
	for _, u := range t.Users {
		users[u.Username] = u.Password
	}
	var allowed []netip.Prefix
	for _, p := range t.AllowedPeers {
		if pf, err := netip.ParsePrefix(strings.TrimSpace(p)); err == nil {
			allowed = append(allowed, pf)
		}
	}
	tc := turn.Config{Listen: t.Listen, Relay: relay, Advertise: adv, PortMin: t.PortMin, PortMax: t.PortMax, Realm: t.Realm,
		Secret: secret, Users: users, AllowedPeers: allowed, MaxAllocations: t.MaxAllocations, MaxPerUser: t.MaxPerUser,
		MaxLifetime: t.MaxLifetime.Duration, Log: a.Log, PeerRanges: ranges, DeniedPeers: denied, Own: own}
	if t.TLSListen != "" {
		cert, err := tls.LoadX509KeyPair(t.TLSCert, t.TLSKey)
		if err != nil {
			a.Log.Error("TURN TLS not started", "err", err)
		} else {
			tc.TLSListen = t.TLSListen
			tc.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		}
	}
	s, err := turn.New(tc)
	if err != nil {
		a.Log.Error("TURN not started", "err", err)
		a.Env.Emit("turn.start", "turn", t.Listen, "TURN server not started: "+err.Error(), nil)
		return
	}
	a.TURN.Store(s)
	a.Log.Info("TURN server started", "listen", t.Listen, "tls", tc.TLSListen, "relay", t.Relay)
}

// TURNSecret reads the TURN shared secret ("" when none).
func TURNSecret(cfg *config.Config) (string, error) {
	if cfg.TURN.SecretFile != "" {
		b, err := os.ReadFile(cfg.TURN.SecretFile)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	return cfg.TURN.Secret, nil
}

// turnPeers says what TURN clients may relay to besides public addresses:
// the media relay's and the application server's media ports, which may
// be on private addresses. This node's other services (its listeners),
// the networks media never goes to (media.policy.deny) and the trunks'
// carriers, which trust this node's address, are out of reach.
func turnPeers(cfg *config.Config) (ranges []turn.PeerRange, denied []netip.Prefix, own []netip.Addr) {
	add := func(lo, hi int, addrs ...string) {
		for _, s := range addrs {
			if addr, err := netip.ParseAddr(s); err == nil && lo > 0 && hi >= lo {
				addr = addr.Unmap()
				ranges = append(ranges, turn.PeerRange{Prefix: netip.PrefixFrom(addr, addr.BitLen()), Min: lo, Max: hi})
			}
		}
	}
	b := cfg.Media.Builtin
	add(b.PortMin, b.PortMax, b.Address, b.Advertise)
	for _, f := range b.Interfaces {
		lo, hi := f.PortMin, f.PortMax
		if lo == 0 || hi == 0 {
			lo, hi = b.PortMin, b.PortMax
		}
		add(lo, hi, f.Address, f.Advertise)
	}
	add(cfg.TAS.Media.PortMin, cfg.TAS.Media.PortMax, cfg.TAS.Media.Address, cfg.TAS.Media.Advertise)
	for _, s := range cfg.Media.Policy.Local {
		if addr, lo, hi, err := config.ParseMediaRange(s); err == nil && !addr.IsUnspecified() {
			ranges = append(ranges, turn.PeerRange{Prefix: netip.PrefixFrom(addr, addr.BitLen()), Min: lo, Max: hi})
		}
	}
	host := func(s string) string {
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		}
		return strings.Trim(strings.TrimSpace(s), "[]")
	}
	for _, s := range []string{cfg.TURN.Listen, cfg.TURN.TLSListen} {
		if addr, err := netip.ParseAddr(host(s)); err == nil && !addr.IsUnspecified() {
			own = append(own, addr.Unmap())
		}
	}
	for _, l := range cfg.Listeners {
		for _, s := range []string{l.Address, l.Advertise} {
			if addr, err := netip.ParseAddr(host(s)); err == nil && !addr.IsUnspecified() {
				own = append(own, addr.Unmap())
			}
		}
	}
	deny := func(s string) {
		if pf, err := config.ParsePrefix(s); err == nil && pf.Bits() > 0 {
			denied = append(denied, pf)
		}
	}
	for _, s := range cfg.Media.Policy.Deny {
		deny(s)
	}
	// Trunks given by name are not resolved here.
	for _, tr := range cfg.Routing.Trunks {
		for _, s := range tr.InboundIPs {
			deny(host(s))
		}
		addr := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(tr.Address), "sips:"), "sip:")
		if i := strings.IndexAny(addr, ";?"); i >= 0 {
			addr = addr[:i]
		}
		if _, after, ok := strings.Cut(addr, "@"); ok {
			addr = after
		}
		deny(host(addr))
	}
	return ranges, denied, own
}
