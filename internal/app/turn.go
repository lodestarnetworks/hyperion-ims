package app

import (
	"crypto/tls"
	"fmt"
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
	if t.Enabled {
		sig = fmt.Sprintf("%+v", t)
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
	// The media relay's and the application server's addresses may be
	// private: TURN clients reach them.
	var allowed []netip.Prefix
	add := func(s string) {
		if a, err := netip.ParseAddr(s); err == nil {
			allowed = append(allowed, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	add(cfg.Media.Builtin.Address)
	add(cfg.Media.Builtin.Advertise)
	for _, f := range cfg.Media.Builtin.Interfaces {
		add(f.Address)
		add(f.Advertise)
	}
	add(cfg.TAS.Media.Address)
	add(cfg.TAS.Media.Advertise)
	for _, p := range t.AllowedPeers {
		if pf, err := netip.ParsePrefix(strings.TrimSpace(p)); err == nil {
			allowed = append(allowed, pf)
		}
	}
	tc := turn.Config{Listen: t.Listen, Relay: relay, Advertise: adv, PortMin: t.PortMin, PortMax: t.PortMax, Realm: t.Realm,
		Secret: secret, Users: users, AllowedPeers: allowed, MaxAllocations: t.MaxAllocations, MaxPerUser: t.MaxPerUser,
		MaxLifetime: t.MaxLifetime.Duration, Log: a.Log}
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
