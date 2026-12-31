package app

import (
	"net"
	"net/netip"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/guard"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// applyGuard installs (or updates, or removes) the SIP flood guard, and
// sets the core addresses (applyCore), which change with it.
func (a *App) applyGuard(cfg *config.Config) {
	a.applyCore(cfg)
	numbers := append([]string(nil), cfg.Emergency.Numbers...)
	numbers = append(numbers, cfg.PCSCF.Emergency.Numbers...)
	if cfg.Emergency.Dial != "" {
		numbers = append(numbers, cfg.Emergency.Dial)
	}
	// The senders the guard never limits carry many users' requests each,
	// so they have no share of the transaction budgets either.
	trusted := a.trustedSources(cfg)
	ad := cfg.Admission
	limits := txn.Limits{Handlers: ad.Handlers, Server: ad.Server, Client: ad.Client, EmergencyNumbers: numbers, Callback: a.Env.EmergencyCallback,
		RetryAfterMaxSeconds: ad.RetryAfterMaxSeconds,
		PerSourceHandlers:    ad.PerSourceHandlers, PerSourceServer: ad.PerSourceServer, IPv6Prefix: cfg.SIPGuard.IPv6Prefix, Exempt: trusted}
	if ad.ProtectEdgeSessions && a.P != nil {
		limits.EdgeReserve = a.P.EdgeReserve
	}
	a.TL.SetLimits(limits)
	if ad.PerSourceHandlers < 0 || ad.PerSourceServer < 0 {
		a.Log.Warn("admission.per_source_handlers or per_source_server_transactions is -1: one sender can take every slot of that budget")
	}
	a.applyOverload(cfg)
	g := cfg.SIPGuard
	if !config.On(g.Enabled) {
		a.Engine.Guard.Store(nil)
		return
	}
	gc := guard.Config{Rate: g.Rate, Burst: g.Burst, Ban: g.Ban.Duration, BlockAgents: append([]string(nil), g.BlockAgents...),
		Strikes: max(g.Strikes, 0), StrikeWindow: g.StrikeWindow.Duration, MaxBan: g.MaxBan.Duration, IPv6Prefix: g.IPv6Prefix, Trusted: trusted}
	if g.IPv6Prefix == 128 {
		a.Log.Warn("sip_guard.ipv6_prefix is 128: every IPv6 address is limited apart, so a host with a /64 can send past the limit and its ban")
	}
	if cur := a.Engine.Guard.Load(); cur != nil {
		cur.Set(gc)
		return
	}
	gd := guard.New(gc)
	drops := a.Env.M.Reg.Vec("ims_sip_guard_drops_total", "Requests the flood guard dropped, by reason (rate, banned, scanner)", "reason")
	bans := a.Env.M.Reg.Vec("ims_sip_guard_bans_total", "Addresses banned by the guard, by reason (rate, scanner, challenge, password)", "reason")
	quiet := a.Env.M.Reg.Vec("ims_sip_guard_bans_unannounced_total", "Bans neither logged, nor sent to the other nodes of a cluster, because too many came at once", "reason")
	a.Env.M.Reg.Gauge("ims_sip_guard_banned", "Senders (IPv4 addresses, IPv6 prefixes) banned now", func() float64 {
		if g := a.Engine.Guard.Load(); g != nil {
			return float64(g.NumBanned())
		}
		return 0
	})
	a.Env.M.Reg.Gauge("ims_sip_guard_sources", "Senders the flood guard remembers (IPv4 addresses and IPv6 prefixes)", func() float64 {
		if g := a.Engine.Guard.Load(); g != nil {
			return float64(g.Sources())
		}
		return 0
	})
	gd.OnDrop = func(reason string) { drops.With(reason).Inc() }
	gd.OnQuietBan = func(reason string) {
		bans.With(reason).Inc()
		quiet.With(reason).Inc()
	}
	gd.OnBan = func(ip netip.Addr, until time.Time, reason string) {
		bans.With(reason).Inc()
		who := ip.String()
		if p := gd.Sender(ip); p.Bits() < ip.BitLen() {
			who = p.String() // an IPv6 sender is banned with its whole prefix
		}
		a.Env.Emit("security.ban", "system", who, "SIP from "+who+" ignored until "+until.UTC().Format("15:04:05")+" ("+reason+")",
			map[string]any{"reason": reason})
		a.Log.Warn("SIP source banned", "address", who, "reason", reason, "until", until)
		a.clusterBanned(ip, until, reason)
	}
	a.Engine.Guard.Store(gd)
}

// trustedSources lists the senders the flood guard never limits:
// sip_guard.trusted, this node's own addresses (functions talk to each
// other through them), the other nodes of the cluster, and carriers.
func (a *App) trustedSources(cfg *config.Config) []netip.Prefix {
	var out []netip.Prefix
	add := func(s string) {
		if p, err := config.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	g := cfg.SIPGuard
	for _, s := range g.Trusted {
		add(s)
	}
	// This node's own addresses (functions talk to each other through
	// them), and carriers.
	for _, l := range cfg.Listeners {
		if ap, err := netip.ParseAddrPort(l.Address); err == nil && !ap.Addr().IsUnspecified() {
			add(ap.Addr().String())
		}
		if ip, err := netip.ParseAddr(l.Advertise); err == nil {
			add(ip.String())
		}
	}
	if ifs, err := net.InterfaceAddrs(); err == nil && anyUnspecified(cfg) {
		for _, x := range ifs {
			if n, ok := x.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					add(ip.Unmap().String())
				}
			}
		}
	}
	// Other nodes of the cluster.
	for _, ip := range a.knownClusterAddrs(cfg) {
		add(ip.String())
	}
	for _, p := range cfg.Cluster.Peers {
		if host, _, err := net.SplitHostPort(p); err == nil {
			add(host)
		}
	}
	for _, t := range cfg.Routing.Trunks {
		for _, s := range t.InboundIPs {
			if ap, err := netip.ParseAddrPort(s); err == nil {
				s = ap.Addr().String()
			}
			add(s)
		}
		if host, _, err := net.SplitHostPort(t.Address); err == nil {
			add(host)
		}
	}
	return out
}

func anyUnspecified(cfg *config.Config) bool {
	for _, l := range cfg.Listeners {
		if ap, err := netip.ParseAddrPort(l.Address); err == nil && ap.Addr().IsUnspecified() {
			return true
		}
	}
	return false
}

// applyOverload sets up overload control between servers (RFC 7339).
func (a *App) applyOverload(cfg *config.Config) {
	if !cfg.Overload.Control {
		a.Engine.Overload.Store(nil)
		return
	}
	a.ovOnce.Do(func() {
		stat := func(which int) func() float64 {
			return func() float64 {
				o := a.Engine.Overload.Load()
				if o == nil {
					return 0
				}
				shed, asked := o.Stats()
				return float64([]uint64{shed, asked}[which])
			}
		}
		a.Env.M.Reg.Gauge("ims_sip_overload_shed", "Requests held back since the last change of settings because their next hop asked for less (RFC 7339)", stat(0))
		a.Env.M.Reg.Gauge("ims_sip_overload_asked", "Responses in which this node asked a sender for less", stat(1))
	})
	if cur := a.Engine.Overload.Load(); cur != nil && cur.MaxActive == int64(cfg.Overload.MaxActive) && cur.Validity == cfg.Overload.Validity.Duration {
		return // what the next hops asked stays known
	}
	a.Engine.Overload.Store(&proxy.Overload{
		MaxActive: int64(cfg.Overload.MaxActive),
		Validity:  cfg.Overload.Validity.Duration,
		Active: func() int64 {
			var n int64
			for _, node := range a.Engine.Nodes() {
				n += node.Active.Load()
			}
			return n
		},
		Peer: func(ip netip.Addr) bool {
			g := a.Engine.Guard.Load()
			return g != nil && g.Trusted(ip)
		},
	})
}
