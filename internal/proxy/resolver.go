package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/enum"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// ErrUnresolvable is returned when a next hop has no address.
var ErrUnresolvable = errors.New("proxy: next hop does not resolve")

// HostEntry statically maps a host name to addresses, ahead of DNS. It is
// how lab and private deployments name their CSCFs and application servers.
type HostEntry struct {
	Host      string   `yaml:"host" json:"host"`
	Addresses []string `yaml:"addresses" json:"addresses"` // "10.0.0.5", "10.0.0.5:6060", "tcp:10.0.0.5:5060"
}

// Resolver turns SIP URIs into transport targets: static host table first,
// then DNS as RFC 3263 has it (NAPTR, SRV, A/AAAA), with a small TTL cache.
type Resolver struct {
	static atomic.Pointer[map[string][]staticAddr]
	pools  atomic.Pointer[PoolFunc]
	dns    *net.Resolver
	mu     sync.Mutex
	cache  map[string]cacheEntry
	TTL    time.Duration

	// The DNS lookups (tests replace them).
	lookupNAPTR func(ctx context.Context, domain string) ([]enum.Record, error)
	lookupSRV   func(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
	lookupIP    func(ctx context.Context, network, host string) ([]netip.Addr, error)

	downMu sync.Mutex
	down   map[transport.Target]time.Time
}

// PoolFunc resolves a pool name (a host served by several cluster nodes)
// to live targets, best first. ok is false when host is not a pool. key
// keeps one user's requests on one node (affinity).
type PoolFunc func(host string, port int, proto, key string) (targets []transport.Target, ok bool)

// SetPools installs the cluster's pool resolution (nil removes it).
func (r *Resolver) SetPools(f PoolFunc) {
	if f == nil {
		r.pools.Store(nil)
		return
	}
	r.pools.Store(&f)
}

// MarkDown notes that a target did not answer: for a while it is tried
// after the others of the same name (RFC 3263 §4.3).
func (r *Resolver) MarkDown(t transport.Target, d time.Duration) {
	r.downMu.Lock()
	if r.down == nil {
		r.down = map[transport.Target]time.Time{}
	}
	now := time.Now()
	r.down[t] = now.Add(d)
	if len(r.down) > 1024 {
		for k, until := range r.down {
			if now.After(until) {
				delete(r.down, k)
			}
		}
	}
	r.downMu.Unlock()
}

// orderUp moves targets marked down behind the others.
func (r *Resolver) orderUp(ts []transport.Target) []transport.Target {
	if len(ts) < 2 {
		return ts
	}
	r.downMu.Lock()
	defer r.downMu.Unlock()
	if len(r.down) == 0 {
		return ts
	}
	now := time.Now()
	up := make([]transport.Target, 0, len(ts))
	var downs []transport.Target
	for _, t := range ts {
		if until, ok := r.down[t]; ok && now.Before(until) {
			downs = append(downs, t)
		} else {
			up = append(up, t)
		}
	}
	return append(up, downs...)
}

type staticAddr struct {
	proto string
	addr  netip.Addr
	port  int
}

type cacheEntry struct {
	targets []transport.Target
	expires time.Time
}

// NewResolver creates a resolver.
func NewResolver() *Resolver {
	r := &Resolver{dns: net.DefaultResolver, cache: map[string]cacheEntry{}, TTL: 60 * time.Second}
	empty := map[string][]staticAddr{}
	r.static.Store(&empty)
	r.lookupNAPTR = (&enum.Resolver{}).Lookup // the system's DNS servers
	r.lookupSRV = r.dns.LookupSRV
	r.lookupIP = r.dns.LookupNetIP
	return r
}

// SetHosts replaces the static host table.
func (r *Resolver) SetHosts(entries []HostEntry) {
	m := map[string][]staticAddr{}
	for _, e := range entries {
		for _, a := range e.Addresses {
			sa, ok := parseStatic(a)
			if ok {
				k := hostKey(e.Host)
				m[k] = append(m[k], sa)
			}
		}
	}
	r.static.Store(&m)
	r.mu.Lock()
	r.cache = map[string]cacheEntry{}
	r.mu.Unlock()
}

// hostKey is how the static table knows a host name, and the pools one
// that is not a pool's as written: as DNS compares names, whatever their
// case (RFC 4343), and with one trailing dot, which only says that a name
// is fully qualified (RFC 1034 §3.1), taken off. DNS itself is asked for
// the name as written.
func hostKey(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

func parseStatic(s string) (staticAddr, bool) {
	var sa staticAddr
	s = strings.TrimSpace(s)
	if p, rest, ok := strings.Cut(s, ":"); ok && (strings.EqualFold(p, "udp") || strings.EqualFold(p, "tcp") || strings.EqualFold(p, "tls")) {
		sa.proto = strings.ToUpper(p)
		s = rest
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		sa.addr, sa.port = ap.Addr().Unmap(), int(ap.Port())
		return sa, true
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		sa.addr = a.Unmap()
		return sa, true
	}
	return sa, false
}

// Resolve returns ordered targets for a URI. defProto is used when the URI
// has no transport parameter (normally the protocol of the chosen listener
// family, "UDP" by default).
func (r *Resolver) Resolve(ctx context.Context, u *sip.URI, defProto string) ([]transport.Target, error) {
	return r.ResolveKey(ctx, u, defProto, "")
}

// ResolveKey is Resolve with an affinity key for pools.
func (r *Resolver) ResolveKey(ctx context.Context, u *sip.URI, defProto, key string) ([]transport.Target, error) {
	ts, err := r.resolve(ctx, u, defProto, key)
	if err != nil {
		return nil, err
	}
	return r.orderUp(ts), nil
}

func (r *Resolver) resolve(ctx context.Context, u *sip.URI, defProto, key string) ([]transport.Target, error) {
	proto := strings.ToUpper(u.Transport())
	if proto == "" {
		if u.Scheme == "sips" {
			proto = "TLS"
		} else if defProto != "" {
			proto = strings.ToUpper(defProto)
		} else {
			proto = "UDP"
		}
	}
	defPort := 5060
	if proto == "TLS" || proto == "WSS" {
		defPort = 5061
	}
	host := u.HostAddr()
	if ip, err := netip.ParseAddr(host); err == nil {
		port := u.Port
		if port == 0 {
			port = defPort
		}
		return []transport.Target{{Proto: proto, Addr: netip.AddrPortFrom(ip.Unmap(), uint16(port))}}, nil
	}
	if pf := r.pools.Load(); pf != nil {
		ts, ok := (*pf)(strings.ToLower(host), u.Port, proto, key)
		if k := hostKey(host); !ok && k != strings.ToLower(host) {
			// A pool's name written with the dot it is configured without.
			ts, ok = (*pf)(k, u.Port, proto, key)
		}
		if ok {
			if len(ts) == 0 {
				return nil, ErrUnresolvable
			}
			return ts, nil
		}
	}
	if st := (*r.static.Load())[hostKey(host)]; len(st) > 0 {
		var out []transport.Target
		for _, sa := range st {
			p, port := proto, u.Port
			if sa.proto != "" && u.Transport() == "" {
				p = sa.proto
			}
			if port == 0 {
				port = sa.port
			}
			if port == 0 {
				port = defPort
			}
			out = append(out, transport.Target{Proto: p, Addr: netip.AddrPortFrom(sa.addr, uint16(port)), ServerName: host})
		}
		return out, nil
	}
	ck := proto + "|" + strings.ToLower(host) + "|" + sip.Itoa(u.Port)
	r.mu.Lock()
	if e, ok := r.cache[ck]; ok && time.Now().Before(e.expires) {
		r.mu.Unlock()
		return e.targets, nil
	}
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var out []transport.Target
	if u.Port == 0 {
		if u.Transport() == "" {
			// RFC 3263 §4.1: no transport and no port, so NAPTR first.
			out = r.naptrTargets(ctx, host, proto)
		}
		if len(out) == 0 {
			svc, netw := "sip", strings.ToLower(proto)
			if proto == "TLS" {
				svc, netw = "sips", "tcp"
			}
			if _, srvs, err := r.lookupSRV(ctx, svc, netw, host); err == nil {
				out = r.srvTargets(ctx, srvs, proto)
			}
		}
	}
	if len(out) == 0 {
		ips, err := r.lookupIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, ErrUnresolvable
		}
		port := u.Port
		if port == 0 {
			port = defPort
		}
		for _, ip := range ips {
			out = append(out, transport.Target{Proto: proto, Addr: netip.AddrPortFrom(ip.Unmap(), uint16(port))})
		}
	}
	for i := range out {
		// A TLS server is known by the domain of the URI, whatever SRV
		// target serves it (RFC 5922 §4).
		out[i].ServerName = host
	}
	r.mu.Lock()
	r.cache[ck] = cacheEntry{targets: out, expires: time.Now().Add(r.TTL)}
	r.mu.Unlock()
	return out, nil
}

// naptrServices are the RFC 3263 §4.1 NAPTR services of each transport.
var naptrServices = map[string]string{"UDP": "SIP+D2U", "TCP": "SIP+D2T", "TLS": "SIPS+D2T", "SCTP": "SIP+D2S"}

// naptrTargets follows the domain's NAPTR records (RFC 3263 §4.1) to the
// SRV records of the transport this hop uses (the node's local policy:
// records of other transports are discarded, as for transports a client
// does not support), lowest order and preference first. None when the
// domain has no usable record: the caller then asks for the transport's
// SRV record directly (RFC 3263 §4.1, last paragraph). The NAPTR query has
// part of the time only, so that SRV and A/AAAA keep the rest.
func (r *Resolver) naptrTargets(ctx context.Context, host, proto string) []transport.Target {
	want := naptrServices[proto]
	if r.lookupNAPTR == nil || want == "" {
		return nil
	}
	nctx, cancel := context.WithTimeout(ctx, 700*time.Millisecond)
	recs, err := r.lookupNAPTR(nctx, host)
	cancel()
	if err != nil || len(recs) == 0 {
		return nil
	}
	sort.SliceStable(recs, func(i, j int) bool {
		if recs[i].Order != recs[j].Order {
			return recs[i].Order < recs[j].Order
		}
		return recs[i].Preference < recs[j].Preference
	})
	for _, rec := range recs {
		if !strings.EqualFold(rec.Service, want) || !strings.EqualFold(rec.Flags, "s") || rec.Replacement == "" {
			continue
		}
		if _, srvs, err := r.lookupSRV(ctx, "", "", rec.Replacement); err == nil {
			if out := r.srvTargets(ctx, srvs, proto); len(out) > 0 {
				return out
			}
		}
	}
	return nil
}

// srvTargets resolves SRV records to targets in the order given: the Go
// resolver sorts by priority and orders each priority by weighted random
// selection (RFC 2782), which is what spreads load across servers of
// equal priority. A target "." means no service (RFC 2782).
func (r *Resolver) srvTargets(ctx context.Context, srvs []*net.SRV, proto string) []transport.Target {
	var out []transport.Target
	for _, s := range srvs {
		name := strings.TrimSuffix(s.Target, ".")
		if name == "" {
			continue
		}
		ips, err := r.lookupIP(ctx, "ip", name)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			out = append(out, transport.Target{Proto: proto, Addr: netip.AddrPortFrom(ip.Unmap(), s.Port)})
		}
	}
	return out
}
