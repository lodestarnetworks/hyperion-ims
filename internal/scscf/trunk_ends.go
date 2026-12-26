package scscf

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// Where a trunk's address leads. A carrier whose trunk names its address
// by a name is the carrier at every address the name resolves to, not
// only by that name: a request a party sends by DNS to one of them, or to
// another name for one, would reach the carrier from this network's
// address as a call through the routing rules does, but without their
// barring and charging. The engine's resolver gives these addresses, as it
// gives them to routing. They are looked up away from the requests, which
// only read what the last lookups gave and never wait for one: when the
// S-CSCF starts and whenever its configuration changes, then once a minute
// (the resolver's own cache time), the names of all the trunks configured
// at once. A failed lookup keeps the addresses known; with none known, as
// until the first lookups end, the name alone is the carrier's.

// trunkEndsTTL is how often the trunks' names are looked up again, the
// resolver's own cache time.
const trunkEndsTTL = time.Minute

// trunkEndsLookups is how many trunks' names are looked up at once, and
// trunkEndsLimit how long a round of lookups may take: the resolver gives
// up on a name after its own time limit (two seconds).
const (
	trunkEndsLookups = 8
	trunkEndsLimit   = 10 * time.Second
)

// trunkEnds keeps the targets of the trunks whose address is a name, by
// the URI and transport routing resolves (trunkDest).
type trunkEnds struct {
	known atomic.Pointer[map[string][]transport.Target]
	once  sync.Once
	kick  chan struct{}
}

// kicks is where reload asks for the lookups.
func (te *trunkEnds) kicks() chan struct{} {
	te.once.Do(func() { te.kick = make(chan struct{}, 1) })
	return te.kick
}

// reload asks for the trunks' names to be looked up again now, without
// waiting for the lookups.
func (te *trunkEnds) reload() {
	select {
	case te.kicks() <- struct{}{}:
	default:
	}
}

// get is what the last lookups gave for a trunk's address (trunkEndsKey).
func (te *trunkEnds) get(key string) []transport.Target {
	if m := te.known.Load(); m != nil {
		return (*m)[key]
	}
	return nil
}

// trunkEndsKey is a trunk's address as trunkEnds keeps it.
func trunkEndsKey(u sip.URI, proto string) string { return u.String() + "|" + proto }

// trunkDest is the URI and default transport that routing resolves a
// trunk's address with (trunkHop).
func trunkDest(t config.Trunk) (sip.URI, string, bool) {
	u, err := sip.ParseURI(trunkURI(t, ""))
	if err != nil || u.Host == "" {
		return sip.URI{}, "", false
	}
	proto := strings.ToUpper(t.Transport)
	if proto == "" {
		proto = "UDP"
	}
	return u, proto, true
}

// trunkEndpoints are the targets routing sends a trunk's requests to: its
// address as the engine's resolver resolves it, the addresses of a name as
// last looked up (trunkEnds).
func (s *SCSCF) trunkEndpoints(ctx context.Context, t config.Trunk) []transport.Target {
	u, proto, ok := trunkDest(t)
	if !ok {
		return nil
	}
	if _, isIP := u.IP(); isIP {
		ts, _ := s.Node.E.Res.ResolveKey(ctx, &u, proto, "")
		return ts
	}
	return s.trunkEnds.get(trunkEndsKey(u, proto))
}

// refreshTrunkEnds looks up the names of the trunks configured, a few at
// once, and keeps what they give for the requests to read: the trunks
// configured now only, a name that fails or gives nothing keeping the
// addresses it had. A panic in one lookup loses only that one, and the
// round ends only once it has been recovered, counted and logged.
func (s *SCSCF) refreshTrunkEnds(ctx context.Context) {
	type dest struct {
		u     sip.URI
		proto string
	}
	dests := map[string]dest{}
	for _, t := range s.Cfg().Routing.Trunks {
		u, proto, ok := trunkDest(t)
		if _, isIP := u.IP(); ok && !isIP {
			dests[trunkEndsKey(u, proto)] = dest{u, proto}
		}
	}
	old := s.trunkEnds.known.Load()
	next := make(map[string][]transport.Target, len(dests))
	if old != nil {
		for key := range dests {
			if ts, ok := (*old)[key]; ok {
				next[key] = ts
			}
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, trunkEndsLookups)
	for key, d := range dests {
		slots <- struct{}{}
		wg.Add(1)
		// The lookup runs under safe.Run, which recovers a panic in it and
		// counts it before returning: the lookup is done (wg.Done) only
		// after that, so that once the round has ended every panic in it
		// has been counted.
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			safe.Run(s.Log, "trunk name lookup", func() {
				ts, err := s.Node.E.Res.ResolveKey(ctx, &d.u, d.proto, "")
				if err != nil || len(ts) == 0 {
					return
				}
				mu.Lock()
				defer mu.Unlock()
				next[key] = ts
			})
		}()
	}
	wg.Wait()
	s.trunkEnds.known.Store(&next)
}

// watchTrunkEnds looks up the trunks' names now, then once a minute and
// whenever the configuration changes (reload), until stop is closed. A
// panic in a round of lookups is contained, and the next round runs.
func (s *SCSCF) watchTrunkEnds(stop <-chan struct{}) {
	tick := time.NewTicker(trunkEndsTTL)
	defer tick.Stop()
	kick := s.trunkEnds.kicks()
	for {
		select {
		case <-kick: // this round looks them up
		default:
		}
		safe.Run(s.Log, "trunk name lookups", func() {
			ctx, cancel := context.WithTimeout(context.Background(), trunkEndsLimit)
			defer cancel()
			s.refreshTrunkEnds(ctx)
		})
		select {
		case <-stop:
			return
		case <-tick.C:
		case <-kick:
		}
		// A minute or a reload that came as the S-CSCF stopped starts no
		// round of lookups after it has.
		select {
		case <-stop:
			return
		default:
		}
	}
}

// trunkHas reports whether an address is trunk t's (trunkHasAddr), every
// address its name resolves to (trunkEndpoints) counted as its own
// address: every port of it, or, when an ip:port entry of its inbound_ips
// names that address (the host is shared), the port the name resolves
// with. An IPv6 address that NAT64 or 6to4 takes to an IPv4 address is
// that IPv4 address (reached: RFC 6052 §2.2, RFC 3056 §2), as the IPv4
// address of an IPv6 form a carrier is written in is the carrier's.
func (s *SCSCF) trunkHas(ctx context.Context, t config.Trunk, ap netip.AddrPort) bool {
	if trunkHasAddr(t, ap) {
		return true
	}
	if trunkName(t) == "" {
		return false
	}
	a := reached(ap.Addr())
	for _, e := range s.trunkEndpoints(ctx, t) {
		if reached(e.Addr.Addr()) == a && (e.Addr.Port() == ap.Port() || !sharedHost(t, a)) {
			return true
		}
	}
	return false
}

// sharedHost reports whether an ip:port entry of a trunk's inbound_ips
// names this address (as reached), which is then a host the trunk shares.
func sharedHost(t config.Trunk, a netip.Addr) bool {
	for _, c := range t.InboundIPs {
		if p, err := netip.ParseAddrPort(c); err == nil && reached(p.Addr()) == a {
			return true
		}
	}
	return false
}
