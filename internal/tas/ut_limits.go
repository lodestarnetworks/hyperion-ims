package tas

import (
	"crypto/rand"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// A bootstrapping request costs an authentication vector from the HSS (a
// Cx MAR, and the HSS also serves LTE attach) before the client has proved
// anything. TS 33.220 leaves protecting the HSS from such requests to the
// BSF, so the BSF here gives a client the challenge it already has for an
// IMPI, and bounds the vectors it asks for: at once, in all, from one
// address and for one IMPI.
const (
	bsfReuse       = time.Minute // a pending challenge is given again to its IMPI
	bsfMaxInflight = 8           // MARs at once
	bsfGlobalRate  = 20.0        // MARs per second, all clients together
	bsfGlobalBurst = 40.0
	bsfSourceRate  = 1.0 // MARs per second from one address (IPv6: its /64)
	bsfSourceBurst = 10.0
	bsfIMPIRate    = 0.1 // MARs per second for one IMPI
	bsfIMPIBurst   = 3.0
	bsfMaxTracked  = 8192 // addresses and IMPIs followed at once
)

type bucket struct {
	tokens float64
	last   time.Time
}

func (b *bucket) refill(now time.Time, rate, burst float64) {
	if b.last.IsZero() {
		b.tokens = burst
	} else {
		b.tokens = min(burst, b.tokens+now.Sub(b.last).Seconds()*rate)
	}
	b.last = now
}

type bsfLimits struct {
	mu       sync.Mutex
	global   bucket
	sources  map[string]*bucket
	impis    map[string]*bucket
	inflight int
}

// tracked returns key's bucket, nil when too many are followed already
// (then only the overall bounds apply).
func tracked(m *map[string]*bucket, key string) *bucket {
	if *m == nil {
		*m = map[string]*bucket{}
	}
	if b := (*m)[key]; b != nil {
		return b
	}
	if len(*m) >= bsfMaxTracked {
		return nil
	}
	b := &bucket{}
	(*m)[key] = b
	return b
}

// admit reports whether a vector may be asked for now, for impi on behalf
// of the client at source ("" when a trusted proxy did not say which
// client it was: then only the overall and per-IMPI bounds apply); done
// must be called when the answer is in.
func (l *bsfLimits) admit(source, impi string, now time.Time) (done func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.inflight >= bsfMaxInflight {
		return nil, false
	}
	type limit struct {
		b           *bucket
		rate, burst float64
	}
	limits := []limit{{&l.global, bsfGlobalRate, bsfGlobalBurst}}
	if source != "" {
		if b := tracked(&l.sources, source); b != nil {
			limits = append(limits, limit{b, bsfSourceRate, bsfSourceBurst})
		}
	}
	if b := tracked(&l.impis, impi); b != nil {
		limits = append(limits, limit{b, bsfIMPIRate, bsfIMPIBurst})
	}
	for _, x := range limits {
		x.b.refill(now, x.rate, x.burst)
		if x.b.tokens < 1 {
			return nil, false
		}
	}
	for _, x := range limits {
		x.b.tokens--
	}
	l.inflight++
	return func() {
		l.mu.Lock()
		l.inflight--
		l.mu.Unlock()
	}, true
}

// sweep forgets the clients and IMPIs whose allowance is whole again.
func (l *bsfLimits) sweep(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, x := range []struct {
		m    map[string]*bucket
		full time.Duration
	}{{l.sources, time.Duration(bsfSourceBurst / bsfSourceRate * float64(time.Second))},
		{l.impis, time.Duration(bsfIMPIBurst / bsfIMPIRate * float64(time.Second))}} {
		for k, b := range x.m {
			if now.Sub(b.last) > x.full {
				delete(x.m, k)
			}
		}
	}
}

// loopbackProxies are the trusted proxies when tas.ut.trusted_proxies is
// empty: a web server on this host in front of a loopback listener.
var loopbackProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}

// maxForwardedHops bounds the X-Forwarded-For entries read for a request.
const maxForwardedHops = 16

// utTrustedProxies are the reverse proxies whose X-Forwarded-For names the
// client (tas.ut.trusted_proxies).
func (t *TAS) utTrustedProxies() []netip.Prefix {
	list := t.Cfg().TAS.Ut.TrustedProxies
	if len(list) == 0 {
		return loopbackProxies
	}
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		if p, err := config.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// clientSource is the client a request is limited as (bsfSourceRate),
// IPv6 addresses by their /64 (one subscriber's prefix): the address the
// request comes from or, when that is a trusted reverse proxy, the client
// the proxy gives in X-Forwarded-For. It is "" when a trusted proxy does
// not say. The field counts from trusted proxies only: anyone else could
// name a new client with every request.
func clientSource(r *http.Request, trusted []netip.Prefix) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	ip := ap.Addr().Unmap().WithZone("")
	if within(ip, trusted) {
		var ok bool
		if ip, ok = forwardedClient(r.Header.Values("X-Forwarded-For"), trusted); !ok {
			return ""
		}
	}
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.String()
	}
	return ip.String()
}

// forwardedClient reads X-Forwarded-For as trusted proxies leave it. Each
// proxy appends the address it took the request from (or, when it does not
// trust the client's own field, replaces the field with it), so the client
// is the rightmost entry that is not a trusted proxy, and the entries left
// of it are whatever the client wrote. Several fields form one list in
// order (RFC 9110 §5.3). Forwarded (RFC 7239) is not read: a proxy that
// sets X-Forwarded-For usually passes a client's own Forwarded field on
// unchanged, so the client could name itself there.
func forwardedClient(fields []string, trusted []netip.Prefix) (netip.Addr, bool) {
	var last netip.Addr
	hops := 0
	for i := len(fields) - 1; i >= 0; i-- {
		rest := fields[i]
		for {
			hops++
			j := strings.LastIndexByte(rest, ',')
			ip, ok := forwardedAddr(strings.TrimSpace(rest[j+1:]))
			if !ok || hops > maxForwardedHops {
				return netip.Addr{}, false
			}
			if !within(ip, trusted) {
				return ip, true
			}
			last = ip
			if j < 0 {
				break
			}
			rest = rest[:j]
		}
	}
	// Every entry is a trusted proxy: the request started at one of them.
	return last, last.IsValid()
}

// forwardedAddr reads one X-Forwarded-For entry: an address, which some
// proxies write with its port ("192.0.2.1:4711", "[2001:db8::1]:4711").
func forwardedAddr(s string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
	if err != nil {
		ap, perr := netip.ParseAddrPort(s)
		if perr != nil {
			return netip.Addr{}, false
		}
		ip = ap.Addr()
	}
	return ip.Unmap().WithZone(""), true
}

func within(ip netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}
