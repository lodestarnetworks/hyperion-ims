package accounts

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// A Digest answer counts once. Nonces are made here, bound to the address
// they were sent to and good for nonceLifetime; each request answered
// with one must carry a new nonce count (RFC 2617 §3.2.2), or, from a
// phone that does not use qop (RFC 2069), it is good for one request. A
// captured Authorization header therefore cannot be sent again, from
// anywhere, and an answer computed for one Request-URI is not taken for
// another (sameTarget).

// nonceLifetime is how long a nonce is taken. A phone that keeps using an
// older one is challenged again with stale=true and answers at once. It is
// longer than the registration refreshes of typical deployments (a few
// minutes at most), so a phone that answers each refresh and each call
// with the nonce of its last challenge is not challenged again every time.
// A longer life lets no answer count twice: the nonce table takes each
// count once, for as long as the nonce lives.
const nonceLifetime = 5 * time.Minute

// maxNonces bounds the nonces remembered: only correctly answered ones
// are, so it is reached by load, never by a sender without a password.
const maxNonces = 1 << 16

// nonce makes a nonce for a challenge to src: when it was made, random
// bytes (each challenge has its own nonce), a tag proving this node made
// it, and a tag binding it to the address.
func (a *Accounts) nonce(src netip.Addr) string {
	b := make([]byte, 16, 32)
	binary.BigEndian.PutUint64(b, uint64(time.Now().Unix()))
	_, _ = rand.Read(b[8:16])
	b = append(b, a.nonceTag(b[:16], netip.Addr{})...)
	b = append(b, a.nonceTag(b[:16], src)...)
	return base64.RawURLEncoding.EncodeToString(b)
}

// nonceTag is the HMAC of a nonce's time and random bytes, and of the
// address when one is given.
func (a *Accounts) nonceTag(head []byte, src netip.Addr) []byte {
	m := hmac.New(sha256.New, a.secret[:])
	m.Write(head)
	if src.IsValid() {
		ip := src.Unmap().As16()
		m.Write([]byte{'@'})
		m.Write(ip[:])
	}
	return m.Sum(nil)[:8]
}

// checkNonce tells whether n is a nonce made here, when, and whether it
// was made for src.
func (a *Accounts) checkNonce(n string, src netip.Addr) (issued time.Time, sameSource, ours bool) {
	b, err := base64.RawURLEncoding.DecodeString(n)
	if err != nil || len(b) != 32 || !hmac.Equal(a.nonceTag(b[:16], netip.Addr{}), b[16:24]) {
		return time.Time{}, false, false
	}
	issued = time.Unix(int64(binary.BigEndian.Uint64(b[:8])), 0)
	return issued, src.IsValid() && hmac.Equal(a.nonceTag(b[:16], src), b[24:]), true
}

// nonceUse is what is known of a nonce that answered a request correctly.
type nonceUse struct {
	expires time.Time
	high    uint32 // highest nonce count taken
	seen    uint64 // counts taken, bit i for high-i
	once    bool   // answered without qop: used up
}

// nonceTable remembers the nonces in use.
type nonceTable struct {
	mu        sync.Mutex
	m         map[string]*nonceUse
	nextSweep time.Time
}

// accept records a correct answer with nonce, with nonce count nc when
// counted (qop present), and reports whether it is new. Counts may arrive
// out of order within a window of 64, as concurrent requests do.
func (t *nonceTable) accept(nonce string, expires time.Time, counted bool, nc uint32, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[string]*nonceUse{}
	}
	n := t.m[nonce]
	if n == nil {
		t.makeRoom(now)
		n = &nonceUse{expires: expires}
		t.m[nonce] = n
	}
	if n.once {
		return false
	}
	if !counted {
		if n.high != 0 {
			return false
		}
		n.once = true
		return true
	}
	if nc > n.high {
		n.seen <<= nc - n.high
		n.high = nc
	}
	delta := n.high - nc
	if delta >= 64 || n.seen&(uint64(1)<<delta) != 0 {
		return false
	}
	n.seen |= uint64(1) << delta
	return true
}

// makeRoom drops expired nonces now and then, and some live ones when the
// table is full.
func (t *nonceTable) makeRoom(now time.Time) {
	if len(t.m) < maxNonces && now.Before(t.nextSweep) {
		return
	}
	t.nextSweep = now.Add(nonceLifetime / 4)
	for k, n := range t.m {
		if now.After(n.expires) {
			delete(t.m, k)
		}
	}
	for k := range t.m {
		if len(t.m) < maxNonces*7/8 {
			break
		}
		delete(t.m, k)
	}
}

// nonceCount parses a nonce count: eight hex digits, not zero.
func nonceCount(s string) (uint32, bool) {
	if len(s) != 8 {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 16, 32)
	return uint32(n), err == nil && n > 0
}

// sameTarget reports whether the uri a phone computed its answer for is
// the request's Request-URI. RFC 2617 §3.2.2.5 asks the server to check
// it; without the check an answer captured from one request would
// authenticate another one, such as a call to a different number. The
// addresses are compared as URIs (RFC 3261 §19.1.4), not as text: phones
// differ in escaping and in the parameters they repeat, which do not
// change where a request goes. The user must be the same. So must the
// host, unless both name this node (local): its domain and its addresses
// are one target, and a phone, or an ALG on its way, may write one in the
// Request-URI and another in the uri.
func sameTarget(digestURI, requestURI string, local func(*sip.URI) bool) bool {
	if digestURI == requestURI {
		return true
	}
	d, err1 := sip.ParseURI(digestURI)
	q, err2 := sip.ParseURI(requestURI)
	if err1 != nil || err2 != nil || d.Scheme != q.Scheme || unescape(d.User) != unescape(q.User) {
		return false
	}
	switch d.Scheme {
	case "tel":
		return true
	case "sip", "sips":
		if sameHost(d.Host, q.Host) {
			return d.Port == q.Port || d.Port == 0 || q.Port == 0
		}
		return local != nil && local(&d) && local(&q)
	}
	return false
}

// sameHost compares hosts as RFC 3261 §19.1.4 does, case aside, and IPv6
// addresses by value, however they are written.
func sameHost(a, b string) bool {
	if strings.EqualFold(a, b) {
		return true
	}
	x, err1 := netip.ParseAddr(strings.Trim(a, "[]"))
	y, err2 := netip.ParseAddr(strings.Trim(b, "[]"))
	return err1 == nil && err2 == nil && x == y
}

func unescape(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}
