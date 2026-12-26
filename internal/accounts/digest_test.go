package accounts

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func TestNonceBinding(t *testing.T) {
	a := &Accounts{}
	a.secret[0] = 1
	phone, other := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.20")
	n := a.nonce(phone)
	if issued, same, ours := a.checkNonce(n, phone); !ours || !same || time.Since(issued) > 2*time.Second {
		t.Fatalf("own nonce: %v %v %v", issued, same, ours)
	}
	if a.nonce(phone) == n {
		t.Fatal("two challenges in the same second got the same nonce")
	}
	if _, same, ours := a.checkNonce(n, netip.MustParseAddr("::ffff:192.0.2.10")); !ours || !same {
		t.Fatal("the same address written as IPv4-mapped IPv6 is another")
	}
	if _, same, ours := a.checkNonce(n, other); !ours || same {
		t.Fatalf("nonce from another address: same=%v ours=%v", same, ours)
	}
	b := []byte(n)
	b[3] ^= 1
	if _, _, ours := a.checkNonce(string(b), phone); ours {
		t.Fatal("altered nonce taken")
	}
	other2 := &Accounts{}
	other2.secret[0] = 2
	if _, _, ours := other2.checkNonce(n, phone); ours {
		t.Fatal("another node's nonce taken")
	}
}

func TestNonceCountsOnce(t *testing.T) {
	var tb nonceTable
	now := time.Now()
	exp := now.Add(nonceLifetime)
	ok := func(nonce string, counted bool, nc uint32, want bool) {
		t.Helper()
		if got := tb.accept(nonce, exp, counted, nc, now); got != want {
			t.Fatalf("%s nc=%d counted=%v: %v, want %v", nonce, nc, counted, got, want)
		}
	}
	ok("a", true, 1, true)
	ok("a", true, 1, false) // a copy
	ok("a", true, 3, true)
	ok("a", true, 2, true) // out of order within the window
	ok("a", true, 2, false)
	ok("a", true, 100, true)
	ok("a", true, 30, false) // fell out of the window
	ok("a", false, 0, false) // no qop on a counted nonce
	ok("b", false, 0, true)  // RFC 2069: one request
	ok("b", false, 0, false)
	ok("b", true, 1, false)
	// Expired nonces go, and the table stays bounded.
	tb.m["old"] = &nonceUse{expires: now.Add(-time.Second)}
	tb.nextSweep = time.Time{}
	ok("c", true, 1, true)
	if _, ok := tb.m["old"]; ok {
		t.Fatal("expired nonce kept")
	}
	for i := 0; i < maxNonces+100; i++ {
		tb.accept("n"+strconv.Itoa(i), exp, true, 1, now)
	}
	if len(tb.m) > maxNonces {
		t.Fatalf("%d nonces kept", len(tb.m))
	}
}

func TestNonceCount(t *testing.T) {
	for s, want := range map[string]bool{"00000001": true, "0000000a": true, "FFFFFFFF": true, "00000000": false, "1": false, "0000000g": false, "000000001": false, "": false} {
		if _, ok := nonceCount(s); ok != want {
			t.Errorf("%q: %v", s, ok)
		}
	}
}

func TestSameTarget(t *testing.T) {
	for _, c := range []struct {
		digest, ruri string
		want         bool
	}{
		{"sip:voice.test", "sip:voice.test", true},
		{"sip:VOICE.test", "sip:voice.test", true},
		{"sip:%2B441632960001@voice.test", "sip:+441632960001@voice.test;user=phone", true},
		{"sip:+441632960001@voice.test:5060", "sip:+441632960001@voice.test", true},
		{"sips:voice.test", "sip:voice.test", false},
		{"sip:+441632960001@voice.test", "sip:+449099879999@voice.test", false},
		{"sip:+441632960001@voice.test", "sip:+441632960001@elsewhere.test", false},
		{"sip:+441632960001@voice.test:5070", "sip:+441632960001@voice.test:5080", false},
		{"tel:+441632960001", "tel:+441632960001;phone-context=x", true},
		{"tel:+441632960001", "sip:+441632960001@voice.test", false},
		{"", "sip:voice.test", false},
		{"/index.html", "sip:voice.test", false},
	} {
		if got := sameTarget(c.digest, c.ruri, nil); got != c.want {
			t.Errorf("%q for %q: %v", c.digest, c.ruri, got)
		}
	}
}

// TestSameTargetHere: this node's domain and its addresses are one
// target, however the phone, or an ALG on its way, writes them in the
// Request-URI and in the uri of its answer. The user must still be the
// same, and another host is still another target.
func TestSameTargetHere(t *testing.T) {
	local := func(u *sip.URI) bool {
		return strings.EqualFold(u.Host, "voice.test") || u.Host == "192.0.2.10" || strings.Trim(u.Host, "[]") == "2001:db8::10"
	}
	for _, c := range []struct {
		digest, ruri string
		want         bool
	}{
		{"sip:voice.test", "sip:192.0.2.10", true},
		{"sip:voice.test", "sip:192.0.2.10:5060", true},
		{"sip:192.0.2.10", "sip:Voice.Test", true},
		{"sip:+441632960001@voice.test", "sip:+441632960001@192.0.2.10;user=phone", true},
		{"sip:+441632960001@[2001:db8::10]", "sip:+441632960001@voice.test", true},
		{"sip:+441632960001@[2001:DB8:0::10]:5060", "sip:+441632960001@[2001:db8::10]", true},
		{"sip:+441632960001@voice.test", "sip:+449099879999@192.0.2.10", false},
		{"sip:voice.test", "sip:198.51.100.7", false},
		{"sip:198.51.100.7", "sip:192.0.2.10", false},
		{"sips:voice.test", "sip:192.0.2.10", false},
	} {
		if got := sameTarget(c.digest, c.ruri, local); got != c.want {
			t.Errorf("%q for %q: %v", c.digest, c.ruri, got)
		}
	}
}

// TestNewSequence: under a binding's Call-ID, a REGISTER answering the
// nonce of the binding's REGISTER, or an older one, must have a higher
// CSeq (RFC 3261 §10.3); one answering a challenge made since, as a phone
// that restarted does, begins a new sequence.
func TestNewSequence(t *testing.T) {
	stored := time.Unix(1_800_000_000, 400_000_000)
	b := &Binding{CallID: "c", CSeq: 9, nonce: "n1", stored: stored}
	for _, c := range []struct {
		n    usedNonce
		want bool
	}{
		{usedNonce{"n1", stored.Add(-time.Minute).Truncate(time.Second)}, false},
		{usedNonce{"n0", stored.Add(-time.Minute).Truncate(time.Second)}, false},
		{usedNonce{"n2", stored.Add(30 * time.Second).Truncate(time.Second)}, true},
		{usedNonce{"n2", stored.Truncate(time.Second)}, true},
		{usedNonce{"n1", stored.Truncate(time.Second)}, false},
	} {
		if got := c.n.newSequence(b); got != c.want {
			t.Errorf("%+v: %v", c.n, got)
		}
	}
	// A binding from a snapshot or another node holds no nonce of this
	// node's: every nonce here is newer.
	if !(usedNonce{"n1", stored}).newSequence(&Binding{CallID: "c", CSeq: 9}) {
		t.Error("a binding loaded from elsewhere held a REGISTER answering a new challenge to its CSeq")
	}
}

// TestNonceOutlivesRefresh: a phone that answers each registration
// refresh (every registration.max at most: three minutes on a typical
// deployment) with the nonce of its last challenge is not challenged
// again each time. Answers are counted once (nonceTable) however long a
// nonce lives, so a longer life costs no protection.
func TestNonceOutlivesRefresh(t *testing.T) {
	if nonceLifetime < 4*time.Minute {
		t.Fatalf("nonces live %s: a phone refreshing every three minutes is challenged again on most refreshes", nonceLifetime)
	}
}
