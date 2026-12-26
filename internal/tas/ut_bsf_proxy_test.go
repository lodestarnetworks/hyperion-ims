package tas

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

// bsfGetVia is a bootstrapping request for user arriving from peer with
// the X-Forwarded-For fields given.
func bsfGetVia(s *TAS, peer string, forwarded []string, user string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = peer
	for _, f := range forwarded {
		req.Header.Add("X-Forwarded-For", f)
	}
	req.Header.Set("Authorization", fmt.Sprintf(`Digest username="%s", realm="%s", uri="/", nonce="", response=""`, user, s.Cfg().TAS.Ut.BSFHost))
	rec := httptest.NewRecorder()
	s.UtHandler().ServeHTTP(rec, req)
	return rec
}

// bsfUser is a distinct IMPI for each series and number, so that no
// request gets a pending challenge or meets the per-IMPI bound.
func bsfUser(series, i int) string {
	return fmt.Sprintf("0010100%02d%06d@ims.mnc001.mcc001.3gppnetwork.org", series, i)
}

// TestBSFClientsBehindProxy (UT-1): behind a reverse proxy on this host
// every bootstrapping request comes from a loopback address. The
// per-client allowance is that of the client the proxy names in
// X-Forwarded-For, so one client using its own up (or an attacker making
// up identities) leaves every other client theirs.
func TestBSFClientsBehindProxy(t *testing.T) {
	s, _ := bsfServer(t)
	refused := 0
	for i := 0; i < 30; i++ {
		if rec := bsfGetVia(s, "127.0.0.1:40000", []string{"192.0.2.50"}, bsfUser(1, i)); rec.Code == http.StatusServiceUnavailable {
			refused++
		}
	}
	if refused == 0 {
		t.Fatal("one client behind the proxy was never limited")
	}
	for i := 0; i < 5; i++ {
		rec := bsfGetVia(s, fmt.Sprintf("127.0.0.1:%d", 40001+i), []string{"198.51.100.60"}, bsfUser(2, i))
		if rec.Code == http.StatusServiceUnavailable {
			t.Fatalf("request %d of another client behind the same proxy refused after the first used up its allowance", i)
		}
		bsfNonce(t, rec)
	}
	// An IPv6 client through a proxy on ::1 has its own /64's allowance.
	for i := 0; i < 5; i++ {
		bsfNonce(t, bsfGetVia(s, "[::1]:40100", []string{"2001:db8:5:6::10"}, bsfUser(3, i)))
	}
}

// TestBSFForwardedOnlyFromTrustedProxies (UT-1): X-Forwarded-For counts
// only from a trusted proxy, and then only its rightmost entry that is not
// a trusted proxy, so a client cannot escape its own allowance by naming
// other addresses.
func TestBSFForwardedOnlyFromTrustedProxies(t *testing.T) {
	limited := func(t *testing.T, s *TAS, series int, peer string, fields func(i int) []string) {
		t.Helper()
		refused := 0
		for i := 0; i < 30; i++ {
			if rec := bsfGetVia(s, peer, fields(i), bsfUser(series, i)); rec.Code == http.StatusServiceUnavailable {
				refused++
			}
		}
		// The allowance refills at bsfSourceRate while the loop runs.
		if admitted := 30 - refused; admitted > int(bsfSourceBurst)+2 {
			t.Fatalf("%d of 30 requests admitted, want about %v", admitted, bsfSourceBurst)
		}
	}
	t.Run("direct", func(t *testing.T) {
		s, _ := bsfServer(t)
		limited(t, s, 4, "203.0.113.9:4000", func(i int) []string { return []string{fmt.Sprintf("198.51.100.%d", i+1)} })
	})
	t.Run("client entries", func(t *testing.T) {
		s, _ := bsfServer(t)
		limited(t, s, 5, "127.0.0.1:40000", func(i int) []string {
			return []string{fmt.Sprintf("198.51.100.%d, 203.0.113.%d", i+1, i+1), fmt.Sprintf("198.51.100.%d, 192.0.2.70", i+100)}
		})
	})
	t.Run("loopback not configured", func(t *testing.T) {
		s, _ := bsfServer(t)
		s.Cfg().TAS.Ut.TrustedProxies = []string{"192.0.2.200"}
		limited(t, s, 6, "127.0.0.1:40000", func(i int) []string { return []string{fmt.Sprintf("198.51.100.%d", i+1)} })
		// The configured proxy is believed.
		for i := 0; i < 5; i++ {
			bsfNonce(t, bsfGetVia(s, "192.0.2.200:4000", []string{fmt.Sprintf("198.51.100.%d", i+1)}, bsfUser(7, i)))
		}
	})
}

// TestBSFProxyWithoutClient (UT-1): a trusted proxy that does not name the
// client gets no per-client allowance at all, rather than one shared by
// every client behind it; the overall bound still holds.
func TestBSFProxyWithoutClient(t *testing.T) {
	s, calls := bsfServer(t)
	for i := 0; i < 30; i++ {
		if rec := bsfGetVia(s, "127.0.0.1:40000", nil, bsfUser(8, i)); rec.Code == http.StatusServiceUnavailable {
			t.Fatalf("request %d through a proxy that names no client refused", i)
		}
	}
	for i := 0; i < 200; i++ {
		bsfGetVia(s, "127.0.0.1:40000", nil, bsfUser(9, i))
	}
	if got := calls.Load(); got > int64(bsfGlobalBurst)+5 {
		t.Fatalf("%d vectors for 230 requests at once", got)
	}
}

// TestClientSource (UT-1): the client a request is limited as.
func TestClientSource(t *testing.T) {
	loopback := loopbackProxies
	configured := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/28"), netip.MustParsePrefix("2001:db8:ffff::/48")}
	for _, c := range []struct {
		peer      string
		forwarded []string
		trusted   []netip.Prefix
		want      string
	}{
		{"192.0.2.1:4000", nil, loopback, "192.0.2.1"},
		{"[2001:db8:1:2::3]:4000", nil, loopback, "2001:db8:1:2::/64"},
		{"[::ffff:192.0.2.1]:4000", nil, loopback, "192.0.2.1"},
		// Not a trusted proxy: what it says is not believed.
		{"203.0.113.5:4000", []string{"198.51.100.1"}, loopback, "203.0.113.5"},
		{"192.0.2.100:4000", []string{"198.51.100.1"}, configured, "192.0.2.100"},
		// A trusted proxy names the client.
		{"127.0.0.1:4000", []string{"198.51.100.1"}, loopback, "198.51.100.1"},
		{"127.0.0.2:4000", []string{" 198.51.100.1 "}, loopback, "198.51.100.1"},
		{"[::1]:4000", []string{"198.51.100.1"}, loopback, "198.51.100.1"},
		{"[::ffff:127.0.0.1]:4000", []string{"198.51.100.1"}, loopback, "198.51.100.1"},
		{"192.0.2.3:4000", []string{"198.51.100.1"}, configured, "198.51.100.1"},
		{"[2001:db8:ffff::7]:4000", []string{"198.51.100.1"}, configured, "198.51.100.1"},
		{"127.0.0.1:4000", []string{"2001:db8:1:2::3"}, loopback, "2001:db8:1:2::/64"},
		{"127.0.0.1:4000", []string{"::ffff:198.51.100.1"}, loopback, "198.51.100.1"},
		{"127.0.0.1:4000", []string{"198.51.100.1:4711"}, loopback, "198.51.100.1"},
		{"127.0.0.1:4000", []string{"[2001:db8:1:2::3]:4711"}, loopback, "2001:db8:1:2::/64"},
		{"127.0.0.1:4000", []string{"[2001:db8:1:2::3]"}, loopback, "2001:db8:1:2::/64"},
		// The client's own entries come first; the proxy's last.
		{"127.0.0.1:4000", []string{"203.0.113.1, 198.51.100.1"}, loopback, "198.51.100.1"},
		{"127.0.0.1:4000", []string{"203.0.113.1", "198.51.100.1"}, loopback, "198.51.100.1"},
		{"127.0.0.1:4000", []string{"unknown, 198.51.100.1"}, loopback, "198.51.100.1"},
		// Proxies in a chain: trusted entries are passed over.
		{"192.0.2.3:4000", []string{"203.0.113.1, 198.51.100.1, 192.0.2.4"}, configured, "198.51.100.1"},
		{"127.0.0.1:4000", []string{"198.51.100.1, 127.0.0.1"}, loopback, "198.51.100.1"},
		// The configured proxy's client was on its own host.
		{"192.0.2.3:4000", []string{"198.51.100.1, 127.0.0.1"}, configured, "127.0.0.1"},
		// A client on a trusted address.
		{"127.0.0.1:4000", []string{"127.0.0.1"}, loopback, "127.0.0.1"},
		// A trusted proxy that does not say.
		{"127.0.0.1:4000", nil, loopback, ""},
		{"127.0.0.1:4000", []string{""}, loopback, ""},
		{"127.0.0.1:4000", []string{"unknown"}, loopback, ""},
		{"127.0.0.1:4000", []string{"198.51.100.1, "}, loopback, ""},
		// More proxies than are read.
		{"127.0.0.1:4000", []string{"198.51.100.1" + strings.Repeat(", 127.0.0.1", maxForwardedHops)}, loopback, ""},
		{"127.0.0.1:4000", []string{"198.51.100.1" + strings.Repeat(", 127.0.0.1", maxForwardedHops-1)}, loopback, "198.51.100.1"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = c.peer
		for _, f := range c.forwarded {
			req.Header.Add("X-Forwarded-For", f)
		}
		if got := clientSource(req, c.trusted); got != c.want {
			t.Errorf("from %s with %q: %q, want %q", c.peer, c.forwarded, got, c.want)
		}
	}
}
