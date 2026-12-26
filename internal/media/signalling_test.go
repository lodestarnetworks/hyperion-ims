package media

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/dtls"
)

// Media never goes to a trunk's or another cluster node's signalling
// endpoint, whatever an SDP says, though it does go to other ports of
// those addresses; Policy.Local can allow one explicitly.
func TestRelayRefusesSignallingEndpoints(t *testing.T) {
	r := relay(t, Interface{Bind: netip.MustParseAddr("127.0.0.1")}, Interface{Name: "pub", Bind: netip.MustParseAddr("198.51.100.8")})
	pub := r.iface("pub")
	one := func(s string, port uint16) Endpoint { return Endpoint{Net: netip.MustParsePrefix(s), Port: port} }
	var peers []Endpoint
	pol := Policy{
		Signalling: []Endpoint{one("192.0.2.10/32", 5060), one("192.0.2.10/32", 5061), one("203.0.113.0/24", 5060), one("2001:db8::5/128", 5061)},
		Peers:      func() []Endpoint { return peers },
	}
	r.SetPolicy(pol)
	check := func(when string, cases map[string]bool) {
		t.Helper()
		for ap, want := range cases {
			if _, ok := r.destination(pub, netip.MustParseAddrPort(ap)); ok != want {
				t.Errorf("%s: media to %s allowed %v, want %v", when, ap, ok, want)
			}
		}
	}
	check("trunks", map[string]bool{
		"192.0.2.10:5060":             false,
		"192.0.2.10:5061":             false,
		"[::ffff:192.0.2.10]:5060":    false,
		"[64:ff9b::c000:20a]:5060":    false, // NAT64 of 192.0.2.10
		"192.0.2.10:5062":             true,  // a carrier's media on its signalling address
		"192.0.2.10:30000":            true,
		"192.0.2.11:5060":             true,
		"203.0.113.77:5060":           false,
		"203.0.113.77:5061":           true,
		"[2001:db8::5]:5061":          false,
		"[2001:db8::5]:40000":         true,
		"198.51.100.20:6060":          true, // the cluster's nodes are not known yet
		"[64:ff9b::c000:20a]:30000":   true,
		"[::ffff:203.0.113.77]:30000": true,
	})
	// The cluster's other nodes, as the policy's Peers gives them when the
	// relay asks again.
	peers = []Endpoint{one("198.51.100.20/32", 6060)}
	r.refreshSignalling()
	check("a cluster node", map[string]bool{"198.51.100.20:6060": false, "198.51.100.20:6062": true, "192.0.2.10:5060": false})
	peers = nil
	r.refreshSignalling()
	check("the node gone", map[string]bool{"198.51.100.20:6060": true})
	// A Peers that panics leaves the last answer.
	peers = []Endpoint{one("198.51.100.21/32", 6060)}
	r.refreshSignalling()
	pol.Peers = func() []Endpoint { panic("test") }
	r.SetPolicy(pol)
	r.refreshSignalling()
	check("after a panic", map[string]bool{"198.51.100.21:6060": false})

	// A party is not learnt from a signalling port of its SDP's address.
	l := &leg{}
	r.setPeer(pub, l, netip.MustParseAddr("192.0.2.10"), 30000, netip.Addr{})
	for src, want := range map[string]bool{"192.0.2.10:5060": false, "192.0.2.10:5061": false, "192.0.2.10:30000": true, "192.0.2.10:30010": true, "192.0.2.10:1000": false} {
		if got := r.admits(pub, l, netip.MustParseAddrPort(src)); got != want {
			t.Errorf("a packet from %s taken as the party %v, want %v", src, got, want)
		}
	}

	// media.policy.local names a signalling endpoint media may go to.
	pol.Local = []PortRange{{Addr: netip.MustParseAddr("192.0.2.10"), Min: 5060, Max: 5060}}
	pol.Peers = nil
	r.SetPolicy(pol)
	check("allowed", map[string]bool{"192.0.2.10:5060": true, "192.0.2.10:5061": false})
}

// An SDP naming a signalling endpoint has nothing sent there, and the
// refusal is counted on the pool of the leg facing that party.
func TestRelayCountsRefusedDestinations(t *testing.T) {
	r := relay(t)
	r.SetPolicy(Policy{Signalling: []Endpoint{{Net: netip.MustParsePrefix("192.0.2.10/32"), Port: 5060}, {Net: netip.MustParsePrefix("192.0.2.10/32"), Port: 5061}}})
	if _, err := r.Offer(context.Background(), SDP{Key: "k", FromCaller: true, Body: sdpAt(netip.MustParseAddr("192.0.2.10"), 5060)}); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	st := r.sessions["k"].streams[0]
	r.mu.Unlock()
	if p, q := st.a[0].peer.Load(), st.a[1].peer.Load(); p != nil || q != nil {
		t.Fatalf("media would go to %v and %v, a trunk's SIP ports", p, q)
	}
	if n := r.Traffic()[0].DestinationRefused; n != 2 {
		t.Fatalf("%d refusals counted, want 2 (RTP and RTCP)", n)
	}
}

// An SDP naming one of this node's own addresses outside its media ports
// is refused as before, and now counted and logged (at most every few
// seconds), naming the address: a media service on this node that
// media.policy.local does not list would otherwise just go quiet.
func TestRelayLogsRefusedOwnAddress(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	r := relay(t, Interface{Bind: netip.MustParseAddr("127.0.0.1"), Advertise: netip.MustParseAddr("198.51.100.7")})
	ctx := context.Background()
	for _, key := range []string{"k1", "k2"} {
		if _, err := r.Offer(ctx, SDP{Key: key, FromCaller: true, Body: sdpAt(netip.MustParseAddr("198.51.100.7"), 20000)}); err != nil {
			t.Fatal(err)
		}
	}
	if n := r.Traffic()[0].DestinationRefused; n != 4 {
		t.Fatalf("%d refusals counted, want 4", n)
	}
	out := buf.String()
	if strings.Count(out, "level=WARN") != 1 || !strings.Contains(out, "198.51.100.7:20000") || !strings.Contains(out, "media.policy.local") {
		t.Fatalf("logged:\n%s", out)
	}
	// What a re-offer's draft refuses is neither counted nor logged until
	// the offer is accepted.
	buf.Reset()
	re := new(Reoffer)
	defer re.Finish(false)
	if _, err := r.Offer(ctx, SDP{Key: "k1", FromCaller: true, Reoffer: re, Body: sdpAt(netip.MustParseAddr("198.51.100.7"), 20100)}); err != nil {
		t.Fatal(err)
	}
	if n := r.Traffic()[0].DestinationRefused; n != 4 || buf.Len() != 0 {
		t.Fatalf("a draft's refusal: %d counted, logged %q", n, buf.String())
	}
}

// An ICE check with the party's credentials, from where media must not
// go, gets no answer and does not become where media goes.
func TestICELiteRefusesForbiddenCandidate(t *testing.T) {
	r := relay(t)
	cert, _ := dtls.NewCertificate()
	_, browser, relayAddr, ufrag, pwd := webrtcCallee(t, r, "k", cert, "active")
	from := browser.LocalAddr().(*net.UDPAddr).AddrPort()
	r.SetPolicy(Policy{Signalling: []Endpoint{{Net: netip.PrefixFrom(from.Addr().Unmap(), 32), Port: from.Port()}}})
	if checked(t, browser, relayAddr, ufrag, pwd) {
		t.Fatal("a check from a signalling endpoint was answered")
	}
	r.mu.Lock()
	st := r.sessions["k"].streams[0]
	r.mu.Unlock()
	if p, ok := st.b[0].latched(); ok {
		t.Fatalf("media would go to %v, a signalling endpoint", p)
	}
	r.SetPolicy(Policy{})
	if !checked(t, browser, relayAddr, ufrag, pwd) {
		t.Fatal("no answer once the address is allowed")
	}
	// iceLite sends its UDP reply before recording the nominated peer.
	// Receiving that reply does not synchronise with the following stores.
	want := netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	deadline := time.Now().Add(time.Second)
	for {
		if got, ok := st.b[0].latched(); ok {
			if got != want {
				t.Fatalf("learnt %v, want the allowed browser %v", got, want)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("relay did not learn the allowed browser %v", want)
		}
		time.Sleep(time.Millisecond)
	}
}

// A standby copy takes a party the other node learnt from its packets
// only where this relay sends media.
func TestStandbyCopyChecksLearntParties(t *testing.T) {
	r := relay(t)
	caller, callee := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
	setUp(t, r, "k", caller.sdp("sendrecv"), callee.sdp("sendrecv"))
	r.SetPolicy(Policy{Signalling: []Endpoint{{Net: netip.MustParsePrefix("192.0.2.10/32"), Port: 5060}}})
	r.mu.Lock()
	st := r.sessions["k"].streams[0]
	r.mu.Unlock()
	var ss StreamSnapshot
	ss.Peers[0] = [2]string{"192.0.2.10:5060", "192.0.2.10:30001"}
	ss.Latched[0] = [2]bool{true, true}
	if err := st.apply(ss); err != nil {
		t.Fatal(err)
	}
	if p, ok := st.a[0].latched(); ok || st.a[0].peer.Load() != nil {
		t.Fatalf("a signalling endpoint restored as the party (%v)", p)
	}
	if p, ok := st.a[1].latched(); !ok || p != netip.MustParseAddrPort("192.0.2.10:30001") {
		t.Fatalf("the party's RTCP restored as %v %v", p, ok)
	}
}

// T.38 almost always arrives as a re-offer, so the refusal of a signalling
// endpoint must hold when Reoffer.Finish commits the answer too: nothing
// reaches the endpoint, not even a SIP request whose first octets frame it
// as UDPTL.
func TestRelayFaxReofferRefusesSignalling(t *testing.T) {
	r := relay(t)
	caller, callee := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
	sipEnd := newParty(t, "127.0.0.1", 0xC)
	r.SetPolicy(Policy{Signalling: []Endpoint{{Net: netip.MustParsePrefix("127.0.0.1/32"), Port: uint16(sipEnd.port())}}})
	toCallee, _ := setUp(t, r, "k", caller.sdp("sendrecv"), callee.sdp("sendrecv"))
	caller.send(toCallee, false)
	if _, _, ok := callee.recv(); !ok {
		t.Fatal("no RTP")
	}
	refused := func() (n uint64) {
		for _, p := range r.Traffic() {
			n += p.DestinationRefused
		}
		return n
	}
	before := refused()
	reoffer(t, r, "k", faxSDP(caller.port()), faxSDP(sipEnd.port()))
	r.mu.Lock()
	st := r.sessions["k"].streams[0]
	r.mu.Unlock()
	if !st.udptl.Load() {
		t.Fatal("the re-offer to fax was not committed")
	}
	if p := st.b[0].peer.Load(); p != nil {
		t.Fatalf("fax would go to %v, a SIP endpoint", p)
	}
	if refused() == before {
		t.Fatal("the refusal was not counted")
	}
	// "OPT" reads as a sequence number and a length of 84 octets.
	crafted := []byte("OPTIONS sip:x@192.0.2.1 SIP/2.0\r\nContent-Length: 0\r\nX-Pad: ")
	for len(crafted) < 83 {
		crafted = append(crafted, 'a')
	}
	crafted = append(crafted, "\r\n\r\n"...)
	if !udptlFramed(crafted) {
		t.Fatal("the crafted request does not pass as UDPTL")
	}
	for _, p := range [][]byte{udptlPlain, crafted} {
		caller.write(t, toCallee, p)
	}
	if !quiet(sipEnd, 300*time.Millisecond) {
		t.Fatal("a datagram reached the SIP endpoint")
	}
}
