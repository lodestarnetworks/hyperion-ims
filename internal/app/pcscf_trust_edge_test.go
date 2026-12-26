package app

// The P-CSCF as the edge of the core: handsets and other hosts on the
// access network get nothing the core alone may do. The node listens on
// 127.0.0.61 (its own address is the core) and the handsets and the
// attacker use other loopback addresses, which are not, as on a real IMS
// APN.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

const trustIP = "127.0.0.61"

var trustPCSCF = netip.MustParseAddrPort(trustIP + ":25060")

// startTrustIMS runs the three CSCFs on trustIP against the fake HSS.
func startTrustIMS(t *testing.T, hss *fakeHSS, tweak func(cfg *config.Config), beforeStart func(a *App)) *App {
	t.Helper()
	cfg := config.Default()
	old := cfg.IMS.Domain
	cfg.IMS.Domain = testDomain
	cfg.RederiveDomain(old)
	cfg.Listeners = []config.Listener{
		{Name: "p", Proto: "udp", Address: trustIP + ":25060"},
		{Name: "i", Proto: "udp", Address: trustIP + ":24060"},
		{Name: "s", Proto: "udp", Address: trustIP + ":26060"},
	}
	cfg.PCSCF.Listeners, cfg.ICSCF.Listeners, cfg.SCSCF.Listeners = []string{"p"}, []string{"i"}, []string{"s"}
	cfg.SCSCF.Name = "sip:scscf." + testDomain + ":26060"
	cfg.Diameter.Peers = []config.DiameterPeer{{Host: "hss.test", Realm: testDomain, Address: hss.addr, Transport: "tcp", Applications: []string{"Cx"}}}
	cfg.PCSCF.Subscribe = true
	cfg.SCSCF.RegEvent = true
	cfg.Routing.OnNet = []string{"4477009"}
	cfg.HTTP.Listen = "127.0.0.1:0"
	cfg.Data.Dir = t.TempDir()
	cfg.Security.AdminPassword = "test"
	if tweak != nil {
		tweak(cfg)
	}
	cfg.ApplyDefaults()
	a, err := New(cfg, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	if err != nil {
		t.Fatal(err)
	}
	if beforeStart != nil {
		beforeStart(a)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := a.Start(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); cancel() })
	deadline := time.Now().Add(5 * time.Second)
	for {
		ready := true
		for fn, n := range a.DiameterNodes() {
			if fn != "pcscf" {
				ready = ready && n.OpenPeers() > 0
			}
		}
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Diameter peers did not open")
		}
		time.Sleep(50 * time.Millisecond)
	}
	return a
}

// trustIPsec is the protected port configuration of the trust tests.
func trustIPsec(cfg *config.Config) {
	cfg.PCSCF.IPsec = config.IPsec{Enabled: true, Addresses: []config.IPsecAddress{
		{Address: trustIP, PortC: 25100, PortS: 25101, SPIMin: 65536, SPIMax: 66535},
	}}
}

// trustUE is a simulated handset on its own address.
func trustUE(t *testing.T, imsi, bind string, secAgree bool) *ua.UA {
	t.Helper()
	u, err := ua.New(trustRaw(t, bind), ua.Config{IMSI: imsi, Domain: testDomain, K: testK, OPc: testOPc, SecAgree: secAgree, PCSCF: trustPCSCF})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// trustRaw is a bare SIP socket: an attacker, or a host that sinks what
// reaches it.
func trustRaw(t *testing.T, bind string) *ua.Transport {
	t.Helper()
	tr, err := ua.Listen(bind)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	return tr
}

// trustRequest builds a request with the given headers after Max-Forwards.
func trustRequest(method, ruri string, hdrs ...sip.Header) *sip.Message {
	m := &sip.Message{Method: method, RequestURI: ruri}
	m.Headers = append([]sip.Header{{Name: sip.HdrMaxForwards, Value: "70"}}, hdrs...)
	return m
}

// PCSCF-01: a Route naming the P-CSCF's Path ("term") does not make a
// request from the access network a terminating one. It is held to the
// sender's registration like any request from a handset, so it never
// reaches a subscriber with the identity the sender wrote.
func TestPCSCFTrustTerminatingMarkerFromAccess(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	startTrustIMS(t, hss, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	alice := trustUE(t, "001010000000001", "127.0.0.64:0", false)
	bob := trustUE(t, "001010000000002", "127.0.0.62:0", false)
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
	}
	got := make(chan *sip.Message, 8)
	bob.SetOnInvite(func(d *ua.Dialog, m *sip.Message) (int, []byte) {
		got <- m
		return 486, nil
	})
	bob.T.SetHandler(func(m *sip.Message) {
		got <- m
		bob.T.Respond(m, 486, "Busy Here", "x")
	})
	attacker := trustRaw(t, "127.0.0.63:0")
	for _, ruri := range []string{bob.Contact, "sip:anyone@127.0.0.62"} {
		m := trustRequest(sip.MethodInvite, ruri,
			sip.Header{Name: sip.HdrRoute, Value: "<sip:term@" + trustIP + ":25060;lr>"},
			sip.Header{Name: sip.HdrFrom, Value: "<sip:+448001111111@" + testDomain + ">;tag=evil"},
			sip.Header{Name: sip.HdrTo, Value: "<sip:+" + bobPhone + "@" + testDomain + ">"},
			sip.Header{Name: sip.HdrCallID, Value: sip.NewCallID("")},
			sip.Header{Name: sip.HdrCSeq, Value: "1 INVITE"},
			sip.Header{Name: sip.HdrContact, Value: "<sip:evil@127.0.0.63:5060>"},
			sip.Header{Name: sip.HdrPAssertedIdentity, Value: `"Your Bank" <sip:+448001111111@` + testDomain + ";user=phone>"})
		m.SetBody("application/sdp", bob.SDP(40000))
		res, err := attacker.Do(ctx, m, trustPCSCF, nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != 403 {
			t.Errorf("injected terminating INVITE to %s answered %d %s, want 403", ruri, res.StatusCode, res.Reason)
		}
	}
	select {
	case m := <-got:
		t.Fatalf("the handset received the injected request (P-Asserted-Identity %q)", m.Get(sip.HdrPAssertedIdentity))
	case <-time.After(500 * time.Millisecond):
	}
	// A real call still reaches bob through the S-CSCF, asserting alice.
	bob.SetOnInvite(func(d *ua.Dialog, m *sip.Message) (int, []byte) {
		got <- m
		return 200, bob.SDP(41000)
	})
	dlg, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	select {
	case m := <-got:
		if pai := strings.Join(m.Values(sip.HdrPAssertedIdentity), ","); !strings.Contains(pai, alicePhone) {
			t.Fatalf("the callee was shown %q, want alice's number", pai)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the callee never saw the call")
	}
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
}

// PCSCF-02: inside a dialog the P-CSCF is no relay. A request from the
// access network goes only along the route set the P-CSCF recorded for a
// dialog of the handset (its Record-Route entry is signed), whatever
// markers it writes, and nothing the trust domain asserts gets through.
func TestPCSCFTrustInDialogRoute(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	startTrustIMS(t, hss, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	alice := trustUE(t, "001010000000001", "127.0.0.64:0", false)
	bob := trustUE(t, "001010000000002", "127.0.0.62:0", false)
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
	}
	sink := trustRaw(t, "127.0.0.65:0")
	relayed := make(chan *sip.Message, 8)
	sink.SetHandler(func(m *sip.Message) {
		relayed <- m
		sink.Respond(m, 200, "OK", "")
	})
	forged := func(routes ...string) *sip.Message {
		m := trustRequest(sip.MethodMessage, "sip:+"+bobPhone+"@"+testDomain)
		for _, r := range routes {
			m.Add(sip.HdrRoute, r)
		}
		m.Add(sip.HdrFrom, "<sip:+"+alicePhone+"@"+testDomain+">;tag=evil")
		m.Add(sip.HdrTo, "<sip:+"+bobPhone+"@"+testDomain+">;tag=fake")
		m.Add(sip.HdrCallID, sip.NewCallID(""))
		m.Add(sip.HdrCSeq, "2 MESSAGE")
		m.Add(sip.HdrPAssertedIdentity, "<sip:+"+alicePhone+"@"+testDomain+";user=phone>")
		m.Add(sip.HdrPServedUser, "<sip:+"+alicePhone+"@"+testDomain+">;sescase=orig;regstate=reg")
		m.SetBody("text/plain", []byte("spoofed"))
		return m
	}
	sinkRoute := "<sip:" + sink.Local().String() + ";lr>"
	attacker := trustRaw(t, "127.0.0.63:0")
	for _, tc := range []struct {
		from  *ua.Transport
		route string
	}{
		{attacker, "<sip:" + trustIP + ":25060;lr;orig>"},
		{attacker, "<sip:" + trustIP + ":25060;lr;ue;orig>"},
		{attacker, "<sip:" + trustIP + ":25060;lr;term>"},
		{alice.T, "<sip:" + trustIP + ":25060;lr;ue;orig>"},
		{alice.T, "<sip:" + trustIP + ":25060;lr;ue;orig;rs=00112233445566778899aabbccddeeff>"},
	} {
		res, err := tc.from.Do(ctx, forged(tc.route, sinkRoute), trustPCSCF, nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != 481 && res.StatusCode != 403 {
			t.Errorf("route %s from %s answered %d %s, want 481 or 403", tc.route, tc.from.Local(), res.StatusCode, res.Reason)
		}
	}
	select {
	case m := <-relayed:
		t.Fatalf("relayed to the sink: %s P-Asserted-Identity %q", m.Method, m.Get(sip.HdrPAssertedIdentity))
	case <-time.After(300 * time.Millisecond):
	}

	// A real call: both sides' requests go along their route sets, and what
	// the caller asserts in them does not reach the callee.
	infos := make(chan *sip.Message, 4)
	bob.SetHooks(func(m *sip.Message) { infos <- m }, nil)
	dlg, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	if len(dlg.RouteSet) == 0 || !strings.Contains(dlg.RouteSet[0], ";rs=") {
		t.Fatalf("the caller's route set does not start with the P-CSCF's signed entry: %v", dlg.RouteSet)
	}
	res, err = alice.Send(ctx, dlg, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=1\r\nDuration=160\r\n"),
		sip.Header{Name: sip.HdrPAssertedIdentity, Value: "<sip:+448001111111@" + testDomain + ";user=phone>"},
		sip.Header{Name: sip.HdrPServedUser, Value: "<sip:+448001111111@" + testDomain + ">;sescase=orig;regstate=reg"})
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("INFO in the dialog: %v %+v", err, res)
	}
	select {
	case m := <-infos:
		if v := m.Get(sip.HdrPAssertedIdentity) + m.Get(sip.HdrPServedUser); strings.Contains(v, "448001111111") {
			t.Fatalf("the callee was given what the caller asserted: %q", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the INFO never reached the callee")
	}
	// The same dialog with a hop slipped in behind the P-CSCF.
	tampered := &ua.Dialog{CallID: dlg.CallID, LocalTag: dlg.LocalTag, RemoteTag: dlg.RemoteTag, Local: dlg.Local, Remote: dlg.Remote,
		Target: dlg.Target, CSeq: dlg.CSeq + 100, Caller: true,
		RouteSet: append([]string{dlg.RouteSet[0], dlg.RouteSet[1], sinkRoute}, dlg.RouteSet[2:]...)}
	if res, err := alice.Send(ctx, tampered, sip.MethodInfo, "", nil); err != nil || res.StatusCode != 403 {
		t.Fatalf("INFO with a changed route set: %v %+v, want 403", err, res)
	}
	select {
	case m := <-relayed:
		t.Fatalf("a changed route set was followed: %s reached the sink", m.Method)
	case <-time.After(300 * time.Millisecond):
	}
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
}

// trustRegister is a REGISTER as a handset sends it, credentials and
// protection claims included.
func trustRegister(impu, impi, contact, expires, extraAuth string) *sip.Message {
	m := trustRequest(sip.MethodRegister, "sip:"+testDomain,
		sip.Header{Name: sip.HdrFrom, Value: "<" + impu + ">;tag=" + sip.NewTag()},
		sip.Header{Name: sip.HdrTo, Value: "<" + impu + ">"},
		sip.Header{Name: sip.HdrCallID, Value: sip.NewCallID("")},
		sip.Header{Name: sip.HdrCSeq, Value: "1 REGISTER"},
		sip.Header{Name: sip.HdrContact, Value: contact},
		sip.Header{Name: sip.HdrExpires, Value: expires},
		sip.Header{Name: sip.HdrAuthorization, Value: `Digest username="` + impi + `", realm="` + testDomain + `", nonce="", uri="sip:` +
			testDomain + `", response=""` + extraAuth})
	return m
}

// PCSCF-03: the protected port takes only what comes through a security
// association, and a REGISTER through one is protected only for the
// private identity that association belongs to. Neither a host on the
// access network nor another subscriber can deregister a handset.
func TestPCSCFTrustProtectedPort(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a := startTrustIMS(t, hss, trustIPsec, func(a *App) { a.IPsec.Disabled = true })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	alice := trustUE(t, "001010000000001", "127.0.0.64:0", true)
	bob := trustUE(t, "001010000000002", "127.0.0.62:0", true)
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
	}
	protectedPort := netip.MustParseAddrPort(trustIP + ":25101")
	registered := func() bool {
		_, ok := a.S.Reg.Get(bob.IMPU)
		return ok
	}
	if !registered() {
		t.Fatal("bob is not registered")
	}
	// A host with no security association: no answer at all.
	attacker := trustRaw(t, "127.0.0.63:0")
	quick, stop := context.WithTimeout(ctx, 1500*time.Millisecond)
	res, err := attacker.Do(quick, trustRegister(bob.IMPU, bob.IMPI, "*", "0", `, integrity-protected="yes"`), protectedPort, nil)
	stop()
	if err == nil {
		t.Errorf("a cleartext REGISTER from outside every security association was answered %d %s", res.StatusCode, res.Reason)
	}
	// Another subscriber, through its own security association.
	res, err = alice.T.Do(ctx, trustRegister(bob.IMPU, bob.IMPI, "*", "0", ""), protectedPort, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 403 {
		t.Errorf("a REGISTER for bob's private identity through alice's association answered %d %s, want 403", res.StatusCode, res.Reason)
	}
	if !registered() {
		t.Fatal("bob was deregistered without authentication")
	}
	// The subscribers themselves still register again through theirs.
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("re-registration through the security association: %v", err)
		}
	}
	if dlg, res, err := alice.Call(ctx, "tel:+"+bobPhone); err != nil {
		t.Fatalf("call after re-registration: %v %+v", err, res)
	} else if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
}

// trustReadFrame reads one SIP message from a stream.
func trustReadFrame(t *testing.T, conn net.Conn, r *bufio.Reader) *sip.Message {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var frame bytes.Buffer
	length := 0
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("reading from the TLS flow: %v", err)
		}
		if line == "\r\n" && frame.Len() == 0 {
			continue
		}
		frame.WriteString(line)
		if line == "\r\n" {
			break
		}
		if name, value, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(name), "Content-Length") {
			if length, err = strconv.Atoi(strings.TrimSpace(value)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := io.CopyN(&frame, r, int64(length)); err != nil {
		t.Fatal(err)
	}
	m, err := sip.Parse(frame.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// SIP-03: a REGISTER over TLS is "tls-pending" for the registrar, whatever
// the handset claims, until the private identity has registered on that
// very connection; only then is it "tls-yes", and only for that identity.
func TestPCSCFTrustTLSRegister(t *testing.T) {
	dir := t.TempDir()
	writeCert(t, dir, 0x5103)
	registrar := trustRaw(t, "127.0.0.66:0")
	seen := make(chan string, 8)
	registrar.SetHandler(func(m *sip.Message) {
		cred, _ := sip.ParseAuth(m.Get(sip.HdrAuthorization))
		seen <- cred.Get("integrity-protected")
		contact := m.Get(sip.HdrContact)
		to, _ := m.ToAddr()
		registrar.Respond(m, 200, "OK", "reg", sip.Header{Name: sip.HdrContact, Value: contact + ";expires=600"},
			sip.Header{Name: sip.HdrPAssociatedURI, Value: "<" + to.URI.AOR() + ">"})
	})
	hss := &fakeHSS{}
	hss.start(t)
	startTrustIMS(t, hss, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "p-tls", Proto: "tls", Address: trustIP + ":25061",
			TLSCert: filepath.Join(dir, "cert.pem"), TLSKey: filepath.Join(dir, "key.pem")})
		cfg.PCSCF.Listeners = []string{"p", "p-tls"}
		cfg.PCSCF.ICSCF = "sip:" + registrar.Local().String()
	}, nil)
	dial := func() (net.Conn, *bufio.Reader) {
		t.Helper()
		d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.64")}, Timeout: 3 * time.Second}
		c, err := tls.DialWithDialer(d, "tcp", trustIP+":25061", &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c, bufio.NewReader(c)
	}
	const alice = "sip:alice@" + testDomain
	register := func(c net.Conn, r *bufio.Reader, impu, impi string) string {
		t.Helper()
		local := c.LocalAddr().String()
		user, _, _ := strings.Cut(impi, "@")
		m := trustRegister(impu, impi, "<sip:"+user+"@"+local+";transport=tls>", "600", `, integrity-protected="tls-yes"`)
		m.Prepend(sip.HdrVia, "SIP/2.0/TLS "+local+";branch="+sip.NewBranch()+";rport")
		if _, err := c.Write(m.Bytes()); err != nil {
			t.Fatal(err)
		}
		var claimed string
		select {
		case claimed = <-seen:
		case <-time.After(3 * time.Second):
			t.Fatal("the REGISTER never reached the registrar")
		}
		if res := trustReadFrame(t, c, r); res.StatusCode != 200 {
			t.Fatalf("REGISTER over TLS: %d %s", res.StatusCode, res.Reason)
		}
		return claimed
	}
	first, firstReader := dial()
	if got := register(first, firstReader, alice, "alice@"+testDomain); got != "tls-pending" {
		t.Fatalf("a new TLS connection's REGISTER was marked %q, want tls-pending", got)
	}
	if got := register(first, firstReader, alice, "alice@"+testDomain); got != "tls-yes" {
		t.Fatalf("a REGISTER on the connection the identity registered on was marked %q, want tls-yes", got)
	}
	if got := register(first, firstReader, "sip:bob@"+testDomain, "bob@"+testDomain); got != "tls-pending" {
		t.Fatalf("another identity on that connection was marked %q, want tls-pending", got)
	}
	second, secondReader := dial()
	if got := register(second, secondReader, alice, "alice@"+testDomain); got != "tls-pending" {
		t.Fatalf("the identity on another connection was marked %q, want tls-pending", got)
	}
}

// PCSCF-04: what ends a registration at the P-CSCF is a NOTIFY of its own
// reg event subscription, from the core; a NOTIFY from anywhere else, or
// in no subscription of the P-CSCF's, gets 481 and changes nothing.
func TestPCSCFTrustRegNotify(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a := startTrustIMS(t, hss, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	bob := trustUE(t, "001010000000002", "127.0.0.62:0", false)
	if err := bob.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	var subscribed string
	for deadline := time.Now().Add(5 * time.Second); subscribed == ""; time.Sleep(50 * time.Millisecond) {
		for _, u := range a.P.UEs(bob.IMPI) {
			if u.Subscribed {
				subscribed = u.Default()
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the P-CSCF did not subscribe to bob's registration")
		}
	}
	forged := func() *sip.Message {
		body := `<?xml version="1.0"?><reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="9" state="partial">` +
			`<registration aor="` + subscribed + `" id="r" state="terminated"><contact id="c" state="terminated" event="deactivated"><uri>` +
			bob.Contact + `</uri></contact></registration></reginfo>`
		m := trustRequest(sip.MethodNotify, "sip:"+trustIP+":25060",
			sip.Header{Name: sip.HdrFrom, Value: "<sip:scscf." + testDomain + ">;tag=a"},
			sip.Header{Name: sip.HdrTo, Value: "<sip:" + trustIP + ":25060>;tag=b"},
			sip.Header{Name: sip.HdrCallID, Value: sip.NewCallID("")},
			sip.Header{Name: sip.HdrCSeq, Value: "1 NOTIFY"},
			sip.Header{Name: sip.HdrEvent, Value: "reg"},
			sip.Header{Name: sip.HdrSubscriptionState, Value: "active"})
		m.SetBody("application/reginfo+xml", []byte(body))
		return m
	}
	// From the access network, and from a core address outside the
	// subscription.
	for _, from := range []string{"127.0.0.63:0", trustIP + ":0"} {
		res, err := trustRaw(t, from).Do(ctx, forged(), trustPCSCF, nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != 481 {
			t.Errorf("forged NOTIFY from %s answered %d %s, want 481", from, res.StatusCode, res.Reason)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if n, _ := a.P.Count(); n != 1 {
		t.Fatalf("a forged NOTIFY removed bob's registration (%d left)", n)
	}
	if res, err := bob.SendMessage(ctx, "tel:+"+bobPhone, "still here"); err != nil || res.StatusCode != 200 {
		t.Fatalf("bob can no longer send: %v %+v", err, res)
	}
	// The S-CSCF's own NOTIFY still ends the registration here.
	if !a.S.AdminDeregister(subscribed, "test") {
		t.Fatalf("no registration %s at the S-CSCF", subscribed)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if n, _ := a.P.Count(); n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the S-CSCF's NOTIFY did not end bob's registration at the P-CSCF")
		}
	}
}

// PCSCF-05: a subscriber cannot register another subscriber's contact and
// take its calls: the P-CSCF refuses it, with or without NAT, unless the
// REGISTER comes from the flow the contact was registered from (the
// address went to another handset), and then the earlier registration is
// replaced whole.
func TestPCSCFTrustContactCollision(t *testing.T) {
	for _, tc := range []struct {
		name     string
		nat      bool
		aliceAt  string
		wantCode string
	}{
		{"another address", false, "127.0.0.64:0", "403"},
		{"behind the same NAT", true, "127.0.0.62:0", "403"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hss := &fakeHSS{}
			hss.start(t)
			a := startTrustIMS(t, hss, func(cfg *config.Config) { cfg.PCSCF.NAT = tc.nat }, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			bob := trustUE(t, "001010000000002", "127.0.0.62:0", false)
			carol := trustUE(t, "001010000000003", "127.0.0.65:0", false)
			for _, u := range []*ua.UA{bob, carol} {
				if err := u.Register(ctx, 600); err != nil {
					t.Fatal(err)
				}
			}
			alice := trustUE(t, "001010000000001", tc.aliceAt, false)
			alice.Contact = bob.Contact
			if err := alice.Register(ctx, 600); err == nil || !strings.Contains(err.Error(), tc.wantCode) {
				t.Fatalf("registering bob's contact as alice: %v, want %s", err, tc.wantCode)
			}
			stolen := make(chan *sip.Message, 2)
			alice.SetOnInvite(func(d *ua.Dialog, m *sip.Message) (int, []byte) { stolen <- m; return 486, nil })
			dlg, res, err := carol.Call(ctx, "tel:+"+bobPhone)
			if err != nil {
				t.Fatalf("call to bob: %v %+v", err, res)
			}
			select {
			case <-stolen:
				t.Fatal("bob's call reached alice")
			default:
			}
			if bye, err := carol.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
				t.Fatalf("BYE: %v %+v", err, bye)
			}
			for _, u := range a.P.UEs(bob.IMPI) {
				if u.IMPI != bob.IMPI || u.Src != bob.T.Local() {
					t.Fatalf("bob's entry was changed: impi %s source %s", u.IMPI, u.Src)
				}
			}
		})
	}
}

// PCSCF-05: when the address and port of a registration go to another
// handset (a new SIM in the phone, or an address given anew) the new
// subscriber's registration replaces the earlier one whole: no identity of
// the earlier subscriber is asserted for it.
func TestPCSCFTrustContactReuse(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a := startTrustIMS(t, hss, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	bob := trustUE(t, "001010000000002", "127.0.0.62:0", false)
	if err := bob.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	carol, err := ua.New(bob.T, ua.Config{IMSI: "001010000000003", Domain: testDomain, K: testK, OPc: testOPc, PCSCF: trustPCSCF})
	if err != nil {
		t.Fatal(err)
	}
	carol.Contact = bob.Contact
	if err := carol.Register(ctx, 600); err != nil {
		t.Fatalf("the new subscriber on the same flow: %v", err)
	}
	ues := a.P.UEs("")
	if len(ues) != 1 || ues[0].IMPI != carol.IMPI {
		t.Fatalf("registrations after the takeover: %+v", ues)
	}
	for _, id := range ues[0].IMPUs {
		if strings.Contains(id, bobPhone) || strings.Contains(id, "001010000000002") {
			t.Fatalf("the new subscriber's entry keeps bob's identity %s", id)
		}
	}
}
