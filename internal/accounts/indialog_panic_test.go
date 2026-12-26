package accounts

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// inDialogPanicHost is the loopback address of TestInDialogPanicFreesLock's
// parts: the function's listener, the core (the S-CSCF stand-in), the
// phone and the media relay.
const inDialogPanicHost = "127.0.0.216"

// inDialogPanicSDP is a PCMU description for media at port, at a version
// of its writer's session (RFC 3264 §5).
func inDialogPanicSDP(port, version int) []byte {
	return []byte(fmt.Sprintf("v=0\r\no=- 1 %d IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\n"+
		"a=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n", version, inDialogPanicHost, inDialogPanicHost, port))
}

// TestInDialogPanicFreesLock (round 11b, P1): a panic as the description
// of a call's subsequent request passes the call's anchor, in the request
// or in its response, ends that request only: it is answered 500 and the
// panic counted, the forks' lock of the call's leg is free again, and the
// call's next request passes the anchor both ways and is answered. Before,
// that lock was let go without defer, and a panic left it held for good:
// every later description of the call, and of its other forks, waited on
// it, each holding up a request's handler.
func TestInDialogPanicFreesLock(t *testing.T) {
	const host = inDialogPanicHost
	// What passes the anchor panics in the request (from the caller, the
	// core here) or in its response (from the phone), as fault says.
	const (
		inRequest = iota + 1
		inResponse
	)
	var fault atomic.Int32
	pass := passFrom
	t.Cleanup(func() { passFrom = pass })
	passFrom = func(ml *core.MediaLeg, ctx context.Context, kind int, fromCaller bool, tag string, body []byte, signal netip.Addr) ([]byte, error) {
		if f := fault.Load(); f == inRequest && fromCaller || f == inResponse && !fromCaller {
			panic("relay fault")
		}
		return pass(ml, ctx, kind, fromCaller, tag, body, signal)
	}

	relay, err := media.NewRelay([]media.Interface{{Bind: netip.MustParseAddr(host)}}, 44500, 44549, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, s := range relay.Sessions() {
			_, _ = relay.Delete(context.Background(), s.Key)
		}
	})
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), slog.New(slog.DiscardHandler))
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix(host + "/32")})
	cfg := config.Default()
	cfg.Accounts.Media, cfg.Accounts.SRTP = "builtin", "off"
	table := calls.NewTable(16, t.TempDir())
	t.Cleanup(table.Close)
	env := core.NewEnv(cfg, slog.New(slog.DiscardHandler), eng, nil, table)
	env.SetAnchors(map[string]media.Anchor{"builtin": relay})
	a, err := New(env, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a.Node = eng.NewNode(a, NodeConfig(cfg))
	l, err := tm.Listen(transport.ListenerConfig{Name: "accounts", Proto: "UDP", Addr: netip.MustParseAddrPort(host + ":0"), Workers: 1}, a.Node.Handler())
	if err != nil {
		t.Skipf("cannot listen on %s: %v", host, err)
	}
	a.Node.SetListeners([]*transport.Listener{l})
	sock := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(host)})
		if err != nil {
			t.Skipf("cannot bind %s: %v", host, err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	scscf, phone := sock(), sock()
	scscfAt, phoneAt := scscf.LocalAddr().(*net.UDPAddr).AddrPort(), phone.LocalAddr().(*net.UDPAddr).AddrPort()

	// A call from the core to a phone of an account, answered by the
	// phone, its media anchored at the relay.
	const callID = "indialog-panic@test"
	key := calls.Key("accounts", callID, "t")
	a.Calls.Start(&calls.Call{Key: key, CallID: callID, Function: "accounts", Leg: "term", FromTag: "core-tag"})
	inv := forkAnswersInvite(callID, "core-tag", inDialogPanicSDP(49170, 1), scscfAt.String())
	if !a.media(inv, key, false, false, false) {
		t.Fatal("the call's media was not anchored")
	}
	a.Calls.Answer(key, "phone-tag")
	inv.OnReply(nil, forkAnswersReply(inv, 200, "phone-tag", inDialogPanicSDP(49172, 1), phoneAt.String()))
	ds := newDialogSet("t", callID, "core-tag", "desk", true, party{core: true, target: "sip:" + scscfAt.String()})
	ds.answered("phone-tag", party{phone: true, user: "desk", flow: transport.Target{Proto: "UDP", Addr: phoneAt}, sock: l,
		addr: phoneAt.Addr(), confirmed: true})
	a.keepDialogs(key, ds)
	fm, _ := a.Calls.Value(key, dataMedia).(*forkMedia)
	if fm == nil {
		t.Fatal("the call's leg has no forks' record")
	}
	// passFrom runs under the forks' lock: taking the lock orders the
	// calls made while a request was handled before passFrom is put back
	// (as the race detector sees it). Not when a panic left it held.
	t.Cleanup(func() {
		for deadline := time.Now().Add(2 * time.Second); !fm.mu.TryLock(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				return
			}
		}
		fm.mu.Unlock()
	})

	// The core offers again in an UPDATE (RFC 3311), which the phone
	// answers.
	cseq := 1
	update := func(t *testing.T) {
		t.Helper()
		cseq++
		body := inDialogPanicSDP(49170, cseq)
		m := fmt.Sprintf("UPDATE sip:desk@%s SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=%s;rport\r\nRoute: <sip:%s;lr;acc=t>\r\n"+
			"From: <sip:441632960000@ims.example>;tag=core-tag\r\nTo: <sip:441632960761@voice.example>;tag=phone-tag\r\n"+
			"Call-ID: %s\r\nCSeq: %d UPDATE\r\nContact: <sip:core@%s>\r\nMax-Forwards: 70\r\n"+
			"Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s",
			phoneAt, scscfAt, sip.NewBranch(), l.LocalAddr(), callID, cseq, scscfAt, len(body), body)
		if _, err := scscf.WriteToUDPAddrPort([]byte(m), l.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	// read is the next message of the UPDATE sent last at a socket: a
	// request at the phone, a final response at the core.
	read := func(t *testing.T, c *net.UDPConn, what string, want func(*sip.Message) bool) (*sip.Message, netip.AddrPort) {
		t.Helper()
		buf := make([]byte, 8192)
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			n, src, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				t.Fatalf("%s (CSeq %d): none came", what, cseq)
			}
			m, err := sip.Parse(buf[:n])
			if err != nil || m.CallID() != callID {
				continue
			}
			if seq, _, _ := m.CSeq(); int(seq) == cseq && want(m) {
				return m, src
			}
		}
	}
	atPhone := func(t *testing.T) {
		t.Helper()
		req, src := read(t, phone, "the UPDATE at the phone", func(m *sip.Message) bool { return m.Method == sip.MethodUpdate })
		if at := sdpMediaAddr(t, req.SDP()); at.Addr().String() != host || at.Port() < 44500 || at.Port() > 44549 {
			t.Errorf("the offer at the phone names %v, not the relay", at)
		}
		ok := sip.NewResponse(req, 200, "OK", "")
		ok.Set(sip.HdrContact, "<sip:desk@"+phoneAt.String()+">")
		ok.SetBody("application/sdp", inDialogPanicSDP(49172, cseq))
		if _, err := phone.WriteToUDPAddrPort(ok.Bytes(), src); err != nil {
			t.Fatal(err)
		}
	}
	final := func(t *testing.T) *sip.Message {
		t.Helper()
		m, _ := read(t, scscf, "the final response to the UPDATE at the core", func(m *sip.Message) bool { return !m.IsRequest() && m.StatusCode >= 200 })
		return m
	}

	for _, tc := range []struct {
		name  string
		fault int32
	}{{"in the request", inRequest}, {"in its response", inResponse}} {
		t.Run(tc.name, func(t *testing.T) {
			before := safe.Panics()
			fault.Store(tc.fault)
			update(t)
			if tc.fault == inResponse {
				atPhone(t)
			}
			got := final(t)
			fault.Store(0)
			if got.StatusCode != 500 {
				t.Errorf("the UPDATE whose description panicked got %d, want 500", got.StatusCode)
			}
			if n := safe.Panics() - before; n != 1 {
				t.Errorf("%d panics counted, want 1", n)
			}
			if !fm.mu.TryLock() {
				t.Fatal("the forks' lock of the call's leg is held after the recovered panic")
			}
			fm.mu.Unlock()

			// The call's next UPDATE passes the anchor and is answered.
			update(t)
			atPhone(t)
			if got := final(t); got.StatusCode != 200 {
				t.Fatalf("the next UPDATE got %d, want 200", got.StatusCode)
			} else if at := sdpMediaAddr(t, got.SDP()); at.Addr().String() != host || at.Port() < 44500 || at.Port() > 44549 {
				t.Errorf("the answer at the core names %v, not the relay", at)
			}
		})
	}
}
