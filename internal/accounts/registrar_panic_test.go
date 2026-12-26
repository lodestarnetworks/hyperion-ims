package accounts

import (
	"context"
	"crypto/md5"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// The registrar's lock (round 13, V12B-3): a panic while the registrar
// holds its lock, in the code that changes an account's bindings and
// parses their Contact URIs to index them, ends the request or event it
// served only, and leaves the lock free. Before, those sections let the
// lock go without defer: a panic in one left it held for good, and every
// later registration, binding lookup and call to an account waited on it.
// A nil binding planted first among an account's bindings makes those
// sections panic as they walk them, as a fault in parsing a Contact would.

// registrarPanicHost is the loopback address of these tests' listeners and
// phones.
const registrarPanicHost = "127.0.0.232"

// registrarPanicPass is the test account's password.
const registrarPanicPass = "registrar-panic-test"

func registrarPanicAccounts(t *testing.T, env *core.Env) *Accounts {
	t.Helper()
	if env == nil {
		cfg := config.Default()
		env = core.NewEnv(cfg, slog.New(slog.DiscardHandler), nil, nil, nil)
	}
	a, err := New(env, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// registrarLockFree fails the test if the registrar's lock is held.
func registrarLockFree(t *testing.T, a *Accounts, what string) {
	t.Helper()
	if !a.mu.TryLock() {
		t.Fatalf("the registrar's lock is held after the panic %s", what)
	}
	a.mu.Unlock()
}

// registrarPanicked fails the test unless one more panic than before has
// been counted.
func registrarPanicked(t *testing.T, before uint64, what string) {
	t.Helper()
	if n := safe.Panics() - before; n != 1 {
		t.Errorf("%d panics counted %s, want 1", n, what)
	}
}

// registrarPhone is an accounts function serving the account "desk" on a
// UDP listener, and the Contact of a phone that registers it: register
// sends a REGISTER (CSeq cseq), answers its challenge with the account's
// credentials (CSeq cseq+1) and returns the final status of the answer.
// setup, if set, wires the function before it listens, as the node does
// (the callbacks it sets are then read with no race).
func registrarPhone(t *testing.T, setup func(a *Accounts)) (a *Accounts, contact string, register func(t *testing.T, cseq int) int) {
	t.Helper()
	const host = registrarPanicHost
	quiet := slog.New(slog.DiscardHandler)
	tm := transport.NewManager(quiet)
	t.Cleanup(tm.Close)
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), quiet)
	cfg := config.Default()
	cfg.Accounts.Domain, cfg.Accounts.Realm = "voice.example", "voice.example"
	a = registrarPanicAccounts(t, core.NewEnv(cfg, quiet, eng, nil, nil))
	if err := a.Users.Put(User{Username: "desk", Number: "442079460101", HA1: HA1("desk", "voice.example", registrarPanicPass), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	a.Node = eng.NewNode(a, NodeConfig(cfg))
	if setup != nil {
		setup(a)
	}
	l, err := tm.Listen(transport.ListenerConfig{Name: "accounts", Proto: "UDP", Addr: netip.MustParseAddrPort(host + ":0"), Workers: 1}, a.Node.Handler())
	if err != nil {
		t.Skipf("cannot listen on %s: %v", host, err)
	}
	a.Node.SetListeners([]*transport.Listener{l})
	phone, err := ua.Listen(host + ":0")
	if err != nil {
		t.Skipf("cannot bind %s: %v", host, err)
	}
	t.Cleanup(phone.Close)
	contact = "sip:desk@" + phone.Local().String()
	register = func(t *testing.T, cseq int) int {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		r := &sip.Message{Method: sip.MethodRegister, RequestURI: "sip:voice.example"}
		r.Set(sip.HdrFrom, fmt.Sprintf("<sip:desk@voice.example>;tag=desk-%d", cseq))
		r.Set(sip.HdrTo, "<sip:desk@voice.example>")
		r.Set(sip.HdrContact, "<"+contact+">")
		r.Set(sip.HdrCallID, "registrar-panic@phone.example")
		r.Set(sip.HdrCSeq, fmt.Sprintf("%d REGISTER", cseq))
		r.Set(sip.HdrMaxForwards, "70")
		r.Set(sip.HdrExpires, "600")
		reply, err := phone.Do(ctx, r, l.LocalAddr(), nil)
		if err != nil || reply.StatusCode != 401 {
			t.Fatalf("the challenge to REGISTER %d: %v (%v)", cseq, reply, err)
		}
		ch, err := sip.ParseAuth(reply.Get(sip.HdrWWWAuthenticate))
		if err != nil {
			t.Fatal(err)
		}
		nonce := ch.Get("nonce")
		answer := sip.DigestResponse(md5.New, HA1("desk", "voice.example", registrarPanicPass), r.Method, r.RequestURI, nonce, "00000001", "desk", "auth", nil)
		r.Del(sip.HdrVia)
		r.Set(sip.HdrCSeq, fmt.Sprintf("%d REGISTER", cseq+1))
		r.Set(sip.HdrAuthorization, fmt.Sprintf(`Digest username="desk", realm="voice.example", nonce="%s", uri="%s", response="%s", algorithm=MD5, qop=auth, nc=00000001, cnonce="desk"`,
			nonce, r.RequestURI, answer))
		reply, err = phone.Do(ctx, r, l.LocalAddr(), nil)
		if err != nil {
			t.Fatalf("REGISTER %d with credentials: no answer (%v)", cseq+1, err)
		}
		return reply.StatusCode
	}
	return a, contact, register
}

// TestRegisterPanicFreesLock: a REGISTER whose bindings change panics as
// they are walked: the phone gets 500, and the next REGISTER is answered
// 200 and binds its Contact.
func TestRegisterPanicFreesLock(t *testing.T) {
	a, contact, register := registrarPhone(t, nil)
	a.mu.Lock()
	a.binds["desk"] = []*Binding{nil}
	a.mu.Unlock()
	before := safe.Panics()
	if code := register(t, 1); code != 500 {
		t.Errorf("the REGISTER whose bindings panicked got %d, want 500", code)
	}
	registrarPanicked(t, before, "for the REGISTER")
	registrarLockFree(t, a, "in a REGISTER")

	a.mu.Lock()
	delete(a.binds, "desk")
	a.mu.Unlock()
	if code := register(t, 3); code != 200 {
		t.Fatalf("the next REGISTER got %d, want 200", code)
	}
	if bs := a.Bindings("desk"); len(bs) != 1 || bs[0].Contact != contact {
		t.Fatalf("the account's bindings after the next REGISTER: %+v", bs)
	}
}

// TestSRTPMarkingPanicFreesLock: marking a binding SRTP (when its phone
// offers SRTP) panics as the account's bindings are walked; once they are
// whole again the binding is marked.
func TestSRTPMarkingPanicFreesLock(t *testing.T) {
	a := registrarPanicAccounts(t, nil)
	const contact = "sip:desk@192.0.2.5"
	b := &Binding{User: "desk", Contact: contact, Proto: "UDP", Expires: time.Now().Add(time.Hour)}
	a.mu.Lock()
	a.binds["desk"] = []*Binding{nil, b}
	a.indexBindingLocked(b)
	a.mu.Unlock()
	before := safe.Panics()
	if safe.Run(slog.New(slog.DiscardHandler), "marking a binding SRTP", func() { a.noteSRTP("<" + contact + ">") }) {
		t.Fatal("marking the binding SRTP did not panic: the test's broken binding was not reached")
	}
	registrarPanicked(t, before, "for the SRTP marking")
	registrarLockFree(t, a, "while marking a binding SRTP")

	a.mu.Lock()
	a.binds["desk"] = []*Binding{b}
	a.mu.Unlock()
	a.noteSRTP("<" + contact + ">")
	if got := a.bindingFor(contact); got == nil || !got.SRTP {
		t.Fatalf("the binding is not marked SRTP once the bindings are whole again: %+v", got)
	}
}

// TestFlowClosePanicFreesLock: a flow (a phone's TCP connection) closes,
// and dropping its bindings panics as the account's bindings are walked,
// both when called directly and on the watcher that sees the flow close.
// The watcher's panic is recovered and counted: before, it ended the
// process.
func TestFlowClosePanicFreesLock(t *testing.T) {
	const host = registrarPanicHost
	quiet := slog.New(slog.DiscardHandler)
	a := registrarPanicAccounts(t, nil)
	tm := transport.NewManager(quiet)
	t.Cleanup(tm.Close)
	l, err := tm.Listen(transport.ListenerConfig{Name: "accounts", Proto: "TCP", Addr: netip.MustParseAddrPort(host + ":0")}, func(*sip.Message) {})
	if err != nil {
		t.Skipf("cannot listen on %s: %v", host, err)
	}
	nc, err := net.Dial("tcp4", l.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nc.Close() })
	ap := nc.LocalAddr().(*net.TCPAddr).AddrPort()
	phoneAt := netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	var flow *transport.Conn
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if flow = tm.ConnTo(phoneAt); flow != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the phone's connection did not come up at the registrar")
		}
	}
	b := &Binding{User: "desk", Contact: "sip:desk@" + phoneAt.String() + ";transport=tcp", Proto: "TCP", Expires: time.Now().Add(time.Hour), flow: flow}
	a.mu.Lock()
	a.binds["desk"] = []*Binding{nil, b}
	a.indexBindingLocked(b) // starts the flow's watcher
	a.mu.Unlock()

	before := safe.Panics()
	if safe.Run(quiet, "a flow closed", func() { a.flowClosed(flow) }) {
		t.Fatal("dropping the flow's bindings did not panic: the test's broken binding was not reached")
	}
	registrarPanicked(t, before, "as the flow's bindings were dropped")
	registrarLockFree(t, a, "as a flow's bindings were dropped")

	before = safe.Panics()
	flow.Close()
	for deadline := time.Now().Add(5 * time.Second); safe.Panics() == before; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no panic counted on the flow's watcher as the flow closed")
		}
	}
	registrarPanicked(t, before, "on the flow's watcher")
	registrarLockFree(t, a, "on the flow's watcher")
}
