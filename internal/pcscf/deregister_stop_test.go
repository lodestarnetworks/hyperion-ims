package pcscf

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/n5"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Feed the same successful reply as a handset deregistration. An immediate
// process exit would discard any timer left behind after Stop returns.
func withdrawBinding(t *testing.T, p *PCSCF, u *UE) {
	t.Helper()
	in := &sip.Message{Recv: &sip.RecvInfo{Src: u.Src}}
	in.Add(sip.HdrContact, "<"+u.Contact+">;expires=0")
	in.Add(sip.HdrAuthorization, "Digest username=\""+u.IMPI+"\", response=\"ok\"")
	p.on200(&proxy.Request{In: in}, &sip.Message{StatusCode: 200}, false, nil, false)
	if n, _ := p.Count(); n != 0 {
		t.Fatalf("still registered after deregistration, got %d contacts", n)
	}
}

func TestDeregisterStop(t *testing.T) {
	t.Run("Rx", func(t *testing.T) {
		p, peer := mixedEdge(t)
		p.stop = make(chan struct{})
		bind := func(sid string) *UE {
			u := acceptBinding(p, "192.0.2.10:5555", "sip:a@192.0.2.10:5555", "a", true)
			peer.answer <- sid
			p.afterRegistration(u, copyUE(u), true, false)
			if u.RxSession != "rx|"+sid {
				t.Fatal("wrong initial session")
			}
			return u
		}
		old := bind("old")
		withdrawBinding(t, p, old)
		next := bind("new")
		p.Stop(filepath.Join(t.TempDir(), "phones.json"))
		select {
		case sid := <-peer.stop:
			if sid != "old" {
				t.Fatalf("released %s, want old only", sid)
			}
		default:
			t.Fatal("Stop returned with the deregistered phone's Rx session still open")
		}
		if _, ok := p.rxMap.Load("rx|old"); ok || len(peer.stop) != 0 || p.PolicyPending() {
			t.Fatal("old grant remains, duplicate release, or unfinished release at stop")
		}
		if owner, ok := p.rxMap.Load("rx|new"); !ok || owner != next || next.RxSession != "rx|new" {
			t.Fatal("the new registration lost its signalling session")
		}
	})

	t.Run("N5", func(t *testing.T) {
		p, lte := mixedEdge(t)
		p.stop = make(chan struct{})
		var deletes atomic.Int32
		const collection = "/npcf-policyauthorization/v1/app-sessions"
		mux := http.NewServeMux()
		mux.HandleFunc("POST "+collection, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", collection+"/old")
			w.WriteHeader(http.StatusCreated)
		})
		mux.HandleFunc("POST "+collection+"/old/delete", func(w http.ResponseWriter, _ *http.Request) {
			deletes.Add(1)
			w.WriteHeader(http.StatusNoContent)
		})
		srv := httptest.NewUnstartedServer(mux)
		proto := new(http.Protocols)
		proto.SetUnencryptedHTTP2(true)
		srv.Config.Protocols = proto
		srv.Start()
		defer srv.Close()
		p.N5.Configure(n5.Config{PCF: srv.URL, NotifyURI: "http://edge.test", Timeout: time.Second})
		u := acceptBinding(p, "[2001:db8::2]:5000", "sip:b@[2001:db8::2]:5000", "b", true)
		p.afterRegistration(u, copyUE(u), true, false)
		if !strings.HasPrefix(u.RxSession, "n5|") || p.N5.Sessions() != 1 {
			t.Fatal("N5 session was not granted")
		}
		withdrawBinding(t, p, u)
		p.Stop(filepath.Join(t.TempDir(), "phones.json"))
		if deletes.Load() != 1 || p.N5.Sessions() != 0 || p.PolicyPending() || len(lte.stop) != 0 {
			t.Fatalf("at stop, N5 deletions=%d sessions=%d pending=%v Rx releases=%d", deletes.Load(), p.N5.Sessions(), p.PolicyPending(), len(lte.stop))
		}
	})
}

// Simulate a busy but reachable policy server to catch fire-and-forget fixes.
type delayedDeregistrationRx struct {
	*subscriptionRx
	answerSTR <-chan struct{}
}

func (r delayedDeregistrationRx) STR(ctx context.Context, sid string, _ uint32) error {
	r.stop <- sid
	select {
	case <-r.answerSTR:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestDeregisterStopWaits(t *testing.T) {
	p, peer := mixedEdge(t)
	p.stop = make(chan struct{})
	answer := make(chan struct{}, 1)
	defer close(answer)
	p.Rx = delayedDeregistrationRx{peer, answer}
	u := acceptBinding(p, "192.0.2.10:5555", "sip:a@192.0.2.10:5555", "a", true)
	peer.answer <- "old"
	p.afterRegistration(u, copyUE(u), true, false)
	withdrawBinding(t, p, u)
	path := filepath.Join(t.TempDir(), "phones.json")
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.Stop(path)
	}()
	select {
	case <-done:
		t.Fatal("stopped without releasing the old session")
	case <-time.After(2 * time.Second):
		t.Fatal("still relying on the delayed release timer during shutdown")
	case sid := <-peer.stop:
		if sid != "old" {
			t.Fatalf("unexpected release %s", sid)
		}
	}
	select {
	case <-done:
		t.Fatal("stopped before the policy server answered")
	case <-time.After(40 * time.Millisecond):
	}
	answer <- struct{}{}
	select {
	case <-done:
		if p.PolicyPending() {
			t.Fatal("policy request unfinished at stop")
		}
	case <-time.After(time.Second):
		t.Fatal("still waiting after the policy server answered")
	}
}

func TestDeregisterStopOwnership(t *testing.T) {
	p, peer := mixedEdge(t)
	p.stop = make(chan struct{})
	bind := func() *UE {
		u := acceptBinding(p, "192.0.2.10:5555", "sip:a@192.0.2.10:5555", "a", true)
		peer.answer <- "reused"
		p.afterRegistration(u, copyUE(u), true, false)
		return u
	}
	old := bind()
	withdrawBinding(t, p, old)
	current := bind()
	until := p.FlushDeregistered()
	if _, ok := p.withdrawn[old]; ok || old.RxSession != "" {
		t.Fatal("withdrawn grant still queued")
	}
	if owner, ok := p.rxMap.Load("rx|reused"); !ok || owner != current || len(peer.stop) != 0 {
		t.Fatal("released the replacement's grant")
	}
	withdrawBinding(t, p, current)
	if again := p.FlushDeregistered(); !again.Equal(until) {
		t.Fatal("extended shutdown deadline")
	}
	p.Stop(filepath.Join(t.TempDir(), "phones.json"))
	p.release(old, "timer")
	p.release(current, "timer")
	if len(peer.stop) != 1 || <-peer.stop != "reused" || p.PolicyPending() {
		t.Fatal("missing or repeated release")
	}
}
