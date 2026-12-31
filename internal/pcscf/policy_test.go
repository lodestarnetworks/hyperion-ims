package pcscf

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/n5"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func mixedEdge(t *testing.T) (*PCSCF, *subscriptionRx) {
	t.Helper()
	c := config.Default()
	c.PCSCF.Rx = config.Rx{Enabled: true, Interface: "mixed", PCF: "http://pcf.test", NotifyListen: "127.0.0.1:7778", NotifyURI: "http://edge.test", LTEPools: []string{"192.0.2.0/24"}, NRPools: []string{"2001:db8::/32"}}
	c.PCSCF.OwnAddresses = true
	c.PCSCF.Subscribe = false
	pools, err := c.PCSCF.Rx.AccessPools()
	if err != nil {
		t.Fatal(err)
	}
	client := &subscriptionRx{make(chan string, 8), make(chan string, 8), make(chan string, 8)}
	return &PCSCF{Env: core.NewEnv(c, nil, nil, events.NewBus(16), nil), mixed: true, pools: pools, ues: newTable(), Rx: client, N5: n5.New(n5Config(c), nil)}, client
}

func acceptBinding(p *PCSCF, src, contact, sub string, authenticated bool) *UE {
	in := &sip.Message{Recv: &sip.RecvInfo{Src: netip.MustParseAddrPort(src)}}
	in.Add(sip.HdrContact, "<"+contact+">")
	if authenticated {
		in.Add(sip.HdrAuthorization, fmt.Sprintf(`Digest username="%s", response="ok"`, sub))
	}
	in.Add(sip.HdrPAccessNetworkInfo, "3GPP-NR-FDD")
	reply := &sip.Message{StatusCode: 200}
	reply.Add(sip.HdrContact, "<"+contact+">;expires=600")
	reply.Add(sip.HdrPAssociatedURI, "<sip:"+sub+"@ims.test>")
	p.on200(&proxy.Request{In: in}, reply, false, nil, false)
	return p.ues.byContact[contactKey(contact)]
}

func TestMixedPolicyAccessAndRefreshOwnership(t *testing.T) {
	p, f := mixedEdge(t)
	const contact = "sip:dev@192.0.2.10:5555"
	const ip = "192.0.2.10:5555"
	for _, u := range []*UE{nil, acceptBinding(p, ip, contact, "a", false), acceptBinding(p, "198.51.100.1:5555", contact, "a", true)} {
		if _, _, err := p.authorise(t.Context(), u, &rx.AAR{UE: netip.MustParseAddr("192.0.2.10")}); !errors.Is(err, errAccess) {
			t.Fatal("missing or unauthenticated access accepted")
		}
	}
	a := acceptBinding(p, ip, contact, "a", true)
	if a.PolicyAccess != "rx" {
		t.Fatal("handset header influenced policy")
	}
	if _, _, err := p.authorise(t.Context(), a, &rx.AAR{UE: a.Src.Addr(), Update: true, SessionID: "n5|other"}); !errors.Is(err, errAccess) {
		t.Fatal("wrong backend")
	}
	if len(f.start) > 0 {
		t.Fatal("unexpected request")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := p.authorise(ctx, a, &rx.AAR{UE: a.Src.Addr()}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation ignored")
	}
	<-f.start
	done := make(chan struct{})
	go func() { p.afterRegistration(a, copyUE(a), true, false); close(done) }()
	select {
	case <-f.start:
	case <-time.After(time.Second):
		t.Fatal("missing initial AAR")
	}
	b := acceptBinding(p, ip, contact, "b", true)
	f.answer <- "old"
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("late answer blocked")
	}
	select {
	case sid := <-f.stop:
		if sid != "old" {
			t.Fatal("wrong release")
		}
	case <-time.After(time.Second):
		t.Fatal("orphaned after address reuse")
	}
	if p.currentPolicy(a) || !p.currentPolicy(b) {
		t.Fatal("old binding retained")
	}
	f.answer <- "new"
	p.afterRegistration(b, copyUE(b), true, false)
	p.callbacks("n5").OnAbort("new", 0)
	p.callbacks("rx").OnAbort("old", 0)
	if b.RxSession != "rx|new" {
		t.Fatal("late or wrong-peer callback ended a new subscription")
	}
	next := acceptBinding(p, "[2001:db8::8]:5555", contact, "b", true)
	if next == b || next.PolicyAccess != "n5" || next.RxSession != "" {
		t.Fatal("old access or session carried across transition")
	}
	select {
	case sid := <-f.stop:
		if sid != "new" {
			t.Fatal("wrong release after move")
		}
	case <-time.After(time.Second):
		t.Fatal("lost release on access change")
	}
	if err := p.releasePolicy(t.Context(), "other|s"); !errors.Is(err, errAccess) {
		t.Fatal("ambiguous session released")
	}
}

func TestMixedPolicyRegistrationCheckpoint(t *testing.T) {
	p, _ := mixedEdge(t)
	a := acceptBinding(p, "192.0.2.10:5000", "sip:a@192.0.2.10:5000", "a", true)
	b := acceptBinding(p, "[2001:db8::2]:5000", "sip:b@[2001:db8::2]:5000", "b", true)
	a.RxSession = "rx|aaa"
	const sid = "n5-000000000000000000000001"
	const resource = "http://pcf.test/npcf-policyauthorization/v1/app-sessions/first"
	if !p.N5.Restore(sid, resource) {
		t.Fatal("resource")
	}
	b.RxSession = "n5|" + sid
	path := filepath.Join(t.TempDir(), "ue.json")
	if err := p.SaveFile(path); err != nil {
		t.Fatal(err)
	}
	fresh, _ := mixedEdge(t)
	n, err := fresh.LoadFile(path)
	if n != 2 || err != nil || fresh.N5.Resource(sid) != resource {
		t.Fatalf("restored %d: %v", n, err)
	}
	for _, u := range fresh.UEs("") {
		if !strings.HasPrefix(u.RxSession, u.PolicyAccess+"|") || !fresh.currentPolicy(&u) {
			t.Fatal("lost access binding")
		}
		if _, ok := fresh.rxMap.Load(u.RxSession); !ok {
			t.Fatal("lost callback ownership")
		}
	}
	fresh.callbacks("n5").OnReAuth("aaa", []uint32{rx.ActionLossOfBearer})
	if _, ok := fresh.rxMap.Load("rx|aaa"); !ok {
		t.Fatal("N5 callback removed LTE session")
	}
	fresh.callbacks("rx").OnAbort("aaa", 0)
	if _, ok := fresh.rxMap.Load("rx|aaa"); ok {
		t.Fatal("LTE callback missed restored session")
	}
	stale, _ := mixedEdge(t)
	cfg := stale.Cfg().Clone()
	cfg.PCSCF.Rx.PCF = "http://other.test"
	stale.Env.SetConfig(cfg)
	if _, err := stale.LoadFile(path); err != nil {
		t.Fatal(err)
	}
	if stale.N5.Sessions() != 0 || stale.ues.byContact[b.ContactKey].RxSession != "" {
		t.Fatal("checkpoint rebound to a new peer")
	}
}

// A negative or missing PCF answer is never permission to try the PCRF.
func TestMixedPolicyPeerFailure(t *testing.T) {
	p, lte := mixedEdge(t)
	var creates, deletes atomic.Int32
	const collection = "/npcf-policyauthorization/v1/app-sessions"
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+collection, func(w http.ResponseWriter, r *http.Request) {
		switch creates.Add(1) {
		case 1:
			w.WriteHeader(http.StatusForbidden)
		case 2:
			<-r.Context().Done()
		default:
			w.Header().Set("Location", collection+"/ok")
			w.WriteHeader(http.StatusCreated)
		}
	})
	mux.HandleFunc("POST "+collection+"/ok/delete", func(w http.ResponseWriter, r *http.Request) {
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
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	initial := &rx.AAR{UE: u.Src.Addr(), Signalling: true}
	if _, res, err := p.authorise(ctx, u, initial); err != nil || res.Success() {
		t.Fatalf("refusal %v %v", res, err)
	}
	if _, _, err := p.authorise(ctx, u, initial); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout %v", err)
	}
	if len(lte.start) != 0 || p.N5.Sessions() != 0 {
		t.Fatal("failed request fell back or retained resources")
	}
	p.afterRegistration(u, copyUE(u), true, false)
	raw, ok := strings.CutPrefix(u.RxSession, "n5|")
	if !ok || p.N5.Sessions() != 1 {
		t.Fatal("no session after peer recovered")
	}
	for range 2 {
		p.callbacks("n5").OnReAuth(raw, []uint32{rx.ActionLossOfBearer})
	}
	if deletes.Load() != 1 || p.N5.Sessions() != 0 || u.RxSession != "" || len(lte.start)+len(lte.stop) != 0 {
		t.Fatal("loss did not release exactly one PCF resource")
	}
	for _, outcome := range []string{"accepted", "error", "rejected"} {
		if p.M.Policy.With("n5", "signalling", outcome).Value() != 1 {
			t.Fatalf("wrong outcome count for %s", outcome)
		}
	}
	p.afterRegistration(u, copyUE(u), true, false)
	raw, ok = strings.CutPrefix(u.RxSession, "n5|")
	if !ok {
		t.Fatal("missing second session")
	}
	p.callbacks("n5").OnReAuth(raw, []uint32{rx.ActionFailedAllocation})
	if deletes.Load() != 2 || u.RxSession != "" || p.N5.Sessions() != 0 || p.M.Policy.With("n5", "allocation", "failed").Value() != 1 {
		t.Fatal("failed PCF allocation remained attached")
	}
	// Simulate a termination after the HTTP response but before local
	// registration ownership is stored. The post-attach check must see it.
	sid, answer, err := p.authorise(ctx, u, initial)
	if err != nil || !answer.Success() {
		t.Fatal("missing final create")
	}
	if err := p.releasePolicy(ctx, sid); err != nil {
		t.Fatal(err)
	}
	u.RxSession = sid
	p.rxMap.Store(sid, u)
	p.checkAllocation(sid)
	if u.RxSession != "" {
		t.Fatal("late attachment resurrected a terminated session")
	}
}
