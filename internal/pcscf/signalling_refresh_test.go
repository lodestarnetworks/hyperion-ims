package pcscf

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

type subscriptionRx struct{ start, answer, stop chan string }

func (f *subscriptionRx) AAR(ctx context.Context, a *rx.AAR) (string, rx.Result, error) {
	f.start <- a.Subscriber
	select {
	case sid := <-f.answer:
		return sid, rx.Result{Code: 2001}, nil
	case <-ctx.Done():
		return "", rx.Result{}, ctx.Err()
	}
}
func (f *subscriptionRx) STR(_ context.Context, sid string, _ uint32) error {
	f.stop <- sid
	return nil
}

func TestSignallingRefreshOwnership(t *testing.T) {
	c := config.Default()
	c.PCSCF.Rx = config.Rx{Enabled: true}
	f := &subscriptionRx{make(chan string, 4), make(chan string, 4), make(chan string, 4)}
	p := &PCSCF{Env: core.NewEnv(c, nil, nil, events.NewBus(16), nil), ues: newTable(), Rx: f}
	const contact = "sip:a@192.0.2.1:4101"
	addr := netip.MustParseAddrPort("192.0.2.1:4100")
	refresh := func(protected bool) {
		m := &sip.Message{Recv: &sip.RecvInfo{Src: addr}}
		m.Add(sip.HdrContact, "<"+contact+">")
		r := &sip.Message{StatusCode: 200}
		r.Add(sip.HdrContact, "<"+contact+">;expires=3600")
		r.Add(sip.HdrPAssociatedURI, "<sip:a@example.test>")
		p.on200(&proxy.Request{In: m}, r, protected, nil, false)
	}
	refresh(true)
	key := contactKey(contact)
	u := p.ues.byContact[key]
	if u == nil || u.rxPending {
		t.Fatal("disabled signalling must not start AAR")
	}
	c = c.Clone()
	c.PCSCF.Rx.SignallingAAR = true
	p.Env.SetConfig(c)
	refresh(false)
	if u.rxPending {
		t.Fatal("clear refresh must not request another session")
	}
	refresh(true)
	select {
	case <-f.start:
	case <-time.After(time.Second):
		t.Fatal("missing protected refresh AAR")
	}
	refresh(true)
	f.answer <- "replacement"
	deadline := time.Now().Add(time.Second)
	for p.UEs("")[0].RxSession != "replacement" {
		if time.Now().After(deadline) {
			t.Fatal("session never installed")
		}
		time.Sleep(time.Millisecond)
	}
	refresh(true)
	old := &UE{ContactKey: key, Src: addr, RxSession: "old"}
	p.rxMap.Store("old", old)
	p.onAbort("old", 0)
	if u.RxSession != "replacement" || u.rxPending || old.RxSession != "" || len(f.start) > 0 {
		t.Fatal("duplicate AAR or stale abort affected current session")
	}
	p.onAbort("replacement", 0)
	if u.RxSession != "" || p.ues.byContact[key] != u {
		t.Fatal("retain-contact policy violated")
	}
	refresh(true)
	select {
	case <-f.start:
	case <-time.After(time.Second):
		t.Fatal("no fresh AAR after loss")
	}
	p.ues.mu.Lock()
	p.detachUEsLocked(addr.Addr(), key)
	p.ues.mu.Unlock()
	f.answer <- "orphan"
	select {
	case sid := <-f.stop:
		if sid != "orphan" {
			t.Fatal("wrong termination")
		}
	case <-time.After(time.Second):
		t.Fatal("orphan not terminated")
	}
	if len(p.UEs("")) != 0 {
		t.Fatal("withdrawn session reattached")
	}
}
