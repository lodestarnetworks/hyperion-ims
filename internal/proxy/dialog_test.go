package proxy_test

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// keeper is a record-routing proxy that keeps the dialog of the first
// answered INVITE and notes the CSeq of subsequent requests.
type keeper struct {
	mu  sync.Mutex
	d   *proxy.Dialog
	got chan struct{}
}

func (k *keeper) Name() string { return "keeper" }

func (k *keeper) OnRequest(r *proxy.Request) {
	if r.IsInDialog() {
		k.mu.Lock()
		d := k.d
		k.mu.Unlock()
		if d != nil {
			d.Seen(r.In, r.Out)
		}
		r.ForwardOrFail(proxy.Target{})
		return
	}
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if resp.StatusCode/100 == 2 && r.In.Method == sip.MethodInvite {
			k.mu.Lock()
			if k.d == nil {
				k.d = r.CaptureDialog(b, resp)
				close(k.got)
			}
			k.mu.Unlock()
		}
		return true
	}
	r.ForwardOrFail(proxy.Target{RecordRoute: true})
}

func (k *keeper) OnAck(a *proxy.Ack) { _ = a.Forward(proxy.Target{}) }

// TestTerminateDialog ends an answered call from the middle of its route
// set: each party must get a BYE that matches its own view of the dialog,
// through the hops on its side, with a CSeq above anything it has seen.
func TestTerminateDialog(t *testing.T) {
	tm := transport.NewManager(nil)
	tl := txn.NewLayer(tm, nil)
	tl.SetTimers(txn.Timers{T1: 50 * time.Millisecond, NoResponse: 2 * time.Second})
	eng := proxy.NewEngine(tl, tm, proxy.NewResolver(), nil)
	k := &keeper{got: make(chan struct{})}
	node := eng.NewNode(k, proxy.NodeConfig{NoResponse: 2 * time.Second})
	l, err := tm.Listen(transport.ListenerConfig{Name: "t", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0"), Workers: 2}, node.Handler())
	if err != nil {
		t.Fatal(err)
	}
	node.SetListeners([]*transport.Listener{l})
	t.Cleanup(tm.Close)
	px := l.LocalAddr()

	byes := make(chan *sip.Message, 4)
	// The caller sits behind an "upstream proxy" at its own address, the
	// callee behind a "downstream proxy" at its own address.
	caller := uas(t, func(tr *ua.Transport, m *sip.Message) {
		if m.Method == sip.MethodBye {
			byes <- m
		}
		tr.Respond(m, 200, "OK", "")
	})
	callee := uas(t, func(tr *ua.Transport, m *sip.Message) {
		switch m.Method {
		case sip.MethodInvite:
			r := sip.NewResponse(m, 200, "OK", "callee1")
			r.Headers = append(r.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: "<sip:downstream@" + tr.Local().String() + ";lr>"})
			for _, v := range m.GetAll(sip.HdrRecordRoute) {
				r.Headers = append(r.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: v})
			}
			r.Headers = append(r.Headers, sip.Header{Name: sip.HdrContact, Value: "<sip:bob@" + tr.Local().String() + ">"})
			_ = tr.Send(r, m.Recv.Src)
		case sip.MethodBye:
			byes <- m
			tr.Respond(m, 200, "OK", "")
		case sip.MethodAck:
		default:
			tr.Respond(m, 200, "OK", "")
		}
	})
	upstream := "<sip:upstream@" + caller.Local().String() + ";lr>"
	inv := request(sip.MethodInvite, "sip:bob@"+callee.Local().String(), 10)
	inv.Set(sip.HdrFrom, `"Alice" <sip:alice@home.test>;tag=a1`)
	inv.Set(sip.HdrTo, "<tel:+447700900102>")
	inv.Set(sip.HdrContact, "<sip:alice@"+caller.Local().String()+">")
	inv.Add(sip.HdrRecordRoute, upstream)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ok, err := caller.Do(ctx, inv, px, nil)
	if err != nil || ok.StatusCode != 200 {
		t.Fatalf("INVITE: %v %+v", err, ok)
	}
	<-k.got
	rr := ok.Values(sip.HdrRecordRoute)
	if len(rr) != 3 {
		t.Fatalf("Record-Route in the 2xx: %v", rr)
	}
	ours := rr[1]

	// Subsequent requests in both directions move each side's CSeq on.
	info := request("INFO", "sip:bob@"+callee.Local().String(), 11)
	info.Set(sip.HdrFrom, inv.Get(sip.HdrFrom))
	info.Set(sip.HdrTo, ok.Get(sip.HdrTo))
	info.Set(sip.HdrCallID, inv.CallID())
	info.Add(sip.HdrRoute, ours)
	info.Add(sip.HdrRoute, rr[0])
	if res, err := caller.Do(ctx, info, px, nil); err != nil || res.StatusCode != 200 {
		t.Fatalf("INFO from the caller: %v %+v", err, res)
	}
	back := request("INFO", "sip:alice@"+caller.Local().String(), 7)
	back.Set(sip.HdrFrom, ok.Get(sip.HdrTo))
	back.Set(sip.HdrTo, inv.Get(sip.HdrFrom))
	back.Set(sip.HdrCallID, inv.CallID())
	back.Add(sip.HdrRoute, ours)
	back.Add(sip.HdrRoute, upstream)
	if res, err := callee.Do(ctx, back, px, nil); err != nil || res.StatusCode != 200 {
		t.Fatalf("INFO from the callee: %v %+v", err, res)
	}

	k.mu.Lock()
	d := k.d
	k.mu.Unlock()
	a, b := node.Terminate(ctx, d, `SIP;cause=200;text="test"`, 2*time.Second)
	if a != 200 || b != 200 {
		t.Fatalf("BYE answers: caller %d, callee %d", a, b)
	}
	got := map[string]*sip.Message{}
	for i := 0; i < 2; i++ {
		select {
		case m := <-byes:
			got[m.Recv.Local.String()] = m
		case <-time.After(2 * time.Second):
			t.Fatal("a party got no BYE")
		}
	}
	toCallee, toCaller := got[callee.Local().String()], got[caller.Local().String()]
	if toCallee == nil || toCaller == nil {
		t.Fatalf("BYEs went to %v", got)
	}
	check := func(name string, m *sip.Message, ruri, route, fromTag, toTag string, cseq uint32) {
		t.Helper()
		n, meth, _ := m.CSeq()
		routes := m.Values(sip.HdrRoute)
		if m.RequestURI != ruri || len(routes) != 1 || routes[0] != route || m.FromTag() != fromTag || m.ToTag() != toTag ||
			n != cseq || meth != sip.MethodBye || m.Get(sip.HdrReason) == "" {
			t.Errorf("BYE to the %s:\n%s", name, m)
		}
	}
	check("callee", toCallee, "sip:bob@"+callee.Local().String(), rr[0], "a1", "callee1", 12)
	check("caller", toCaller, "sip:alice@"+caller.Local().String(), upstream, "callee1", "a1", 8)
	if to, _ := toCaller.FromAddr(); to.URI.String() != "tel:+447700900102" {
		t.Errorf("BYE to the caller must come from the URI the caller called: %s", toCaller.Get(sip.HdrFrom))
	}
}
