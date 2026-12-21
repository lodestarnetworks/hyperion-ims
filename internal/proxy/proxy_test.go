package proxy_test

import (
	"context"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/relay"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// lab starts a record-routing relay on an ephemeral UDP port.
func lab(t *testing.T, noResponse time.Duration) netip.AddrPort {
	t.Helper()
	tm := transport.NewManager(nil)
	tl := txn.NewLayer(tm, nil)
	tl.SetTimers(txn.Timers{T1: 50 * time.Millisecond, NoResponse: noResponse})
	eng := proxy.NewEngine(tl, tm, proxy.NewResolver(), nil)
	node := eng.NewNode(relay.Relay{}, proxy.NodeConfig{NoResponse: noResponse, Send100: true})
	l, err := tm.Listen(transport.ListenerConfig{Name: "t", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0"), Workers: 2}, node.Handler())
	if err != nil {
		t.Fatal(err)
	}
	node.SetListeners([]*transport.Listener{l})
	t.Cleanup(tm.Close)
	return l.LocalAddr()
}

// uas answers with a scripted behaviour.
func uas(t *testing.T, behave func(tr *ua.Transport, m *sip.Message)) *ua.Transport {
	t.Helper()
	tr, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tr.SetHandler(func(m *sip.Message) { behave(tr, m) })
	t.Cleanup(tr.Close)
	return tr
}

func request(method, ruri string, cseq int) *sip.Message {
	m := &sip.Message{Method: method, RequestURI: ruri}
	m.Headers = []sip.Header{{Name: sip.HdrMaxForwards, Value: "70"}, {Name: sip.HdrFrom, Value: "<sip:a@127.0.0.1>;tag=f1"},
		{Name: sip.HdrTo, Value: "<" + ruri + ">"}, {Name: sip.HdrCallID, Value: sip.NewCallID("test")},
		{Name: sip.HdrCSeq, Value: strconv.Itoa(cseq) + " " + method}, {Name: sip.HdrContact, Value: "<sip:a@127.0.0.1>"}}
	return m
}

func respondVia(tr *ua.Transport, m *sip.Message, code int, tag string, extra ...sip.Header) {
	r := sip.NewResponse(m, code, "", tag)
	r.Headers = append(r.Headers, extra...)
	v, _ := m.TopVia()
	ip, _ := netip.ParseAddr(v.HostAddrStr())
	_ = tr.Send(r, netip.AddrPortFrom(ip, uint16(v.PortOrDefault())))
}

func TestRelayOptionsAndRecordRoute(t *testing.T) {
	px := lab(t, 2*time.Second)
	seenCh := make(chan *sip.Message, 4)
	srv := uas(t, func(tr *ua.Transport, m *sip.Message) {
		seenCh <- m
		respondVia(tr, m, 200, "u1")
	})
	cli, _ := ua.Listen("127.0.0.1:0")
	defer cli.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	res, err := cli.Do(ctx, request(sip.MethodOptions, "sip:b@"+srv.Local().String(), 1), px, nil)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("OPTIONS: %v %+v", err, res)
	}
	var seen *sip.Message
	select {
	case seen = <-seenCh:
	default:
	}
	if seen == nil || seen.MaxForwards() != 69 || seen.Count(sip.HdrVia) != 2 || !seen.Has(sip.HdrRecordRoute) {
		t.Fatalf("relayed request lacks proxy processing: %s", seen)
	}
	if res.Count(sip.HdrVia) != 1 {
		t.Fatalf("proxy Via not removed from the response")
	}
}

func TestInviteFailureIsForwardedAndAcked(t *testing.T) {
	px := lab(t, 2*time.Second)
	acked := make(chan struct{}, 1)
	srv := uas(t, func(tr *ua.Transport, m *sip.Message) {
		switch m.Method {
		case sip.MethodInvite:
			respondVia(tr, m, 180, "u2")
			respondVia(tr, m, 486, "u2")
		case sip.MethodAck:
			acked <- struct{}{}
		}
	})
	cli, _ := ua.Listen("127.0.0.1:0")
	defer cli.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var provisional []int
	res, err := cli.Do(ctx, request(sip.MethodInvite, "sip:b@"+srv.Local().String(), 1), px, func(r *sip.Message) { provisional = append(provisional, r.StatusCode) })
	if err != nil || res.StatusCode != 486 {
		t.Fatalf("INVITE: %v %+v", err, res)
	}
	if len(provisional) == 0 || provisional[0] != 100 {
		t.Fatalf("expected 100 Trying from the proxy, got %v", provisional)
	}
	select {
	case <-acked:
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not ACK the 486 hop-by-hop")
	}
}

func TestCancelPropagates(t *testing.T) {
	px := lab(t, 5*time.Second)
	gotCancel := make(chan struct{}, 1)
	var mu sync.Mutex
	var invite *sip.Message
	srv := uas(t, func(tr *ua.Transport, m *sip.Message) {
		switch m.Method {
		case sip.MethodInvite:
			mu.Lock()
			invite = m
			mu.Unlock()
			respondVia(tr, m, 180, "u3")
		case sip.MethodCancel:
			respondVia(tr, m, 200, "u3")
			mu.Lock()
			inv := invite
			mu.Unlock()
			respondVia(tr, inv, 487, "u3")
			gotCancel <- struct{}{}
		}
	})
	cli, _ := ua.Listen("127.0.0.1:0")
	defer cli.Close()
	inv := request(sip.MethodInvite, "sip:b@"+srv.Local().String(), 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan *sip.Message, 1)
	ringing := make(chan struct{}, 1)
	go func() {
		res, _ := cli.Do(ctx, inv, px, func(r *sip.Message) {
			if r.StatusCode == 180 {
				ringing <- struct{}{}
			}
		})
		done <- res
	}()
	select {
	case <-ringing:
	case <-time.After(3 * time.Second):
		t.Fatal("no 180")
	}
	c := &sip.Message{Method: sip.MethodCancel, RequestURI: inv.RequestURI}
	c.Headers = append([]sip.Header{{Name: sip.HdrVia, Value: inv.First(sip.HdrVia)}}, sip.Header{Name: sip.HdrMaxForwards, Value: "70"},
		sip.Header{Name: sip.HdrFrom, Value: inv.Get(sip.HdrFrom)}, sip.Header{Name: sip.HdrTo, Value: inv.Get(sip.HdrTo)},
		sip.Header{Name: sip.HdrCallID, Value: inv.CallID()}, sip.Header{Name: sip.HdrCSeq, Value: "1 CANCEL"})
	_ = cli.Send(c, px)
	select {
	case <-gotCancel:
	case <-time.After(3 * time.Second):
		t.Fatal("CANCEL not propagated downstream")
	}
	select {
	case res := <-done:
		if res == nil || res.StatusCode != 487 {
			t.Fatalf("expected 487 upstream, got %+v", res)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no final response after CANCEL")
	}
}

func TestNoResponseGives408(t *testing.T) {
	px := lab(t, 600*time.Millisecond)
	srv := uas(t, func(tr *ua.Transport, m *sip.Message) {}) // silent
	cli, _ := ua.Listen("127.0.0.1:0")
	defer cli.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	start := time.Now()
	res, err := cli.Do(ctx, request(sip.MethodMessage, "sip:b@"+srv.Local().String(), 1), px, nil)
	if err != nil || res.StatusCode != 408 {
		t.Fatalf("expected 408, got %v %+v", err, res)
	}
	if el := time.Since(start); el < 500*time.Millisecond || el > 3*time.Second {
		t.Fatalf("408 after %s; the no-response timer should govern", el)
	}
}
