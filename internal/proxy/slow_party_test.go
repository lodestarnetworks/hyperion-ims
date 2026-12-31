package proxy_test

import (
	"context"
	"net/netip"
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

// TestSlowPartyAskedOnce: a phone takes longer to answer a text, or a request
// inside a call, than a node waits before it tries the next one of a pool. The
// first node is healthy and says so in time (100, RFC 4320), so the phone gets
// the request once, and the node is not taken for down.
func TestSlowPartyAskedOnce(t *testing.T) {
	const t1 = 100 * time.Millisecond
	start := func(names ...string) (*proxy.Engine, *proxy.Node) {
		tm := transport.NewManager(nil)
		t.Cleanup(func() { go tm.Close() })
		tl := txn.NewLayer(tm, nil)
		timers := txn.DefaultTimers()
		timers.T1 = t1
		tl.SetTimers(timers)
		eng := proxy.NewEngine(tl, tm, proxy.NewResolver(), nil)
		eng.FailoverTimeout.Store(int64(3 * t1))
		node := eng.NewNode(relay.Relay{}, proxy.NodeConfig{NoResponse: 10 * time.Second, Aliases: names})
		l, err := tm.Listen(transport.ListenerConfig{Name: "u", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, node.Handler())
		if err != nil {
			t.Fatal(err)
		}
		node.SetListeners([]*transport.Listener{l})
		return eng, node
	}
	at := func(n *proxy.Node) netip.AddrPort { return n.Listeners()[0].LocalAddr() }
	_, first := start("pool.test")
	_, second := start("pool.test")
	edge, entry := start()
	edge.Res.SetPools(func(host string, _ int, _, _ string) ([]transport.Target, bool) {
		return []transport.Target{{Proto: "UDP", Addr: at(first)}, {Proto: "UDP", Addr: at(second)}}, host == "pool.test"
	})
	phone, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer phone.Close()
	var mu sync.Mutex
	got := map[string]bool{} // by branch: a retransmission is no second request
	phone.SetHandler(func(m *sip.Message) {
		via, _ := m.TopVia()
		mu.Lock()
		again := got[via.Branch()]
		got[via.Branch()] = true
		mu.Unlock()
		if !again {
			time.Sleep(20 * t1)
			_ = phone.Send(sip.NewResponse(m, 200, "", "phone"), m.Recv.Src)
		}
	})
	cli, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	m := request(sip.MethodMessage, "sip:b@"+phone.Local().String(), 1)
	m.Prepend(sip.HdrRoute, "<sip:pool.test;lr>")
	res, err := cli.Do(ctx, m, at(entry), nil)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("the answer: %v %+v %s", err, res, res.Get(sip.HdrReason))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Errorf("the phone got the request %d times", len(got))
	}
	ts, err := edge.Res.ResolveKey(ctx, &sip.URI{Scheme: "sip", Host: "pool.test"}, "UDP", "k")
	if err != nil || len(ts) != 2 || ts[0].Addr != at(first) {
		t.Errorf("the healthy node was taken for down: %v %v", ts, err)
	}
}
