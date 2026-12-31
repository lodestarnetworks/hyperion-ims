package app

import (
	"context"
	"log/slog"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/relay"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestLostACKWaitsForTheNextHolder: a core that had the address of a trunk has
// failed, and with it the ACKs that had just gone there. An edge sends them to
// the next core when some core has the address, not before: it would be lost on
// the way out. What went there long before the failure has been dealt with, and an
// emergency call is left as it is.
func TestLostACKWaitsForTheNextHolder(t *testing.T) {
	const vip = "192.0.2.11"
	log := slog.New(slog.DiscardHandler)
	tm := transport.NewManager(log)
	t.Cleanup(tm.Close)
	a := &App{Log: log, TM: tm, TL: txn.NewLayer(tm, log)}
	a.Engine = proxy.NewEngine(a.TL, tm, proxy.NewResolver(), log)
	a.Engine.SetCore([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	a.Engine.KeepAcks(time.Minute)
	node := a.Engine.NewNode(relay.Relay{}, proxy.NodeConfig{})
	l, err := tm.Listen(transport.ListenerConfig{Name: "edge", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, node.Handler())
	if err != nil {
		t.Fatal(err)
	}
	node.SetListeners([]*transport.Listener{l})
	got := [2]chan string{make(chan string, 8), make(chan string, 8)}
	var cores [2]transport.Target
	for i := range got {
		tr, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		tr.SetHandler(func(m *sip.Message) { got[i] <- m.CallID() })
		cores[i] = transport.Target{Proto: "UDP", Addr: tr.Local()}
	}
	a.Engine.Res.SetPools(func(host string, _ int, _, _ string) ([]transport.Target, bool) { return cores[:], host == "core.pool" })
	send := func(id, dialled string) {
		m := &sip.Message{Method: sip.MethodAck, RequestURI: "sip:b@192.0.2.31", Headers: []sip.Header{
			{Name: sip.HdrVia, Value: "SIP/2.0/UDP 127.0.0.1:9;branch=" + sip.NewBranch()},
			{Name: sip.HdrRoute, Value: "<sip:core.pool;lr;orig>"}, {Name: sip.HdrRoute, Value: "<sip:" + vip + ":5080;lr;trunk=t;exit>"},
			{Name: sip.HdrFrom, Value: "<sip:a@x>;tag=1"}, {Name: sip.HdrTo, Value: "<sip:" + dialled + "@x>;tag=2"}, {Name: sip.HdrCallID, Value: id}, {Name: sip.HdrCSeq, Value: "1 ACK"}}}
		node.HandleAck(m)
		select {
		case at := <-got[0]:
			if at != id {
				t.Fatalf("%s came, not %s", at, id)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s did not reach the first core", id)
		}
	}
	send("long before", "b")
	time.Sleep(20 * time.Millisecond)
	before := time.Now()
	send("just before", "b")
	send("emergency", "999")
	core := func(i int, state string, held bool) cluster.Member {
		return cluster.Member{Name: "core-" + strconv.Itoa(i), State: state, Started: before.Add(-time.Hour), Seen: before.Add(ackMargin), Lost: before.Add(ackMargin),
			SIP:      map[string][]string{"scscf": {"udp:" + cores[i].Addr.String(), "udp:" + vip + ":5080"}},
			Floating: []failover.Claim{{Address: vip, Held: held}}}
	}
	seen := newGoneNodes()
	again := func(step string, members ...cluster.Member) (ids []string) {
		t.Helper()
		a.settleGone(append(members, cluster.Member{Name: "edge", Self: true, State: "alive"}), seen)
		for {
			select {
			case id := <-got[0]:
				t.Errorf("%s: the failed core got %s", step, id)
			case id := <-got[1]:
				ids = append(ids, id)
			case <-time.After(150 * time.Millisecond):
				return ids
			}
		}
	}
	if ids := again("nothing lost", core(0, "alive", true), core(1, "alive", false)); len(ids) > 0 {
		t.Errorf("nothing lost: the other core got %q", ids)
	}
	if ids := again("nobody has the address", core(0, "dead", true), core(1, "alive", false)); len(ids) > 0 {
		t.Errorf("before anybody has the address the next core got %q", ids)
	}
	if ids := again("the next holder", core(0, "dead", true), core(1, "alive", true)); len(ids) != 1 || ids[0] != "just before" {
		t.Errorf("the next holder got %q, want the ACK that was lost", ids)
	}
	if ids := again("later", core(0, "dead", true), core(1, "alive", true)); len(ids) > 0 {
		t.Errorf("later it got %q", ids)
	}
}

// TestACKAsItsCoreStops: the core that serves a call is stopped as planned in the
// moment the call is answered. The phone's ACK reaches it when it leaves requests
// to the others already. The edge sends it to the other core then.
func TestACKAsItsCoreStops(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	york := clusterNode(t, hss, "york-1", "york", "core", 24430, nil)
	bristol := clusterNode(t, hss, "bristol-1", "bristol", "core", 24440, york)
	edge := clusterNode(t, hss, "edge-1", "york", "edge", 25431, york)
	for _, a := range []*App{york, bristol, edge} {
		eventuallyApp(t, a.Cluster.Name()+" sees the cluster", func() bool {
			return a.Cluster.Alive("york-1") && a.Cluster.Alive("bristol-1") && a.Cluster.Alive("edge-1")
		})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var phones [2]*ua.UA
	for i := range phones {
		tr, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		phones[i], err = ua.New(tr, ua.Config{IMSI: "00101000000000" + strconv.Itoa(i+1), Domain: testDomain, K: testK, OPc: testOPc, PCSCF: netip.MustParseAddrPort("127.0.0.1:25431")})
		if err != nil {
			t.Fatal(err)
		}
		if err := phones[i].Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
	}
	eventuallyApp(t, "both phones known to both cores", func() bool {
		_, a, _ := york.S.Reg.Counts()
		_, b, _ := bristol.S.Reg.Counts()
		return a == 2 && b == 2
	})
	acked := make(chan *sip.Message, 4)
	phones[1].SetOnAck(func(m *sip.Message) { acked <- m })
	phones[1].SetOnInvite(func(*ua.Dialog, *sip.Message) (int, []byte) {
		york.S.Node.Leave() // as it does before it says goodbye
		return 200, pcmaSDP(40000)
	})
	d, res, err := phones[0].Call(ctx, "tel:+447700900102")
	if err != nil {
		t.Fatalf("the call: %v %s", err, statusOf(res))
	}
	select {
	case <-acked:
		t.Fatal("the stopping core passed the ACK on: the trial shows nothing")
	case <-time.After(100 * time.Millisecond):
	}
	go york.Close()
	select {
	case m := <-acked:
		if m.CallID() != d.CallID || m.Get(sip.HdrCSeq) != "1 ACK" {
			t.Errorf("the called phone got\n%s", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the called phone never got the ACK: it gives the call up after 32 s")
	}
	if bye, err := phones[0].Hangup(ctx, d); err != nil || bye.StatusCode != 200 {
		t.Errorf("hanging up: %v %s", err, statusOf(bye))
	}
}
