package app

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// CORE-R1, LIVE-9, TEST-R1: a cluster node whose SIP listeners are on
// another address than its gossip address (a separate signalling
// network) is the core once it is heard from, and stays the core across a
// restart of this node, before it is heard from again: its terminating
// requests through the P-CSCF's Path and its NOTIFYs in the P-CSCF's reg
// event subscriptions are the core's. An address no node was heard from
// with is not the core.
func TestClusterCoreSourcesKept(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	const coreSIP = "127.0.0.71"
	sipAddr := netip.MustParseAddr(coreSIP)
	core := clusterNode(t, hss, "core-1", "s1", "core", 24871, nil, func(c *config.Config) {
		for i := range c.Listeners {
			c.Listeners[i].Address = strings.Replace(c.Listeners[i].Address, "127.0.0.1:", coreSIP+":", 1)
		}
	})
	edge := clusterNode(t, hss, "edge-1", "s1", "edge", 25871, core, func(c *config.Config) { c.PCSCF.Subscribe = true })
	for _, a := range []*App{core, edge} {
		eventuallyApp(t, a.Cluster.Name()+" sees the cluster", func() bool { return a.Cluster.Alive("core-1") && a.Cluster.Alive("edge-1") })
	}
	eventuallyApp(t, "the core node's SIP address counted as core once heard from", func() bool { return edge.Engine.CoreAddr(sipAddr) })

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pcscf := netip.MustParseAddrPort("127.0.0.1:25871")
	alice, err := ua.New(trustRaw(t, "127.0.0.72:0"), ua.Config{IMSI: "001010000000001", Domain: testDomain, K: testK, OPc: testOPc, PCSCF: pcscf})
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatalf("register through the edge: %v", err)
	}
	var held string
	eventuallyApp(t, "the edge's reg event subscription at the core", func() bool {
		held, _ = regEventHeld(edge, core, alice.IMPI, "tel:+"+alicePhone)
		return held != ""
	})

	// The core node stops, and the edge restarts while it is away.
	peer := core.Cluster.Addr()
	clusterDir := edge.Env.Cfg().ClusterDir()
	core.Close()
	edge.Close()
	if b, err := os.ReadFile(filepath.Join(clusterDir, coreSourcesFile)); err != nil || !strings.Contains(string(b), coreSIP) {
		t.Fatalf("the core node's SIP address not kept: %v %s", err, b)
	}
	kept := restartNode(t, edge, peer)
	if kept.Cluster.Alive("core-1") {
		t.Fatal("the core node is up")
	}
	if !kept.Engine.CoreAddr(sipAddr) {
		t.Fatal("after a restart, the core node's SIP address is not the core until the node is heard from")
	}
	if kept.Engine.CoreAddr(netip.MustParseAddr("127.0.0.73")) {
		t.Fatal("an address no node had is the core")
	}
	from := trustRaw(t, coreSIP+":0")
	seen := make(chan *sip.Message, 2)
	alice.SetOnInvite(func(d *ua.Dialog, m *sip.Message) (int, []byte) {
		seen <- m
		return 486, nil
	})
	terminating := func() *sip.Message {
		inv := trustRequest(sip.MethodInvite, alice.Contact,
			sip.Header{Name: sip.HdrRoute, Value: "<sip:term@" + pcscf.String() + ";lr>"},
			sip.Header{Name: sip.HdrFrom, Value: "<sip:+" + bobPhone + "@" + testDomain + ">;tag=core"},
			sip.Header{Name: sip.HdrTo, Value: "<sip:+" + alicePhone + "@" + testDomain + ">"},
			sip.Header{Name: sip.HdrCallID, Value: sip.NewCallID("")},
			sip.Header{Name: sip.HdrCSeq, Value: "1 INVITE"},
			sip.Header{Name: sip.HdrContact, Value: "<sip:bob@" + coreSIP + ":5060>"},
			sip.Header{Name: sip.HdrRecordRoute, Value: "<sip:" + coreSIP + ":24872;lr;term>"},
			sip.Header{Name: sip.HdrPAssertedIdentity, Value: "<sip:+" + bobPhone + "@" + testDomain + ";user=phone>"})
		inv.SetBody("application/sdp", alice.SDP(40000))
		return inv
	}
	res, err := from.Do(ctx, terminating(), pcscf, nil)
	if err != nil || res.StatusCode != 486 {
		t.Fatalf("a terminating INVITE from the core node: %v %+v, want the handset's 486", err, res)
	}
	select {
	case <-seen:
	case <-time.After(2 * time.Second):
		t.Fatal("the terminating INVITE from the core node never reached the handset")
	}
	callID, tag := "", ""
	for _, u := range kept.P.UEs("") {
		if u.IMPI == alice.IMPI && u.RegDialog != nil {
			callID, tag = u.RegDialog.CallID, u.RegDialog.Tag
		}
	}
	if callID != held {
		t.Fatalf("the edge's reg event subscription %q was not restored (%q)", held, callID)
	}
	notify := trustRequest(sip.MethodNotify, "sip:"+pcscf.String(),
		sip.Header{Name: sip.HdrFrom, Value: "<" + alice.IMPU + ">;tag=notifier"},
		sip.Header{Name: sip.HdrTo, Value: "<sip:" + pcscf.String() + ">;tag=" + tag},
		sip.Header{Name: sip.HdrCallID, Value: callID}, sip.Header{Name: sip.HdrCSeq, Value: "9 NOTIFY"},
		sip.Header{Name: sip.HdrEvent, Value: "reg"}, sip.Header{Name: sip.HdrSubscriptionState, Value: "active;expires=600"})
	if res, err := from.Do(ctx, notify, pcscf, nil); err != nil || res.StatusCode != 200 {
		t.Fatalf("a NOTIFY from the core node in the edge's subscription: %v %+v, want 200", err, res)
	}

	// With nothing kept (the first start of a version that keeps it), the
	// node is not the core until it is heard from: sip_guard.trusted is
	// what covers that start.
	kept.Close()
	if err := os.Remove(filepath.Join(clusterDir, coreSourcesFile)); err != nil {
		t.Fatal(err)
	}
	unknown := restartNode(t, kept, peer)
	if unknown.Engine.CoreAddr(sipAddr) {
		t.Fatal("a node never heard from is the core")
	}
	res, err = from.Do(ctx, terminating(), pcscf, nil)
	if err != nil || res.StatusCode != 403 {
		t.Fatalf("a terminating INVITE from a node never heard from: %v %+v, want 403", err, res)
	}
	select {
	case <-seen:
		t.Fatal("a terminating INVITE from a node never heard from reached the handset")
	default:
	}
}
