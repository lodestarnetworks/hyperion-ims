package app

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// mixedOldAddr is the address of the P-CSCF of the cluster's older node
// in TestTransferMixedCluster.
const mixedOldAddr = "127.0.0.215"

// mixedOld is a node of the cluster that runs a build from before the
// transfer proof: a cluster member that advertises a P-CSCF and never the
// proof (cluster.Member.TransferProof), and a handset registered through
// that P-CSCF, which answers the calls it is sent and sends its own
// REFERs as that P-CSCF passes them on, without a proof.
type mixedOld struct {
	cl      *cluster.Cluster
	tr      *ua.Transport
	rtp     *net.UDPConn
	got     *tasHVBox
	rung    chan string // each new call's Call-ID, once answered
	mu      sync.Mutex
	invites map[string]*sip.Message
}

func newMixedOld(t *testing.T, a *App) *mixedOld {
	t.Helper()
	tr, err := ua.Listen(mixedOldAddr + ":0")
	if err != nil {
		t.Skipf("cannot bind %s: %v", mixedOldAddr, err)
	}
	t.Cleanup(tr.Close)
	o := &mixedOld{tr: tr, rtp: rtpSocket(t), got: newTASHVBox(), rung: make(chan string, 8), invites: map[string]*sip.Message{}}
	tr.SetHandler(o.handle)
	dir := filepath.Join(t.TempDir(), "cluster")
	tok, err := cluster.NewToken(a.Cluster.Dir(), a.Cluster.Addr(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.Join(dir, "old-1", tok, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	cl, err := cluster.New(cluster.Options{Dir: dir, Node: "old-1", Site: "test", Listen: "127.0.0.1:0", Peers: []string{a.Cluster.Addr()},
		Heartbeat: 100 * time.Millisecond, DeadAfter: 3 * time.Second, Version: "older", Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	cl.SetLocal([]string{"pcscf"}, map[string][]string{"pcscf": {"udp:" + tr.Local().String()}}, nil, "")
	if err := cl.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cl.Stop)
	o.cl = cl
	eventuallyApp(t, "the older node in the cluster, its P-CSCF a core address", func() bool {
		m, ok := a.Cluster.Member("old-1")
		return ok && m.State == "alive" && len(m.SIP["pcscf"]) == 1 && !m.TransferProof && a.Engine.CoreAddr(netip.MustParseAddr(mixedOldAddr))
	})
	return o
}

// handle is the handset behind the older node's P-CSCF: it answers every
// INVITE (a new call record-routed through the S-CSCF and the TAS, as
// the INVITE was) and every other request.
func (o *mixedOld) handle(m *sip.Message) {
	o.got.put(m)
	switch m.Method {
	case sip.MethodAck:
	case sip.MethodInvite:
		tag, first := "", false
		if m.ToTag() == "" {
			tag = "old"
			o.mu.Lock()
			if _, ok := o.invites[m.CallID()]; !ok {
				o.invites[m.CallID()], first = m, true
			}
			o.mu.Unlock()
		}
		resp := sip.NewResponse(m, 200, "OK", tag)
		if tag != "" {
			for _, v := range m.Values(sip.HdrRecordRoute) {
				resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: v})
			}
		}
		resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrContact, Value: "<sip:handset@" + o.tr.Local().String() + ">"})
		resp.SetBody("application/sdp", pcmaSDP(o.rtp.LocalAddr().(*net.UDPAddr).Port))
		_ = o.tr.Send(resp, m.Recv.Src)
		if first {
			o.rung <- m.CallID()
		}
	default:
		o.tr.Respond(m, 200, "OK", "")
	}
}

// registerThrough makes the registration of a subscriber's handsets one
// through the older node's P-CSCF, as that node's S-CSCF shares it with
// the cluster: every binding reaches the handset behind that P-CSCF, by
// the Path the P-CSCF writes (its core listener's URI). This node may
// still be sharing its own copy of the registration, made a moment ago,
// whose later revision would win: the older node's is shared again until
// this node holds it.
func (o *mixedOld) registerThrough(t *testing.T, a *App, impu string) {
	t.Helper()
	rec, ok := a.S.Reg.Get(impu)
	if !ok || len(rec.Contacts) == 0 {
		t.Fatalf("%s is not registered", impu)
	}
	at := o.tr.Local().String()
	path := "<sip:term@" + at + ";lr>"
	for _, c := range rec.Contacts {
		c.URI, c.Path, c.PCSCF, c.Received = "sip:handset@"+at, []string{path}, mixedOldAddr, at
	}
	through := func() bool {
		cs, _, ok := a.S.Reg.Contacts(impu)
		return ok && len(cs) > 0 && !slices.ContainsFunc(cs, func(c registrar.Contact) bool { return !slices.Equal(c.Path, []string{path}) })
	}
	for range 5 {
		if _, err := o.cl.Put(NSReg, registrar.Key(rec), rec, time.Now().Add(10*time.Minute)); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
			if through() {
				return
			}
		}
	}
	t.Fatal("the registration through the older node did not reach this node")
}

// refer sends the handset's REFER in a call it answered, as the older
// node's P-CSCF passes it on: from the handset, with its tag, along the
// route set the call's INVITE gave, and without a proof.
func (o *mixedOld) refer(ctx context.Context, t *testing.T, callID, referTo string) (*sip.Message, error) {
	t.Helper()
	o.mu.Lock()
	inv := o.invites[callID]
	o.mu.Unlock()
	if inv == nil {
		t.Fatalf("no call %s at the older node", callID)
	}
	rr := inv.Values(sip.HdrRecordRoute)
	if len(rr) == 0 {
		t.Fatal("the INVITE has no Record-Route")
	}
	m := proxy.NewRequest(sip.MethodRefer, tasProofContact(t, inv), inv.Get(sip.HdrTo)+";tag=old", inv.Get(sip.HdrFrom), callID, 1)
	for _, r := range rr {
		m.Add(sip.HdrRoute, r)
	}
	m.Add(sip.HdrReferTo, referTo)
	m.Add(sip.HdrContact, "<sip:handset@"+o.tr.Local().String()+">")
	return o.tr.Do(ctx, m, tasProofHop(t, rr[0]), nil)
}

// mixedBorder is the trunk listener of TestTransferMixedCluster, for its
// carrier.
const mixedBorder = "127.0.0.4:26061"

// TestTransferMixedCluster (R11-LIVE-MIXED-CLUSTER-403): in a cluster
// whose other node runs a build from before the transfer proof, whose
// P-CSCF gives none, a subscriber registered through that node's P-CSCF
// still transfers calls: the handset's own REFER, without the proof, is
// carried out on its tags (202), counted and logged as a transfer
// without the proof; round 11 refused every such REFER (403). That
// node's handsets are the only exception: a REFER with swapped tags for a
// handset registered through this node is refused as before, and once
// the older node advertises the proof (as it does once upgraded), a REFER
// without one for its handsets is refused too. No configuration is
// needed: tas.transfer_proof is unset.
//
// V12A-2: the exception is for a REFER without any proof that comes from
// the subscriber's own side of the call. A handset of this node that
// sends one in the older node's subscriber's name, with the call's tags
// swapped, brings its own P-CSCF's proof, which names it: it is refused
// at its own entry (proof_other_identity), as is a swapped REFER for a
// handset registered through this node. A carrier that sends one, from
// the other side of the call, is refused (subscriber_unproven). Nobody
// is called, moved or released for either.
func TestTransferMixedCluster(t *testing.T) {
	ctr, err := ua.Listen("127.0.0.2:0")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2: %v", err)
	}
	t.Cleanup(ctr.Close)
	carrier, err := ua.New(ctr, ua.Config{IMSI: "441632960887", Domain: "carrier.example", Password: "fixture-password", PCSCF: netip.MustParseAddrPort(mixedBorder)})
	if err != nil {
		t.Fatal(err)
	}
	carrierRTP := udpOn(t, "127.0.0.2")
	carrier.MediaSDP = func(p int) []byte { return pcmaSDPAt("127.0.0.2", p, "sendrecv") }
	carrier.MediaPort = portOf(carrierRTP)
	a, newUE := startTASWithSubscribers(t, map[string]string{"001010000000004": davePhone}, func(cfg *config.Config) {
		cfg.Node.Name, cfg.Node.Site = "new-1", "test"
		cfg.Cluster = config.Cluster{Enabled: true, Listen: "127.0.0.1:0", Heartbeat: config.D(100 * time.Millisecond),
			DeadAfter: config.D(3 * time.Second), FailoverTimeout: config.D(time.Second)}
		if err := cluster.Init(cfg.ClusterDir(), "test", cfg.Node.Name); err != nil {
			t.Fatal(err)
		}
		// A carrier, through a trunk of its own, as
		// TestTransferCarrierTransfereeAtT has it.
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "carrier", Proto: "udp", Address: mixedBorder})
		cfg.SCSCF.Listeners = append(cfg.SCSCF.Listeners, "carrier")
		cfg.SCSCF.Media = "builtin"
		cfg.Media.Builtin.Address = "127.0.0.1"
		cfg.Media.Builtin.PortMin, cfg.Media.Builtin.PortMax = 47000, 47999
		cfg.Media.Builtin.Interfaces = []config.MediaInterface{{Name: "core", Address: "127.0.0.1"}, {Name: "external", Address: "127.0.0.4"}}
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: ctr.Local().String(), Listener: "carrier",
			Transport: "udp", AnchorMedia: true, InboundIPs: []string{"127.0.0.2/32"}, DialFormat: "e164", CLIFormat: "e164"}}
	})
	if a.Cluster == nil || a.Env.Cfg().TAS.TransferProof != "" {
		t.Fatal("not a cluster node with tas.transfer_proof unset")
	}
	if self := a.Cluster.Members()[0]; !self.Self || !self.TransferProof {
		t.Fatalf("this node does not advertise the proof: %+v", self)
	}
	old := newMixedOld(t, a)
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	carol, _ := newUE("001010000000003")
	newUE("001010000000004")
	old.registerThrough(t, a, "tel:+"+davePhone)
	atBob, atCarol := tasHVAnswer(bob), tasHVAnswer(carol)
	fromAlice, fromBob := tasHVWatch(alice), tasHVWatch(bob)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	toCarol := "<tel:+" + carolPhone + ">"

	// callDave is a call from Alice to Dave, answered by his handset
	// behind the older node's P-CSCF, and its Call-ID there.
	callDave := func(t *testing.T) (*ua.Dialog, string) {
		t.Helper()
		d, res, err := alice.Call(ctx, "tel:+"+davePhone)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("Alice's call to Dave: %v %+v", err, res)
		}
		select {
		case id := <-old.rung:
			return d, id
		case <-time.After(10 * time.Second):
			t.Fatal("the call did not reach Dave behind the older node's P-CSCF")
			return nil, ""
		}
	}
	// counted checks the REFERs counted as carried out and as refused
	// for want of the proof since allowed and refused.
	counted := func(t *testing.T, allowed, refused, wantAllowed, wantRefused float64) {
		t.Helper()
		if n := proofSubscriberAllowed(a) - allowed; n != wantAllowed {
			t.Errorf("%v transfers without the proof counted, want %v", n, wantAllowed)
		}
		if n := proofSubscriberRefused(a) - refused; n != wantRefused {
			t.Errorf("%v refusals for want of the proof counted, want %v", n, wantRefused)
		}
	}
	// rung is the Call-ID of a call answered by Dave's handset behind the
	// older node's P-CSCF.
	rung := func(t *testing.T) string {
		t.Helper()
		select {
		case id := <-old.rung:
			return id
		case <-time.After(10 * time.Second):
			t.Fatal("the call did not reach Dave behind the older node's P-CSCF")
			return ""
		}
	}

	t.Run("registered through the older node", func(t *testing.T) {
		d, callID := callDave(t)
		allowed, refused := proofSubscriberAllowed(a), proofSubscriberRefused(a)
		res, err := old.refer(ctx, t, callID, toCarol)
		if err != nil || res.StatusCode != 202 {
			t.Fatalf("Dave's REFER through the older node: %v %s, want 202", err, statusOf(res))
		}
		counted(t, allowed, refused, 1, 0)
		// Carried out as Dave's: Carol called in his name, Alice moved to
		// her, and Dave released.
		inv := atCarol.take(t, "", "Carol's INVITE")
		if pai := inv.Get(sip.HdrPAssertedIdentity); !strings.Contains(pai, davePhone) {
			t.Fatalf("P-Asserted-Identity at Carol %q, want Dave's", pai)
		}
		fromAlice.reinvites.take(t, d.CallID, "re-INVITE moving Alice")
		old.got.takeMethod(t, callID, sip.MethodBye, "BYE releasing Dave")
		cd := carol.Dialog(inv.CallID())
		if cd == nil {
			t.Fatal("Carol has no dialog")
		}
		if res, err := carol.Hangup(ctx, cd); err != nil || res.StatusCode != 200 {
			t.Fatalf("Carol's BYE: %v %s", err, statusOf(res))
		}
		fromAlice.byes.take(t, d.CallID, "BYE to Alice after Carol hung up")
	})

	t.Run("registered through this node", func(t *testing.T) {
		d, res, err := alice.Call(ctx, "tel:+"+bobPhone)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("Alice's call to Bob: %v %+v", err, res)
		}
		atBob.take(t, d.CallID, "Bob's INVITE")
		bd := bob.Dialog(d.CallID)
		if bd == nil {
			t.Fatal("Bob has no dialog")
		}
		allowed, refused, other := proofSubscriberAllowed(a), proofSubscriberRefused(a), proofOtherIdentity(a)
		// The REFER as Alice's handset would send it, sent by Bob along
		// his side of the call: his P-CSCF's proof names him.
		swapped := &ua.Dialog{CallID: bd.CallID, Local: bd.Remote, Remote: bd.Local, LocalTag: bd.RemoteTag, RemoteTag: bd.LocalTag,
			Target: bd.Target, RouteSet: bd.RouteSet, CSeq: 50, Ended: make(chan struct{})}
		res, err = bob.Send(ctx, swapped, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: toCarol})
		if err != nil || res.StatusCode != 403 {
			t.Fatalf("the swapped REFER: %v %s, want 403", err, statusOf(res))
		}
		counted(t, allowed, refused, 0, 0)
		if n := proofOtherIdentity(a) - other; n != 1 {
			t.Errorf("%v refusals of a proof for another identity counted, want 1", n)
		}
		atCarol.none(t, time.Second, "Carol was called for a refused REFER")
		if res, err := alice.Hangup(ctx, d); err != nil || res.StatusCode != 200 {
			t.Fatalf("the call goes on, and ends by Alice's BYE: %v %s", err, statusOf(res))
		}
		fromBob.byes.take(t, d.CallID, "Alice's BYE at Bob")
	})

	t.Run("this node's handset in the name of the older node's", func(t *testing.T) {
		d, callID := callDave(t)
		allowed, refused, other := proofSubscriberAllowed(a), proofSubscriberRefused(a), proofOtherIdentity(a)
		// The REFER as Dave's handset would send it, From Dave with his
		// tag, sent by Alice along her side of the call. Her P-CSCF's
		// proof names her: before V12A-2 her entry relayed it without the
		// proof, and Dave's carried it out on his tag (202).
		res, err := alice.Send(ctx, transferSwapped(d), sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: toCarol})
		if err != nil || res.StatusCode != 403 {
			t.Fatalf("Alice's REFER in Dave's name: %v %s, want 403", err, statusOf(res))
		}
		counted(t, allowed, refused, 0, 0)
		if n := proofOtherIdentity(a) - other; n != 1 {
			t.Errorf("%v refusals of a proof for another identity counted, want 1", n)
		}
		atCarol.none(t, time.Second, "Carol was called for a refused REFER")
		if fromAlice.reinvites.has(d.CallID, sip.MethodInvite) || fromAlice.byes.has(d.CallID, sip.MethodBye) {
			t.Fatal("Alice was moved or released")
		}
		if old.got.has(callID, sip.MethodBye) || old.got.has(callID, sip.MethodNotify) {
			t.Fatal("Dave was released or told of a transfer")
		}
		if res, err := alice.Hangup(ctx, d); err != nil || res.StatusCode != 200 {
			t.Fatalf("the call goes on, and ends by Alice's BYE: %v %s", err, statusOf(res))
		}
		old.got.takeMethod(t, callID, sip.MethodBye, "Alice's BYE at Dave")
	})

	t.Run("a carrier in the name of the older node's handset", func(t *testing.T) {
		cd, res, err := carrier.Call(ctx, "sip:"+davePhone+"@"+mixedBorder)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("the carrier's call to Dave: %v %s", err, statusOf(res))
		}
		callID := rung(t)
		if callID != cd.CallID {
			t.Fatalf("the call reached Dave as %s, want %s", callID, cd.CallID)
		}
		allowed, refused := proofSubscriberAllowed(a), proofSubscriberRefused(a)
		// The REFER as Dave's handset would send it, From Dave with his
		// tag, sent by the carrier along its side of the call: without a
		// proof, as Dave's own is, but not from his side.
		res, err = carrier.Send(ctx, transferSwapped(cd), sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: toCarol})
		if err != nil || res.StatusCode != 403 {
			t.Fatalf("the carrier's REFER in Dave's name: %v %s, want 403", err, statusOf(res))
		}
		counted(t, allowed, refused, 0, 1)
		atCarol.none(t, time.Second, "Carol was called for a refused REFER")
		if old.got.has(callID, sip.MethodBye) || old.got.has(callID, sip.MethodNotify) {
			t.Fatal("Dave was released or told of a transfer")
		}
		if res, err := carrier.Hangup(ctx, cd); err != nil || res.StatusCode != 200 {
			t.Fatalf("the call goes on, and ends by the carrier's BYE: %v %s", err, statusOf(res))
		}
		old.got.takeMethod(t, callID, sip.MethodBye, "the carrier's BYE at Dave")
	})

	t.Run("the older node upgraded", func(t *testing.T) {
		old.cl.SetTransferProof(true)
		eventuallyApp(t, "the older node's proof advertised", func() bool {
			m, ok := a.Cluster.Member("old-1")
			return ok && m.TransferProof
		})
		d, callID := callDave(t)
		allowed, refused := proofSubscriberAllowed(a), proofSubscriberRefused(a)
		res, err := old.refer(ctx, t, callID, toCarol)
		if err != nil || res.StatusCode != 403 {
			t.Fatalf("Dave's REFER without the proof: %v %s, want 403", err, statusOf(res))
		}
		counted(t, allowed, refused, 0, 1)
		atCarol.none(t, time.Second, "Carol was called for a refused REFER")
		if res, err := alice.Hangup(ctx, d); err != nil || res.StatusCode != 200 {
			t.Fatalf("the call goes on, and ends by Alice's BYE: %v %s", err, statusOf(res))
		}
		old.got.takeMethod(t, callID, sip.MethodBye, "Alice's BYE at Dave")
	})
}

// TestOlderPCSCF: a registration's Path entry is an older node's P-CSCF
// only by the exact transport, address and port a node that gives no
// proof of its handsets' transfers advertises for its P-CSCF.
func TestOlderPCSCF(t *testing.T) {
	members := []cluster.Member{
		{Name: "new-1", Self: true, TransferProof: true, State: "alive", SIP: map[string][]string{"pcscf": {"udp:192.0.2.1:5060"}}},
		{Name: "old-1", State: "alive", SIP: map[string][]string{"pcscf": {"udp:192.0.2.2:5060", "tcp:192.0.2.2:5060"}, "scscf": {"udp:192.0.2.2:6060"}}},
		{Name: "new-2", TransferProof: true, State: "alive", SIP: map[string][]string{"pcscf": {"udp:192.0.2.3:5060"}}},
		{Name: "gone", State: "left", SIP: map[string][]string{"pcscf": {"udp:192.0.2.4:5060"}}},
		{Name: "old-5", State: "dead", SIP: map[string][]string{"pcscf": {"udp:[2001:db8::5]:5060"}}},
		{Name: "twin-a", State: "alive", SIP: map[string][]string{"pcscf": {"udp:192.0.2.7:5060"}}},
		{Name: "twin-b", TransferProof: true, State: "alive", SIP: map[string][]string{"pcscf": {"udp:192.0.2.7:5060"}}},
		{Name: "heard-of", Addr: "192.0.2.8:7946", State: "dead"}, // learnt from another node: what it runs is not known
	}
	for _, c := range []struct {
		path string
		want bool
	}{
		{"<sip:term@192.0.2.2:5060;lr>", true},
		{"<sip:term@192.0.2.2:5060;transport=tcp;lr>", true},
		{"<sip:term@192.0.2.2;lr>", true},
		{"<sip:term@[2001:db8::5]:5060;lr>", true},
		{"<sip:term@192.0.2.2:5060;transport=tls;lr>", false},
		{"<sip:term@192.0.2.2:6060;lr>", false},    // its S-CSCF
		{"<sip:term@192.0.2.1:5060;lr>", false},    // this node's
		{"<sip:term@192.0.2.3:5060;lr>", false},    // a node that gives the proof
		{"<sip:term@192.0.2.4:5060;lr>", false},    // a node that left
		{"<sip:term@192.0.2.7:5060;lr>", false},    // advertised by one that gives the proof too
		{"<sip:term@192.0.2.8:5060;lr>", false},    // a node not heard from itself
		{"<sip:term@198.51.100.9:5060;lr>", false}, // no node's
		{"<sips:term@192.0.2.2:5060;lr>", false},
		{"<tel:+447700900104>", false},
		{"not a URI", false},
		{"", false},
	} {
		if got := olderPCSCF(members, c.path); got != c.want {
			t.Errorf("%q: %v, want %v", c.path, got, c.want)
		}
	}
}
