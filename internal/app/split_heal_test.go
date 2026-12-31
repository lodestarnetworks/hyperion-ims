package app

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// cutLink is a TCP path between two cluster nodes that can be cut.
type cutLink struct {
	ln    net.Listener
	to    string
	mu    sync.Mutex
	cut   bool
	conns map[net.Conn]bool
}

func newCutLink(t *testing.T, to string) *cutLink {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &cutLink{ln: ln, to: to, conns: map[net.Conn]bool{}}
	t.Cleanup(func() { ln.Close(); p.set(true) })
	go func() {
		for {
			a, err := ln.Accept()
			if err != nil {
				return
			}
			b, err := net.Dial("tcp", p.to)
			p.mu.Lock()
			if err != nil || p.cut {
				p.mu.Unlock()
				a.Close()
				if b != nil {
					b.Close()
				}
				continue
			}
			p.conns[a], p.conns[b] = true, true
			p.mu.Unlock()
			go func() { _, _ = io.Copy(a, b); a.Close(); b.Close() }()
			go func() { _, _ = io.Copy(b, a); a.Close(); b.Close() }()
		}
	}()
	return p
}

func (p *cutLink) set(cut bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cut = cut
	if cut {
		for c := range p.conns {
			c.Close()
			delete(p.conns, c)
		}
	}
}

func evenPair(t *testing.T) (*net.UDPConn, *net.UDPConn) {
	t.Helper()
	for range 50 {
		a := rtpSocket(t)
		if p := portOf(a); p%2 == 0 && p < 65000 {
			if b, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p + 1}); err == nil {
				t.Cleanup(func() { b.Close() })
				return a, b
			}
		}
	}
	t.Fatal("no ports")
	return nil, nil
}

// TestSplitHealsReports: two nodes, a floating address, an SRTP phone
// in a call. The link between the nodes breaks, so both hold the address, and
// the call goes on at one of them; it heals, and the other one goes on with the
// call from the numbers that were used meanwhile, by the application's own
// election and replication. The node that took the address last keeps it, unless
// the first one is preferred and asks for it back.
func TestSplitHealsReports(t *testing.T) {
	t.Run("the later holder keeps it", func(t *testing.T) { splitHeals(t, false) })
	t.Run("the preferred one gets it back", func(t *testing.T) { splitHeals(t, true) })
}

func splitHeals(t *testing.T, back bool) {
	saved := floatActions
	floatActions.acquire = func(failover.Address) error { return nil }
	floatActions.release = func(failover.Address) error { return nil }
	floatActions.refresh = func(failover.Address) error { return nil }
	floatActions.present = func(failover.Address) (bool, error) { return false, nil }
	defer func() { floatActions = saved; failover.SetFloating(nil) }()
	vip := netip.MustParseAddr("127.0.0.1")
	p1, p2 := newCutLink(t, "127.0.0.1:24591"), newCutLink(t, "127.0.0.1:24592")
	node := func(addr string, prio int, preempt bool, listen string, via *cutLink) func(*config.Config) {
		return func(c *config.Config) {
			c.Media.Builtin.Address = addr
			c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 36200, 36299
			c.Cluster.Floating = []config.FloatingAddress{{Address: "127.0.0.1/8", Interface: "lo", Priority: prio, Preempt: preempt}}
			c.Cluster.Listen, c.Cluster.Advertise = listen, via.ln.Addr().String()
		}
	}
	hss := &fakeHSS{}
	hss.start(t)
	n1 := clusterNode(t, hss, "sp-1", "leeds", "core", 24511, nil, node("127.0.0.1", 200, back, "127.0.0.1:24591", p1))
	n2 := clusterNode(t, hss, "sp-2", "leeds", "core", 24521, n1, node("127.0.0.2", 100, false, "127.0.0.1:24592", p2))
	alive := func(a *App, name string) bool {
		for _, m := range a.Cluster.Members() {
			if m.Name == name {
				return m.State == "alive"
			}
		}
		return false
	}
	eventuallyApp(t, "sp-1 holds the address", func() bool { return n1.float.holds(vip) && alive(n1, "sp-2") && alive(n2, "sp-1") })

	phone, phoneC := evenPair(t)
	core, coreC := evenPair(t)
	key, _ := media.NewSDESKey(1, "AES_CM_128_HMAC_SHA1_80")
	ctx := context.Background()
	r1 := n1.relay.Load()
	out, err := r1.Offer(ctx, media.SDP{Key: "call-1", CallID: "c1", FromCaller: true, CallerSRTP: true, Body: savpSDP(portOf(phone), "sendrecv", key)})
	if err != nil {
		t.Fatal(err)
	}
	ans, err := r1.Answer(ctx, media.SDP{Key: "call-1", CallID: "c1", FromCaller: false, Body: pcmaSDPAt("127.0.0.1", portOf(core), "sendrecv")})
	if err != nil {
		t.Fatal(err)
	}
	rx, err := media.NewSRTPSession(cryptoRe.FindStringSubmatch(string(ans))[1])
	if err != nil {
		t.Fatal(err)
	}
	port := sdpTarget(t, out).Port()
	at := func(n *App, up uint16) netip.AddrPort {
		ip := vip
		if n == n2 {
			ip = netip.MustParseAddr("127.0.0.2")
		}
		return netip.AddrPortFrom(ip, port+up)
	}
	const ssrc, later = 0x2222, 0x3333
	audio := func(n *App, ssrc uint32, seq uint16) bool {
		_, _ = core.WriteToUDPAddrPort(rtpPCMA(ssrc, seq, make([]byte, 160)), at(n, 0))
		got := readUDP(phone, 2*time.Second)
		if got == nil {
			t.Fatal("nothing reached the phone")
		}
		_, err := rx.UnprotectRTP(got)
		return err == nil
	}
	report := func(n *App) bool {
		b := make([]byte, 28)
		b[0], b[1], b[3] = 0x80, 200, 6
		binary.BigEndian.PutUint32(b[4:], ssrc)
		_, _ = coreC.WriteToUDPAddrPort(b, at(n, 1))
		got := readUDP(phoneC, 2*time.Second)
		if got == nil {
			t.Fatal("no report reached the phone")
		}
		_, err := rx.UnprotectRTCP(got)
		return err == nil
	}
	seq := uint16(1000)
	next := func() uint16 { seq++; return seq }
	for range 5 {
		if !audio(n1, ssrc, next()) || !report(n1) {
			t.Fatal("before the split")
		}
	}
	copied := func(n *App) (idx uint32, by string) {
		it, ok := n.Cluster.Get(NSMedia, "call-1")
		var s media.Snapshot
		if !ok || it.Del || json.Unmarshal(it.Data, &s) != nil || len(s.Streams) == 0 || s.Streams[0].SRTP[0] == nil {
			return 0, ""
		}
		return s.Streams[0].SRTP[0].Send[ssrc].RTCPIdx, it.Node
	}
	eventuallyApp(t, "sp-2 has the copy", func() bool { idx, _ := copied(n2); return idx > 0 })

	p1.set(true)
	p2.set(true)
	eventuallyApp(t, "both hold the address", func() bool { return n2.float.holds(vip) && n1.float.holds(vip) })
	gives, keeps := n1, n2 // sp-2 took it last
	if back {
		gives, keeps = n2, n1
	}
	during, new1 := 0, 0
	for i := range 6 {
		if audio(gives, ssrc, next()) && report(gives) {
			during++
		}
		// The far end starts another stream meanwhile; it wraps.
		if audio(gives, later, uint16(65533+i)) {
			new1++
		}
	}
	p1.set(false)
	p2.set(false)
	start := time.Now()
	for gives.float.holds(vip) || !keeps.float.holds(vip) || !alive(n1, "sp-2") || !alive(n2, "sp-1") {
		if time.Since(start) > 60*time.Second {
			t.Fatal("the split did not heal")
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("healed after %v: sp-1 holds %v, sp-2 holds %v", time.Since(start).Round(time.Millisecond), n1.float.holds(vip), n2.float.holds(vip))
	if !back {
		time.Sleep(12 * time.Second) // more than a periodic refresh (floatLoop)
	}
	i1, by1 := copied(n1)
	i2, by2 := copied(n2)
	t.Logf("replicated copy afterwards: sp-1 has number %d by %s, sp-2 number %d by %s", i1, by1, i2, by2)
	old, new2 := 0, 0
	for i := range 6 {
		if audio(keeps, ssrc, next()) {
			old++
		}
		if audio(keeps, later, uint16(3+i)) {
			new2++
		}
	}
	refused := 0
	for refused < 9000 && !report(keeps) {
		refused++
	}
	t.Logf("before it healed: %d/6 reports, new stream %d/6; at the node that goes on: audio %d/6, the stream begun meanwhile %d/6, reports refused in a row %d (%v at one every 5 s)",
		during, new1, old, new2, refused, time.Duration(refused)*5*time.Second)
	if during != 6 || new1 != 6 || old != 6 || new2 != 6 {
		t.Errorf("the phone refuses audio")
	}
	if refused > 64 {
		t.Errorf("the phone refuses the holder's next %d reports", refused)
	}
}

// TestCopyAfterTheAddress: the copy of a call is still on its way when the
// node that carried it fails and its address comes here: the call was just
// set up, or this node was behind. It is taken on when it arrives, and one
// that is kept as a copy at the very moment is made live as well.
func TestCopyAfterTheAddress(t *testing.T) {
	vip := netip.MustParseAddr("127.0.0.1")
	failover.SetFloating([]netip.Addr{vip})
	defer failover.SetFloating(nil)
	owner, err := media.NewRelay([]media.Interface{{Bind: vip}}, 43200, 43299, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	phone := []byte("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 43390 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n")
	if _, err := owner.Offer(ctx, media.SDP{Key: "k", CallID: "c", FromCaller: true, Body: phone}); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Answer(ctx, media.SDP{Key: "k", CallID: "c", Body: phone}); err != nil {
		t.Fatal(err)
	}
	snap, ok := owner.Snapshot("k")
	if !ok {
		t.Fatal("no snapshot")
	}
	_, _ = owner.Delete(ctx, "k")
	here, err := media.NewRelay([]media.Interface{{Bind: vip}}, 43200, 43299, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = here.Delete(ctx, "k") }()
	log := slog.New(slog.DiscardHandler)
	a := &App{Log: log, Env: core.NewEnv(config.Default(), log, nil, nil, nil), float: &floating{held: map[netip.Addr]bool{}}}
	a.keepCopy(here, snap)
	if active, standby := here.RelayCounts(); active != 0 || standby != 1 {
		t.Fatalf("standing by: %d live, %d copies", active, standby)
	}
	here.DropStandby("k")
	a.float.held[vip] = true
	a.keepCopy(here, snap)
	if active, standby := here.RelayCounts(); active != 1 || standby != 0 {
		t.Fatalf("holding the address: %d live, %d copies, want the call live", active, standby)
	}
	a.keepCopy(here, snap) // again: the same call, live here
	if active, standby := here.RelayCounts(); active != 1 || standby != 0 {
		t.Fatalf("after another copy: %d live, %d copies", active, standby)
	}
}

// TestCopiesOfTheEarlierHolder: the copy that every node has of a call's media can
// still be the word of the holder that has failed. When the call ends at the one
// that took over, it is withdrawn all the same, and not kept for a day. A node
// that does not hold the address withdraws nothing.
func TestCopiesOfTheEarlierHolder(t *testing.T) {
	vip := netip.MustParseAddr("192.0.2.10")
	first := bareCluster(t, "one", nil)
	second := bareCluster(t, "two", first)
	r, err := media.NewRelay([]media.Interface{{Bind: netip.MustParseAddr("127.0.0.1")}}, 43300, 43399, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	a := &App{Log: slog.New(slog.DiscardHandler), Cluster: second, float: &floating{held: map[netip.Addr]bool{}}}
	a.relay.Store(r)
	for key, at := range map[string]netip.Addr{"here": vip, "elsewhere": netip.MustParseAddr("192.0.2.11")} {
		if _, err := first.Put(NSMedia, key, media.Snapshot{Key: key, Addr: at}, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	there := func(c *cluster.Cluster, key string) bool {
		it, ok := c.Get(NSMedia, key)
		return ok && !it.Del
	}
	eventuallyApp(t, "the copies", func() bool { return there(second, "here") && there(second, "elsewhere") })
	a.mediaChanged("here", true)
	if !there(second, "here") {
		t.Error("withdrawn by a node that only stands by")
	}
	a.float.held[vip] = true
	a.mediaChanged("here", true)
	a.mediaChanged("elsewhere", true)
	eventuallyApp(t, "the end of the copy at the other node", func() bool { return !there(first, "here") })
	if !there(second, "elsewhere") {
		t.Error("withdrew a copy of a session on an address that it does not hold")
	}
}

// bareCluster is a node of a cluster and nothing else, linked to another one.
func bareCluster(t *testing.T, name string, join *cluster.Cluster) *cluster.Cluster {
	t.Helper()
	opt := cluster.Options{Dir: t.TempDir(), Node: name, Listen: "127.0.0.1:0", Heartbeat: 50 * time.Millisecond, DeadAfter: 500 * time.Millisecond, Log: slog.New(slog.DiscardHandler)}
	if join == nil {
		if err := cluster.Init(opt.Dir, "test", name); err != nil {
			t.Fatal(err)
		}
	} else {
		tok, err := cluster.NewToken(join.Dir(), join.Addr(), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cluster.Join(opt.Dir, name, tok, 5*time.Second); err != nil {
			t.Fatal(err)
		}
		opt.Peers = []string{join.Addr()}
	}
	cl, err := cluster.New(opt)
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cl.Stop)
	return cl
}
