package txn

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

func requestFrom(src netip.Addr, method, uri, branch string) *sip.Message {
	m := request(method, uri, branch)
	m.Recv.Src = netip.AddrPortFrom(src, 5060)
	return m
}

func v6(i int) netip.Addr {
	a := netip.MustParseAddr("2001:db8:1:2::").As16()
	a[12], a[13], a[14], a[15] = byte(i>>24), byte(i>>16), byte(i>>8), byte(i)
	return netip.AddrFrom16(a)
}

// shareLayer has 2048 handler slots: a sender's share is a sixteenth, 128,
// of which 16 may be borrowed from the dialog reserve (256) and 4 from the
// emergency one (64).
func shareLayer(t *testing.T) (*Layer, func(m *sip.Message) *ServerTx, func()) {
	l := NewLayer(transport.NewManager(nil), nil)
	l.SetLimits(Limits{Handlers: 2048, Server: 1 << 20})
	var held []*ServerTx
	accept := func(m *sip.Message) *ServerTx {
		st, created := l.acceptServer(serverKey(m, m.Method), m)
		if st != nil && created {
			held = append(held, st)
		}
		return st
	}
	done := func() {
		t.Helper()
		for _, st := range held {
			st.work.release()
			st.Terminate()
		}
		held = nil
		for _, u := range l.Usage() {
			if u.Used != 0 {
				t.Fatalf("leaked %+v", u)
			}
		}
	}
	t.Cleanup(func() { l.TM.Close() })
	return l, accept, done
}

// TestOneSenderCannotTakeTheBudget: calls that are never answered hold a
// handler slot each (until Timer C); one sender gets a sixteenth of the
// slots, and everyone else the rest.
func TestOneSenderCannotTakeTheBudget(t *testing.T) {
	l, accept, done := shareLayer(t)
	flood := netip.MustParseAddr("192.0.2.10")
	for i := 0; i < 128; i++ {
		if accept(requestFrom(flood, "INVITE", "sip:bob@example.invalid", fmt.Sprint("f", i))) == nil {
			t.Fatalf("call %d of one sender refused", i)
		}
	}
	if accept(requestFrom(flood, "INVITE", "sip:bob@example.invalid", "f128")) != nil {
		t.Fatal("one sender holds more than its share of the handlers")
	}
	if accept(requestFrom(netip.MustParseAddr("192.0.2.11"), "INVITE", "sip:bob@example.invalid", "other")) == nil {
		t.Fatal("another sender was refused")
	}
	// A handset on the IMS APN has a /64 to send from.
	for i := 0; i < 128; i++ {
		if accept(requestFrom(v6(i), "INVITE", "sip:bob@example.invalid", fmt.Sprint("v", i))) == nil {
			t.Fatalf("call %d from the /64 refused", i)
		}
	}
	if accept(requestFrom(v6(9999), "INVITE", "sip:bob@example.invalid", "v-last")) != nil {
		t.Fatal("a sender got around its share with another address of its /64")
	}
	// The refused requests left no server slot behind.
	if used := l.gate.server.live[ordinary].used.Load(); used != 128+1+128 {
		t.Fatalf("%d server slots held", used)
	}
	done()
}

// TestOneSenderCannotDrainTheReserves: when the budget is used up, a
// sender borrows only its share of the emergency and dialog reserves:
// requests that look like emergency calls or dialog requests from one
// sender leave the reserve to others' emergency calls.
func TestOneSenderCannotDrainTheReserves(t *testing.T) {
	_, accept, done := shareLayer(t)
	for i := 0; i < 2048; i++ { // from this node: not counted as a sender's
		if accept(request("OPTIONS", "sip:example.invalid", fmt.Sprint("busy", i))) == nil {
			t.Fatalf("request %d refused", i)
		}
	}
	attacker := netip.MustParseAddr("203.0.113.7")
	sos := 0
	for i := 0; i < 64; i++ {
		if accept(requestFrom(attacker, "INVITE", "tel:112", fmt.Sprint("sos", i))) != nil {
			sos++
		}
	}
	inDialog := 0
	for i := 0; i < 256; i++ {
		m := requestFrom(attacker, "INFO", "sip:bob@example.invalid", fmt.Sprint("dlg", i))
		m.Set(sip.HdrTo, "<sip:bob@example.invalid>;tag=x")
		if accept(m) != nil {
			inDialog++
		}
	}
	if sos != 4 || inDialog != 16 {
		t.Fatalf("one sender took %d emergency and %d dialog reserve slots", sos, inDialog)
	}
	if accept(requestFrom(netip.MustParseAddr("2001:db8:9::1"), "INVITE", "urn:service:sos", "caller")) == nil {
		t.Fatal("an emergency call from another sender was refused")
	}
	done()
}

// TestExemptSenders: requests handed over in this process, from loopback
// addresses and from exempt networks (the network's own nodes, trunks)
// are not counted, and the share can be turned off.
func TestExemptSenders(t *testing.T) {
	l := NewLayer(transport.NewManager(nil), nil)
	defer l.TM.Close()
	trunk := netip.MustParseAddr("198.51.100.20")
	l.SetLimits(Limits{Handlers: 1024, Server: 1 << 20, PerSourceHandlers: 2, Exempt: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}})
	var held []*ServerTx
	accept := func(m *sip.Message) bool {
		st, created := l.acceptServer(serverKey(m, m.Method), m)
		if st != nil && created {
			held = append(held, st)
		}
		return st != nil
	}
	for i := 0; i < 10; i++ {
		inproc := request("INVITE", "sip:bob@example.invalid", fmt.Sprint("in", i))
		inproc.Recv.Loopback = true
		if !accept(requestFrom(trunk, "INVITE", "sip:bob@example.invalid", fmt.Sprint("t", i))) ||
			!accept(requestFrom(netip.MustParseAddr("::ffff:"+trunk.String()), "INVITE", "sip:bob@example.invalid", fmt.Sprint("m", i))) ||
			!accept(request("INVITE", "sip:bob@example.invalid", fmt.Sprint("lo", i))) || !accept(inproc) {
			t.Fatal("an exempt sender was limited")
		}
	}
	ue := netip.MustParseAddr("192.0.2.30")
	if !accept(requestFrom(ue, "INVITE", "sip:bob@example.invalid", "u1")) || !accept(requestFrom(ue, "INVITE", "sip:bob@example.invalid", "u2")) ||
		accept(requestFrom(ue, "INVITE", "sip:bob@example.invalid", "u3")) {
		t.Fatal("the share was not two")
	}
	var sender Usage
	for _, u := range l.Usage() {
		if u.Resource == "handlers" && u.Class == "sender" {
			sender = u
		}
	}
	if sender.Used != 1 || sender.Max != 2 || sender.Refused != 1 {
		t.Fatalf("sender usage %+v", sender)
	}
	l.SetLimits(Limits{Handlers: 1024, Server: 1 << 20, PerSourceHandlers: -1})
	for i := 0; i < 10; i++ {
		if !accept(requestFrom(ue, "INVITE", "sip:bob@example.invalid", fmt.Sprint("off", i))) {
			t.Fatal("a sender was limited with the share turned off")
		}
	}
	for _, st := range held {
		st.work.release()
		st.Terminate()
	}
	for _, u := range l.Usage() {
		if u.Used != 0 {
			t.Fatalf("leaked %+v", u)
		}
	}
}

// TestSharesConcurrently: senders taking and giving back slots at once
// never hold more than their share, and leave nothing behind.
func TestSharesConcurrently(t *testing.T) {
	l := NewLayer(transport.NewManager(nil), nil)
	defer l.TM.Close()
	l.SetLimits(Limits{Handlers: 4096, Server: 1 << 20, PerSourceHandlers: 8, PerSourceServer: 16})
	var wg sync.WaitGroup
	var mu sync.Mutex
	most := map[netip.Addr]int{}
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			src := netip.AddrFrom4([4]byte{192, 0, 2, byte(g % 4)})
			for i := 0; i < 500; i++ {
				m := requestFrom(src, "MESSAGE", "sip:bob@example.invalid", fmt.Sprint(g, "-", i))
				st, created := l.acceptServer(serverKey(m, m.Method), m)
				if st == nil || !created {
					continue
				}
				mu.Lock()
				most[src] = max(most[src], l.gate.handlers.senders.held(src))
				mu.Unlock()
				st.work.release()
				st.Terminate()
			}
		}()
	}
	wg.Wait()
	for src, n := range most {
		if n > 8 {
			t.Errorf("%v held %d handler slots", src, n)
		}
	}
	for _, u := range l.Usage() {
		if u.Used != 0 {
			t.Fatalf("leaked %+v", u)
		}
	}
}

// held is how many slots a sender holds now.
func (s *senders) held(key netip.Addr) int {
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.Lock()
		p := sh.m[key]
		var n int64
		if p != nil {
			n = p.held
		}
		sh.mu.Unlock()
		if p != nil {
			return int(n)
		}
	}
	return 0
}
