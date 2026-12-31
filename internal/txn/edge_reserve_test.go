package txn

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func TestEdgeReserveUnderPressure(t *testing.T) {
	l, accept, done := shareLayer(t)
	defer done()
	limits := Limits{Handlers: 32, Server: 32, PerSourceHandlers: 8, PerSourceServer: 8}
	l.SetLimits(limits)
	// Non-exempt synthetic sources. One address can fill only its share.
	addr := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}) }
	seq := 0
	req := func(sender int, method string) *sip.Message {
		seq++
		m := requestFrom(addr(sender), method, "sip:lab.invalid", fmt.Sprint(seq))
		m.Set("Priority", "urgent")
		m.Set("Resource-Priority", "test.1")
		m.Set(sip.HdrPAssertedIdentity, "<sip:known@lab.invalid>")
		return m
	}
	for i := range 32 {
		if accept(req(i/8+1, "REGISTER")) == nil {
			t.Fatal("ordinary slot refused")
		}
	}
	token := new(int)
	known := func(sender int, method string) *sip.Message {
		m := req(sender, method)
		m.Recv.Conn = token
		return m
	}
	if accept(known(5, "REGISTER")) != nil {
		t.Fatal("reserve enabled by default")
	}
	// Here the classifier stands in for the edge. A separate P-CSCF test
	// checks the registered transport, identities and signed BYE route.
	limits.EdgeReserve = func(m *sip.Message) bool { return m.Recv.Conn == token }
	l.SetLimits(limits)
	if accept(known(1, "REGISTER")) != nil {
		t.Fatal("source total bypassed")
	}
	if accept(req(5, "REGISTER")) != nil || accept(known(5, "INVITE")) != nil {
		t.Fatal("unverified priority or new call entered reserve")
	}
	expect := func(m *sip.Message, class int) {
		t.Helper()
		st := accept(m)
		if st == nil || st.slot.src == nil || st.work.src == nil || st.slot.class != class || st.work.class != class {
			t.Fatalf("wrong class for %s, want %d", m.Method, class)
		}
	}
	expect(known(5, "REGISTER"), renewal)
	if accept(known(5, "REGISTER")) != nil {
		t.Fatal("one source drained renewal reserve")
	}
	expect(known(6, "REGISTER"), renewal)
	if accept(known(7, "REGISTER")) != nil {
		t.Fatal("exceeded renewal budget")
	}
	for i := range 4 {
		m := req(10+i, "INFO")
		m.Set(sip.HdrTo, "<sip:called@lab.invalid>;tag=test")
		expect(m, dialog)
	}
	if accept(req(20, "BYE")) != nil {
		t.Fatal("unverified BYE received extra capacity")
	}
	expect(known(20, "BYE"), teardown)
	if accept(known(21, "BYE")) != nil {
		t.Fatal("exceeded teardown budget")
	}
	limits.EdgeReserve = nil
	l.SetLimits(limits)
	seen := 0
	for _, u := range l.Usage() {
		if u.Class != "renewal" && u.Class != "teardown" {
			continue
		}
		want := int64(1)
		if u.Class == "renewal" {
			want = 2
		}
		if u.Resource == "client" || u.Max != 0 || u.Used != want {
			t.Fatalf("incorrect reload usage %+v", u)
		}
		seen++
	}
	if seen != 4 {
		t.Fatal("lost active slots on reload")
	}
}

func TestEdgeReserveConcurrentLimit(t *testing.T) {
	l, accept, done := shareLayer(t)
	defer done()
	l.SetLimits(Limits{Handlers: 64, Server: 512, PerSourceHandlers: 16, PerSourceServer: 16, EdgeReserve: func(*sip.Message) bool { return true }})
	for i := range 64 {
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		if accept(requestFrom(ip, "INVITE", "sip:lab.invalid", fmt.Sprint("hold", i))) == nil {
			t.Fatal("could not saturate handlers")
		}
	}
	// With retained state to spare, compete for the four handler slots.
	var wg sync.WaitGroup
	slots := make([]*ServerTx, 256)
	for i := range slots {
		wg.Go(func() {
			ip := netip.MustParseAddr(fmt.Sprintf("2001:db8:%x::1", i))
			m := requestFrom(ip, "REGISTER", "sip:lab.invalid", fmt.Sprint("r", i))
			slots[i], _ = l.acceptServer(serverKey(m, m.Method), m)
		})
	}
	wg.Wait()
	if used := l.gate.server.live[ordinary].used.Load(); used != 68 {
		t.Fatalf("failed dispatch retained server state: %d", used)
	}
	if refused := l.gate.handlers.refused[renewal].Load(); refused != 252 {
		t.Fatalf("refused %d, expected 252", refused)
	}
	accepted := 0
	for _, st := range slots {
		if st == nil {
			continue
		}
		accepted++
		st.work.release()
		st.Terminate()
	}
	if accepted != 4 {
		t.Fatalf("got %d concurrent renewals", accepted)
	}
}
