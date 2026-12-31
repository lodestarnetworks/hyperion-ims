package txn

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

func request(method, uri, branch string) *sip.Message {
	m := &sip.Message{Method: method, RequestURI: uri, Recv: &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort("127.0.0.1:40001")}}
	m.Set(sip.HdrVia, "SIP/2.0/UDP 127.0.0.1:40001;branch=z9hG4bK"+branch+";rport")
	m.Set(sip.HdrFrom, "<sip:sender@example.invalid>;tag=1")
	m.Set(sip.HdrTo, "<"+uri+">")
	m.Set(sip.HdrCallID, branch)
	m.Set(sip.HdrCSeq, "1 "+method)
	return m
}

func TestAdmissionRetryAfterSpread(t *testing.T) {
	limits := Limits{RetryAfterMaxSeconds: 15}
	seen := map[int]bool{}
	for i := range 256 {
		m := request("REGISTER", "sip:example.invalid", fmt.Sprint(i))
		key := serverKey(m, m.Method)
		n := limits.retryAfter(m, key)
		if n < 1 || n > 15 || limits.retryAfter(m, key) != n {
			t.Fatalf("retry advice %d outside 1..15 or changed on retransmission", n)
		}
		seen[n] = true
	}
	if len(seen) < 2 {
		t.Fatal("all registration attempts got the same retry delay")
	}
	m := request("INVITE", "sip:a@example.invalid", "call")
	key := serverKey(m, m.Method)
	if limits.retryAfter(m, key) == 0 {
		t.Fatal("ordinary call did not get advice")
	}
	m.Recv.Loopback = true
	if limits.retryAfter(m, key) != 0 {
		t.Fatal("in-process request got advice")
	}
	m.Recv.Loopback = false
	m.Set(sip.HdrTo, "<sip:a@example.invalid>;tag=t")
	if limits.retryAfter(m, key) != 0 {
		t.Fatal("in-dialog request got advice")
	}
}

func TestPressureReserves(t *testing.T) {
	l := NewLayer(transport.NewManager(nil), nil)
	defer l.TM.Close()
	l.SetLimits(Limits{Server: 1, Handlers: 1, Client: 1, EmergencyNumbers: []string{"112", "999", "000"}, Callback: func(s string) bool { return s == "442079460000" }})
	accept := func(m *sip.Message, expected int) *ServerTx {
		t.Helper()
		st, created := l.acceptServer(serverKey(m, m.Method), m)
		if expected < 0 {
			if st != nil || created {
				t.Fatal("accepted above cap")
			}
			return nil
		}
		if !created || st == nil || st.slot != &l.gate.server.live[expected] || st.work != &l.gate.handlers.live[expected] {
			t.Fatalf("wrong admission for %s", m.RequestURI)
		}
		return st
	}
	done := func(s *ServerTx) { s.work.release(); s.Terminate(); s.Terminate() }
	m := request("INVITE", "sip:alice@example.invalid", "new")
	st := accept(m, ordinary)
	// Retransmission matches before admission checks.
	again, created := l.acceptServer(st.key, m.Clone())
	if created || again != st {
		t.Fatal("retransmission lost")
	}
	v := request("INVITE", "sip:200@example.invalid", "b")
	v.Set("Priority", "emergency")
	accept(v, -1)
	translated := request("INVITE", "sip:gateway@example.invalid", "translated")
	translated.EmergencyRoute = true
	done(accept(translated, emergency))
	v.Recv.Loopback = true
	internal := accept(v, local)
	release := accept(request("BYE", "sip:alice@example.invalid", "bye"), dialog)
	for i, uri := range []string{"tel:112", "urn:service:sos", "sip:999@example.invalid;user=phone", "tel:+442079460000", "tel:000"} {
		e := accept(request("INVITE", uri, fmt.Sprint(i)), emergency)
		accept(request("INVITE", "tel:112", "another"), -1)
		done(e)
	}
	// A matching CANCEL is still acted on with both state pools full.
	l.Receive(nil, request("CANCEL", m.RequestURI, "new"))
	if !st.Cancelled() {
		t.Fatal("full transaction table blocked CANCEL")
	}
	done(internal)
	done(release)
	done(st)
	for _, u := range l.Usage() {
		if u.Used != 0 {
			t.Fatalf("leaked %+v", u)
		}
	}
}

type holdHandler struct {
	hit     chan *ServerTx
	release chan struct{}
}

func (h *holdHandler) HandleRequest(s *ServerTx) { h.hit <- s; <-h.release; s.Terminate() }
func (h *holdHandler) HandleAck(*sip.Message)    {}

func TestConcurrentBoundAndReload(t *testing.T) {
	l := NewLayer(transport.NewManager(nil), nil)
	defer l.TM.Close()
	l.SetLimits(Limits{Server: 256, Handlers: 32})
	h := &holdHandler{make(chan *ServerTx, 256), make(chan struct{})}
	var wg sync.WaitGroup
	for i := 0; i < 4096; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); l.Receive(h, request("REGISTER", "sip:example.invalid", fmt.Sprint(i))) }()
	}
	wg.Wait()
	if used := l.Usage()[0].Used; used != 32 {
		t.Errorf("handlers %d, want 32", used)
	}
	if n, _ := l.Counts(); n != 32 {
		t.Errorf("retained %d, want 32", n)
	}
	if n := l.Usage()[0].Refused; n != 4064 {
		t.Errorf("refused %d, want 4064", n)
	}
	l.SetLimits(Limits{Server: 16, Handlers: 16})
	l.Receive(h, request("REGISTER", "sip:example.invalid", "extra"))
	if n, _ := l.Counts(); n != 32 {
		t.Errorf("reload displaced old entries: %d", n)
	}
	close(h.release)
	limit := time.Now().Add(time.Second * 2)
	for l.Usage()[0].Used != 0 && time.Now().Before(limit) {
		time.Sleep(time.Millisecond)
	}
	for _, u := range l.Usage() {
		if u.Used != 0 {
			t.Fatalf("leak %+v", u)
		}
	}
}

func TestClientSlots(t *testing.T) {
	l := NewLayer(transport.NewManager(nil), nil)
	defer l.TM.Close()
	l.SetLimits(Limits{Client: 1})
	dest := transport.Target{Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:9")}
	sock, err := l.TM.Listen(transport.ListenerConfig{Addr: netip.MustParseAddrPort("127.0.0.1:0"), Proto: "UDP"}, func(*sip.Message) {})
	if err != nil {
		t.Fatal(err)
	}
	send := func(b string) (*ClientTx, error) {
		return l.Send(request("OPTIONS", "sip:example.invalid", b), b, sock, dest, ClientEvents{})
	}
	first, err := send("first")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := send("second"); err != ErrCapacity {
		t.Fatal(err)
	}
	l.SetLimits(Limits{Client: 2})
	if _, err := send("first"); err != ErrDuplicate {
		t.Fatal(err)
	}
	first.timeout()
	newct, err := send("first")
	if err != nil {
		t.Fatal(err)
	}
	first.remove()
	if _, ok := l.cli.get(newct.key); !ok {
		t.Fatal("late removal deleted a successor")
	}
	newct.timeout()
	for _, u := range l.Usage() {
		if u.Used != 0 {
			t.Fatal(u)
		}
	}
}

// Simulate callbacks the timing wheel has already dispatched when the
// transaction gets progress. The stale callbacks cannot cancel the call.
func TestProgressSupersedesQueuedDeadlines(t *testing.T) {
	l := NewLayer(transport.NewManager(nil), nil)
	defer l.TM.Close()
	l.SetTimers(Timers{Linger: 10 * time.Millisecond})
	inv := request("INVITE", "sip:peer@example.invalid", "ring")
	ct := &ClientTx{l: l, Req: inv, invite: true, created: time.Now(), ev: ClientEvents{Ringing: time.Minute}}
	ct.receive(sip.NewResponse(inv, 100, "", ""))
	trying := ct.timerGen
	ct.receive(sip.NewResponse(inv, 100, "", ""))
	ct.timeout()
	if trying == 0 || ct.timerGen != trying || ct.cancel {
		t.Fatal("100 Trying must select one fixed deadline and supersede the no-response timer")
	}
	ct.receive(sip.NewResponse(inv, 180, "", "peer"))
	ct.deadlineExpired(trying)
	first := ct.timerGen
	ct.receive(sip.NewResponse(inv, 183, "", "peer"))
	ct.timeout()
	ct.deadlineExpired(first)
	if first == trying || ct.timerGen == first || ct.cancel || ct.state != ctProceeding {
		t.Fatal("superseded deadline cancelled a ringing call")
	}
	ct.receive(sip.NewResponse(inv, 200, "", "peer"))
	if ct.Final() != 200 {
		t.Fatal("answer lost")
	}
}
