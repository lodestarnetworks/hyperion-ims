package proxy

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

type pressureRelay struct {
	requests chan *Request
}

func (pressureRelay) Name() string { return "test" }
func (pressureRelay) OnAck(*Ack)   {}
func (f pressureRelay) OnRequest(r *Request) {
	r.ForwardOrFail(Target{RecordRoute: !r.IsInDialog()})
	f.requests <- r
}

// Exercise both hops with real UDP datagrams and one ordinary slot per pool.
type pressureLab struct {
	layer        *txn.Layer
	requests     chan *Request
	caller, peer *net.UDPConn
	relay        netip.AddrPort
	invite       *sip.Message
}

func startPressureLab(t *testing.T, timers txn.Timers, ringing time.Duration) *pressureLab {
	t.Helper()
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	l := txn.NewLayer(tm, nil)
	l.SetLimits(txn.Limits{Client: 1, Server: 1, Handlers: 1})
	l.SetTimers(timers)
	requests := make(chan *Request, 4)
	n := NewEngine(l, tm, NewResolver(), nil).NewNode(pressureRelay{requests}, NodeConfig{NoResponse: l.Timers().NoResponse, Ringing: ringing})
	sock, err := tm.Listen(transport.ListenerConfig{Addr: netip.MustParseAddrPort("127.0.0.1:0"), Proto: "UDP"}, n.Handler())
	if err != nil {
		t.Fatal(err)
	}
	n.SetListeners([]*transport.Listener{sock})
	endpoint := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	p := &pressureLab{layer: l, requests: requests, caller: endpoint(), peer: endpoint(), relay: sock.LocalAddr()}
	m := &sip.Message{Method: "INVITE", RequestURI: "sip:peer@" + p.peer.LocalAddr().String()}
	m.Set(sip.HdrVia, "SIP/2.0/UDP "+p.caller.LocalAddr().String()+";branch="+sip.NewBranch()+";rport")
	m.Set(sip.HdrMaxForwards, "70")
	m.Set(sip.HdrFrom, "<sip:caller@example.invalid>;tag=from")
	m.Set(sip.HdrTo, "<"+m.RequestURI+">")
	m.Set(sip.HdrCallID, sip.NewCallID("test"))
	m.Set(sip.HdrCSeq, "1 INVITE")
	p.invite = m
	p.send(t, p.caller, m)
	return p
}

func (p *pressureLab) send(t *testing.T, c *net.UDPConn, m *sip.Message) {
	t.Helper()
	if _, err := c.WriteToUDPAddrPort(m.Bytes(), p.relay); err != nil {
		t.Fatal(err)
	}
}

func expect(t *testing.T, c *net.UDPConn, method string, status int) *sip.Message {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		var b [8192]byte
		n, _, err := c.ReadFromUDP(b[:])
		if err != nil {
			t.Fatalf("waiting for %s %d: %v", method, status, err)
		}
		m, err := sip.Parse(b[:n])
		if err != nil {
			t.Fatal(err)
		}
		if m.CSeqMethod() == method && m.StatusCode == status {
			return m
		}
		if m.StatusCode != 100 && !(m.StatusCode == 0 && (m.Method == "INVITE" || m.Method == "PRACK")) {
			t.Fatalf("want %s %d, got %s %d", method, status, m.CSeqMethod(), m.StatusCode)
		}
	}
}

func (p *pressureLab) ackAndCheckReleased(t *testing.T, final *sip.Message) {
	t.Helper()
	ack := p.invite.Clone()
	ack.Method = "ACK"
	ack.Set(sip.HdrCSeq, "1 ACK")
	ack.Set(sip.HdrTo, final.Get(sip.HdrTo))
	p.send(t, p.caller, ack)
	until := time.Now().Add(2 * time.Second)
	for {
		var used int64
		for _, u := range p.layer.Usage() {
			used += u.Used
		}
		if used == 0 {
			return
		}
		if time.Now().After(until) {
			t.Fatalf("retained state after final: %+v", p.layer.Usage())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestCancelThroughSaturatedRelay(t *testing.T) {
	p := startPressureLab(t, txn.Timers{T1: 250 * time.Millisecond, T4: 50 * time.Millisecond, Linger: 100 * time.Millisecond}, 0)
	inv := expect(t, p.peer, "INVITE", 0)
	r := sip.NewResponse(inv, 183, "", "peer")
	r.Set("Require", "100rel")
	r.Set("RSeq", "1")
	p.send(t, p.peer, r)
	progress := expect(t, p.caller, "INVITE", 183)

	// Leave PRACK outstanding to occupy the dialog reserves on both hops.
	prack := p.invite.Clone()
	prack.Method = "PRACK"
	prack.Set(sip.HdrCSeq, "2 PRACK")
	prack.Set(sip.HdrTo, progress.Get(sip.HdrTo))
	prack.Set("RAck", "1 1 INVITE")
	prack.Set(sip.HdrVia, "SIP/2.0/UDP "+p.caller.LocalAddr().String()+";branch="+sip.NewBranch()+";rport")
	p.send(t, p.caller, prack)
	pr := expect(t, p.peer, "PRACK", 0)

	c := p.invite.Clone()
	c.Method = "CANCEL"
	c.Set(sip.HdrCSeq, "1 CANCEL")
	p.send(t, p.caller, c)
	expect(t, p.caller, "CANCEL", 200)
	cancel := expect(t, p.peer, "CANCEL", 0)
	if cancel.First(sip.HdrVia) != inv.First(sip.HdrVia) || cancel.Get(sip.HdrCSeq) != "1 CANCEL" || cancel.CallID() != inv.CallID() || cancel.RequestURI != inv.RequestURI {
		t.Fatal("CANCEL must match the downstream INVITE")
	}
	for _, u := range p.layer.Usage() {
		if u.Class == "dialog" && (u.Resource == "server" || u.Resource == "client") && (u.Refused != 1 || u.Used != 1) {
			t.Fatalf("expected stateless fallback: %+v", u)
		}
	}
	p.send(t, p.peer, sip.NewResponse(cancel, 200, "", "peer"))
	p.send(t, p.peer, sip.NewResponse(pr, 200, "", "peer"))
	expect(t, p.caller, "PRACK", 200)
	p.send(t, p.peer, sip.NewResponse(inv, 487, "", "peer"))
	expect(t, p.peer, "ACK", 0)
	p.ackAndCheckReleased(t, expect(t, p.caller, "INVITE", 487))
}

func TestTryingWithoutProgressTimesOut(t *testing.T) {
	const ringing = 350 * time.Millisecond
	start := time.Now()
	p := startPressureLab(t, txn.Timers{T1: 5 * time.Millisecond, NoResponse: 150 * time.Millisecond, T4: 50 * time.Millisecond, Linger: 100 * time.Millisecond}, ringing)
	inv := expect(t, p.peer, "INVITE", 0)
	trying := sip.NewResponse(inv, 100, "", "")
	p.send(t, p.peer, trying)
	// Send duplicates for longer than the read deadline. A renewed timer
	// on every 100 would mean no CANCEL could ever arrive.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		ticker := time.NewTicker(40 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				_, _ = p.peer.WriteToUDPAddrPort(trying.Bytes(), p.relay)
			}
		}
	}()
	cancel := expect(t, p.peer, "CANCEL", 0)
	if time.Since(start) < ringing {
		t.Fatal("upstream CANCEL cut short a responding hop's downstream deadline")
	}
	p.send(t, p.peer, sip.NewResponse(cancel, 200, "", "peer"))
	// Late progress cannot rearm Timer C once CANCEL has gone out.
	p.send(t, p.peer, sip.NewResponse(inv, 180, "", "peer"))
	expect(t, p.caller, "INVITE", 180)
	p.ackAndCheckReleased(t, expect(t, p.caller, "INVITE", 408))
}

// A peer can keep restarting Timer C with progress responses. Force the
// safety deadline and ensure the original request does not keep either slot.
func TestSafetyExpiryClearsBothHops(t *testing.T) {
	p := startPressureLab(t, txn.Timers{T1: 5 * time.Millisecond, T4: 50 * time.Millisecond, Linger: 100 * time.Millisecond}, 0)
	inv := expect(t, p.peer, "INVITE", 0)
	p.send(t, p.peer, sip.NewResponse(inv, 180, "", "peer"))
	expect(t, p.caller, "INVITE", 180)
	select {
	case r := <-p.requests:
		r.safetyExpired()
	case <-time.After(time.Second):
		t.Fatal("missing request")
	}
	cancel := expect(t, p.peer, "CANCEL", 0)
	p.send(t, p.peer, sip.NewResponse(cancel, 200, "", "peer"))
	p.send(t, p.peer, sip.NewResponse(inv, 487, "", "peer"))
	expect(t, p.peer, "ACK", 0)
	p.ackAndCheckReleased(t, expect(t, p.caller, "INVITE", 408))
}

// A caller may cancel before the downstream peer has answered even once.
// Defer the downstream CANCEL until that peer confirms receipt with a 1xx.
func TestCancelWaitsForProvisional(t *testing.T) {
	p := startPressureLab(t, txn.Timers{T1: 500 * time.Millisecond, T4: 50 * time.Millisecond, Linger: 100 * time.Millisecond}, 0)
	inv := expect(t, p.peer, "INVITE", 0)
	c := p.invite.Clone()
	c.Method = "CANCEL"
	c.Set(sip.HdrCSeq, "1 CANCEL")
	p.send(t, p.caller, c)
	expect(t, p.caller, "CANCEL", 200)
	var r *Request
	select {
	case r = <-p.requests:
	case <-time.After(time.Second):
		t.Fatal("missing request")
	}
	until := time.Now().Add(time.Second)
	for !r.Cancelled() && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if !r.Cancelled() {
		t.Fatal("relay did not process CANCEL")
	}
	p.peer.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	var b [8192]byte
	if _, _, err := p.peer.ReadFromUDP(b[:]); err == nil {
		t.Fatal("downstream request sent before provisional")
	} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
		t.Fatal(err)
	}
	p.send(t, p.peer, sip.NewResponse(inv, 100, "", ""))
	cancel := expect(t, p.peer, "CANCEL", 0)
	p.send(t, p.peer, sip.NewResponse(cancel, 200, "", "peer"))
	p.send(t, p.peer, sip.NewResponse(inv, 487, "", "peer"))
	expect(t, p.peer, "ACK", 0)
	p.ackAndCheckReleased(t, expect(t, p.caller, "INVITE", 487))
}
