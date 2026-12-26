package pcscf

import (
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// R8-SENDREQUEST: the P-CSCF's reg event SUBSCRIBE goes to the S-CSCF of
// the registration's Service-Route, which the core gave it: a server it is
// configured to use, which the egress guard lets be on loopback even in a
// node that is no lab (a listener here advertises another address).
func TestRegSubscribeToServiceRoute(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	tl := txn.NewLayer(tm, nil)
	tl.SetTimers(txn.Timers{T1: 50 * time.Millisecond})
	e := proxy.NewEngine(tl, tm, proxy.NewResolver(), nil)
	c := config.Default()
	c.ApplyDefaults()
	p := &PCSCF{Env: core.NewEnv(c, slog.Default(), e, events.NewBus(16), nil), ues: newTable()}
	p.Node = e.NewNode(p, proxy.NodeConfig{})
	sock, err := tm.Listen(transport.ListenerConfig{Addr: netip.MustParseAddrPort("127.0.0.1:0"), Proto: "UDP", Advertise: "192.0.2.10"}, p.Node.Handler())
	if err != nil {
		t.Fatal(err)
	}
	p.Node.SetListeners([]*transport.Listener{sock})
	scscf, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { scscf.Close() })
	u := &UE{IMPI: "alice@ims.example.org", IMPUs: []string{"sip:+447700900123@ims.example.org"}, ContactKey: "alice@192.0.2.7:5070",
		ServiceRoute: []string{"<sip:orig@" + scscf.LocalAddr().String() + ";lr;orig>"}, Expires: time.Now().Add(time.Hour)}
	p.ues.byContact[u.ContactKey] = u
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.subscribeReg(u, u)
	}()

	_ = scscf.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [8192]byte
	n, _, err := scscf.ReadFromUDP(b[:])
	if err != nil {
		t.Fatalf("no SUBSCRIBE reached the S-CSCF on loopback: %v", err)
	}
	m, err := sip.Parse(b[:n])
	if err != nil || m.Method != sip.MethodSubscribe || m.Get(sip.HdrEvent) != "reg" {
		t.Fatalf("at the S-CSCF: %v %+v", err, m)
	}
	if _, err := scscf.WriteToUDPAddrPort(sip.NewResponse(m, 200, "OK", "s1").Bytes(), sock.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the SUBSCRIBE never completed")
	}
	p.ues.mu.RLock()
	subscribed := u.Subscribed
	p.ues.mu.RUnlock()
	if !subscribed {
		t.Fatal("the registration is not subscribed after the 200")
	}
}
