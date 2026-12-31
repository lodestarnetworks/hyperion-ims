package txn_test

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// A listener can say which responses can be answers to what went out from it:
// it is told where the request went. One that cannot be is nobody's, and the
// transaction goes on waiting. Another listener's say is not asked.
func TestListenerJudgesAnswers(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(func() { go tm.Close() })
	tl := txn.NewLayer(tm, nil)
	h := func(m *sip.Message) { tl.Receive(nopHandler{}, m) }
	peer, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	to := peer.LocalAddr().(*net.UDPAddr).AddrPort()
	asked := make(chan netip.AddrPort, 8)
	for _, judges := range []bool{true, false} {
		cfg := transport.ListenerConfig{Name: "p", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0"), Workers: 1}
		if judges {
			cfg.Answers = func(peer netip.AddrPort, resp *sip.Message) bool {
				asked <- peer
				return resp.ToTag() != "impostor"
			}
		}
		l, err := tm.Listen(cfg, h)
		if err != nil {
			t.Fatal(err)
		}
		branch := sip.NewBranch()
		done := sendOne(t, tl, l, invite("SIP/2.0/UDP "+l.LocalAddr().String(), branch, "judged"), branch, transport.Target{Proto: "UDP", Addr: to})
		buf := make([]byte, 65535)
		n, _, err := peer.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatal(err)
		}
		m, err := sip.Parse(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		stray := tl.Stats.StrayResponses.Load()
		for _, a := range []struct {
			code int
			tag  string
		}{{486, "impostor"}, {200, "phone"}} {
			if _, err := peer.WriteToUDPAddrPort(sip.NewResponse(m, a.code, "", a.tag).Bytes(), l.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			time.Sleep(50 * time.Millisecond)
		}
		want := 486 // the first one, whoever it is from
		if judges {
			want = 200
			for range 2 {
				if got := <-asked; got != to {
					t.Errorf("asked about an answer to a request that went to %s, not to %s", got, to)
				}
			}
			if n := tl.Stats.StrayResponses.Load() - stray; n != 1 {
				t.Errorf("%d responses counted as nobody's, want one", n)
			}
		}
		if o := <-done; o.code != want {
			t.Errorf("with a say of the listener (%v): the answer is %d, want %d (%v)", judges, o.code, want, o.err)
		}
	}
}
