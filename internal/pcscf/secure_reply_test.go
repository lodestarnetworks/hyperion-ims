package pcscf

import (
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

type byeResponder struct{}

func (byeResponder) HandleRequest(st *txn.ServerTx) {
	_ = st.Respond(sip.NewResponse(st.Req, 200, "OK", "network"))
}
func (byeResponder) HandleAck(*sip.Message) {}

// A handset can send its BYE from port-uc but put port-us in Via without
// rport. Both the first response and its cached retransmission must traverse
// the reverse association. An ordinary UDP listener still honours the Via.
func TestNegotiatedUDPReplyPort(t *testing.T) {
	p := &PCSCF{ues: newTable()}
	tm := transport.NewManager(nil)
	defer tm.Close()
	tl := txn.NewLayer(tm, nil)
	for _, protect := range []bool{true, false} {
		t.Run(fmt.Sprintf("protected-%t", protect), func(t *testing.T) {
			open := func() *net.UDPConn {
				c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.2")})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
			ueClient, ueServer := open(), open()
			uc := ueClient.LocalAddr().(*net.UDPAddr).AddrPort()
			us := ueServer.LocalAddr().(*net.UDPAddr).AddrPort()
			lc := transport.ListenerConfig{Name: "p", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0"), Workers: 1}
			if protect {
				lc.ReplyToSource = p.MatchesSecurityAssociation
			}
			l, err := tm.Listen(lc, func(m *sip.Message) { tl.Receive(byeResponder{}, m) })
			if err != nil {
				t.Fatal(err)
			}
			local := l.LocalAddr()
			sa := &ipsec.SA{UE: uc.Addr(), PCSCF: local.Addr(), PortUC: int(uc.Port()), PortUS: int(us.Port()), PortPS: int(local.Port())}
			p.ues.mu.Lock()
			p.ues.byIP[uc.Addr()] = []*UE{{SA: sa}}
			p.ues.mu.Unlock()
			if p.MatchesSecurityAssociation(local, us) {
				t.Fatal("crossed port pair matched")
			}
			req := fmt.Sprintf("BYE sip:b@localhost SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=z9hG4bK-%t\r\nMax-Forwards: 70\r\nTo: <sip:b@localhost>;tag=network\r\nFrom: <sip:a@localhost>;tag=phone\r\nCall-ID: cleanup-%t\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n", us, protect, protect)
			receive := ueServer
			if protect {
				receive = ueClient
			}
			for range 2 {
				if _, err := ueClient.WriteToUDPAddrPort([]byte(req), local); err != nil {
					t.Fatal(err)
				}
				_ = receive.SetReadDeadline(time.Now().Add(time.Second))
				buf := make([]byte, 2048)
				n, from, err := receive.ReadFromUDPAddrPort(buf)
				if err != nil {
					t.Fatal(err)
				}
				response, err := sip.Parse(buf[:n])
				if err != nil || response.StatusCode != 200 || from != local {
					t.Fatalf("unexpected reply from %v: %v", from, err)
				}
			}
		})
	}
}
