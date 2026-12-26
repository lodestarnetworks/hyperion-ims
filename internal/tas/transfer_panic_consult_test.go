package tas

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// consultAddr is the loopback address of TestTransferPanicConsultation's
// parts: the TAS's listener and media, and the S-CSCF stand-in both sides
// of the consultation call are reached through.
const consultAddr = "127.0.0.218"

// consultPeer is the S-CSCF stand-in: it answers a re-INVITE with an
// answer for PCMA, and any other request but an ACK with 200 OK, and keeps
// the requests it gets.
type consultPeer struct {
	conn *net.UDPConn
	mu   sync.Mutex
	got  []*sip.Message
}

func newConsultPeer(t *testing.T) *consultPeer {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(consultAddr)})
	if err != nil {
		t.Skipf("cannot bind %s: %v", consultAddr, err)
	}
	p := &consultPeer{conn: c}
	done := make(chan struct{})
	t.Cleanup(func() {
		c.Close()
		<-done
	})
	go func() {
		defer close(done)
		buf := make([]byte, 8192)
		for {
			n, src, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			m, err := sip.Parse(buf[:n])
			if err != nil || !m.IsRequest() {
				continue
			}
			p.mu.Lock()
			p.got = append(p.got, m)
			p.mu.Unlock()
			if m.Method == sip.MethodAck {
				continue
			}
			resp := sip.NewResponse(m, 200, "OK", "")
			if m.Method == sip.MethodInvite {
				resp.Set(sip.HdrContact, "<sip:target@"+c.LocalAddr().String()+">")
				resp.SetBody("application/sdp", []byte("v=0\r\no=- 1 2 IN IP4 "+consultAddr+"\r\ns=-\r\nc=IN IP4 "+consultAddr+
					"\r\nt=0 0\r\nm=audio 49170 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n"))
			}
			_, _ = c.WriteToUDPAddrPort(resp.Bytes(), src)
		}
	}()
	return p
}

func (p *consultPeer) uri() string { return "sip:" + p.conn.LocalAddr().String() }

// requests is what the stand-in got of a call: method, From tag, To tag.
func (p *consultPeer) requests(callID string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, m := range p.got {
		if m.CallID() == callID {
			out = append(out, m.Method+" "+m.FromTag()+">"+m.ToTag())
		}
	}
	return out
}

// TestTransferPanicConsultation (round 11b, P-B): a panic in an attended
// transfer, while the TAS takes the consultation call over, ends the
// transfer and its call as TestTransferPanicContained shows, and leaves
// nothing of the consultation call half done. Before the re-INVITE that
// moves the target onto the TAS's media is sent, the consultation call
// goes on as it was, proxied, as when that re-INVITE fails: nothing is
// sent to its parties, and its record is kept and given back. Once the
// re-INVITE may have gone (the target answered it, or the call is taken
// over), the consultation call ends as the transfer would have ended it:
// the target and the transferor each get a BYE, and the call's record is
// released. Before, the transferor's side of the consultation call stayed
// up, its record only given back (or kept, its rated call running); and a
// consultation call whose target had nothing yet got a BYE all the same.
func TestTransferPanicConsultation(t *testing.T) {
	srv, err := mrf.NewServer(consultAddr, "", 47180, 47199)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		step  string
		moved bool // the re-INVITE to the target may have gone
	}{{"consultation", false}, {"consultation answered", true}, {"consultation taken", true}} {
		t.Run(tc.step, func(t *testing.T) {
			peer := newConsultPeer(t)
			tm := transport.NewManager(nil)
			t.Cleanup(tm.Close)
			eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), slog.New(slog.DiscardHandler))
			eng.SetCore([]netip.Prefix{netip.MustParsePrefix(consultAddr + "/32")})
			cfg := config.Default()
			cfg.TAS.SCSCF = peer.uri()
			s := &TAS{Env: core.NewEnv(cfg, slog.New(slog.DiscardHandler), eng, nil, nil)}
			s.Node = eng.NewNode(s, NodeConfig(cfg))
			l, err := tm.Listen(transport.ListenerConfig{Name: "t", Proto: "UDP", Addr: netip.MustParseAddrPort(consultAddr + ":0"), Workers: 1}, s.Node.Handler())
			if err != nil {
				t.Skipf("cannot listen on %s: %v", consultAddr, err)
			}
			s.Node.SetListeners([]*transport.Listener{l})
			s.busy.calls = map[string]busyEntry{}
			s.media.Store(srv)
			subscriber := served{uri: "tel:+447700900101", key: "447700900101", orig: true}

			// The call transferred: the TAS's dialogs with the transferor
			// and the transferee, with no next hop (what they send goes
			// nowhere), the transferee's taken over.
			da, db := s.newDialog("leg"), s.newDialog("leg")
			da.callID, da.local, da.remote = "c1", "<sip:+447700900102@ims.example.test>;tag=b1", "<sip:+447700900101@ims.example.test>;tag=a1"
			db.callID, db.local, db.remote = "c1", "<sip:+447700900101@ims.example.test>;tag=a1", "<sip:+447700900102@ims.example.test>;tag=b1"
			pc := &proxiedCall{pd: &proxy.Dialog{CallID: "c1"}, s: subscriber, caller: true, since: time.Now()}
			tk := newTakeover(db, "o", takeoverOnward)
			pc.held.Store(tk)
			pc.taken.Store(true)
			s.proxied.put("c1|o", pc)

			// The consultation call, from the transferor (tag c1) to the
			// target (c2), both reached through the stand-in.
			const consultID = "consult@ims.example.test"
			route := []string{"<" + peer.uri() + ";lr>"}
			consult := &proxiedCall{pd: &proxy.Dialog{CallID: consultID,
				Caller: proxy.DialogSide{From: "<sip:+447700900103@ims.example.test>;tag=c2", To: "<sip:+447700900101@ims.example.test>;tag=c1",
					Target: "sip:transferor@" + peer.conn.LocalAddr().String(), Routes: route, CSeq: 5},
				Callee: proxy.DialogSide{From: "<sip:+447700900101@ims.example.test>;tag=c1", To: "<sip:+447700900103@ims.example.test>;tag=c2",
					Target: "sip:target@" + peer.conn.LocalAddr().String(), Routes: route, CSeq: 5}},
				s: subscriber, caller: true, since: time.Now()}
			s.proxied.put(consultID+"|o", consult)

			tk.hook = func(at string) {
				if at == tc.step {
					panic("a test panic in the transfer at " + at)
				}
			}
			before := safe.Panics()
			s.runTransfer(pc, tk, da, db, "", consultID+";to-tag=c2;from-tag=c1")
			if n := safe.Panics() - before; n != 1 {
				t.Errorf("%d panics recovered, want 1", n)
			}
			if st := tk.state.Load(); st != takeoverDropped {
				t.Errorf("the takeover is in state %d, want dropped", st)
			}
			if s.proxied.get("c1|o") != nil {
				t.Error("the transferred call's record kept")
			}

			got := fmt.Sprint(peer.requests(consultID))
			if tc.moved {
				for _, want := range []string{"BYE c1>c2", "BYE c2>c1"} {
					if !slices.Contains(peer.requests(consultID), want) {
						t.Errorf("no %s (to the %s) in the consultation call: %s", want, map[bool]string{true: "target", false: "transferor"}[want == "BYE c1>c2"], got)
					}
				}
				if s.proxied.get(consultID+"|o") != nil {
					t.Error("the consultation call's record kept")
				}
			} else {
				if len(peer.requests(consultID)) != 0 {
					t.Errorf("the consultation call, whose target had nothing yet, got %s", got)
				}
				if s.proxied.get(consultID+"|o") != consult || consult.taken.Load() {
					t.Error("the consultation call's record not kept as it was")
				}
				if !consult.pd.Claim() {
					t.Error("the consultation call's record not given back")
				}
				consult.pd.Unclaim()
			}
			for deadline := time.Now().Add(3 * time.Second); s.Dialogs() != 0 || srv.Active() != 0; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("left: %d dialogs, %d media endpoints", s.Dialogs(), srv.Active())
				}
			}
		})
	}
}
