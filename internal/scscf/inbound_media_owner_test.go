package scscf

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// inboundOwnerAnchor is a media anchor whose name, the first time it is
// asked for while swap says so (swap returns true), is given after swap
// has run: anchoringOf asks for it before it looks the leg up. It counts
// the sessions it deletes.
type inboundOwnerAnchor struct {
	mu      sync.Mutex
	swap    func() bool
	deleted atomic.Int32
}

func (f *inboundOwnerAnchor) Name() string {
	f.mu.Lock()
	swap := f.swap
	f.swap = nil
	f.mu.Unlock()
	if swap != nil && !swap() {
		f.mu.Lock()
		f.swap = swap
		f.mu.Unlock()
	}
	return "builtin"
}

func (f *inboundOwnerAnchor) Offer(_ context.Context, d media.SDP) ([]byte, error) {
	return d.Body, nil
}

func (f *inboundOwnerAnchor) Answer(_ context.Context, d media.SDP) ([]byte, error) {
	return d.Body, nil
}

func (f *inboundOwnerAnchor) Delete(context.Context, string) (media.Stats, error) {
	f.deleted.Add(1)
	return media.Stats{}, nil
}

func (f *inboundOwnerAnchor) Sessions() []media.SessionInfo { return nil }

// TestInboundMediaStaleLeg (R11B-SCSCF-STALE-END): a carrier's call whose
// leg ends while its media is being anchored, and starts again with the
// same key (the carrier's INVITE sent again), which is anchored by then.
// The media anchor is not the first leg's any more: its INVITE is refused
// with 503 as when the relay is unavailable, and the new leg goes on with
// its anchoring, until it ends itself.
func TestInboundMediaStaleLeg(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), nil)
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	table := calls.NewTable(16, t.TempDir())
	t.Cleanup(table.Close)
	s := &SCSCF{Env: core.NewEnv(config.Default(), slog.Default(), eng, events.NewBus(16), table)}
	s.Node = eng.NewNode(s, proxy.NodeConfig{NoResponse: time.Second})
	s.hostAddrs.setLookup(loopbackOnly)
	inner, err := tm.Listen(transport.ListenerConfig{Name: "inner", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0"), Workers: 1}, s.Node.Handler())
	if err != nil {
		t.Fatal(err)
	}
	s.Node.SetListeners([]*transport.Listener{inner})
	carrier, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { carrier.Close() })
	cfg := config.Default()
	cfg.SCSCF.Media = "builtin"
	cfg.Routing.IMSDirectory = false
	cfg.Routing.Trunks = []config.Trunk{{ID: "a", Enabled: true, Address: carrier.LocalAddr().String(),
		InboundIPs: []string{carrier.LocalAddr().String()}, AnchorMedia: true}}
	s.SetConfig(cfg)

	const callID = "inbound-stale@carrier.example"
	key := calls.Key("scscf", callID, "inbound")
	anchor := &inboundOwnerAnchor{}
	retried := make(chan *calls.Call, 1)
	anchor.swap = func() bool {
		if c, ok := s.Calls.Get(key); !ok || c.Trunk != "a" {
			return false
		}
		s.Calls.End(key, 487, "Request Terminated", "caller")
		again := s.Calls.Start(&calls.Call{Key: key, CallID: callID, Function: "scscf", Leg: "inbound", FromTag: "retry"})
		if s.AnchorLeg("builtin", key, callID, "retry", core.MediaOptions{CallerIface: "external", CalleeIface: "core"}) == nil {
			t.Error("the leg started again was not anchored")
		}
		retried <- again
		return true
	}
	s.SetAnchors(map[string]media.Anchor{"builtin": anchor})

	ruri := "sip:+441632960123@" + inner.LocalAddr().String()
	branch := sip.NewBranch()
	head := fmt.Sprintf("Via: SIP/2.0/UDP %s;branch=%s;rport\r\nFrom: <sip:+441632960100@carrier.example>;tag=first\r\n",
		carrier.LocalAddr(), branch)
	invite := fmt.Sprintf("INVITE %s SIP/2.0\r\n%sTo: <sip:+441632960123@ims.example>\r\nCall-ID: %s\r\nCSeq: 1 INVITE\r\n"+
		"Contact: <sip:carrier@%s>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n", ruri, head, callID, carrier.LocalAddr())
	if _, err := carrier.WriteToUDPAddrPort([]byte(invite), inner.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	var final *sip.Message
	buf := make([]byte, 4096)
	_ = carrier.SetReadDeadline(time.Now().Add(3 * time.Second))
	for final == nil {
		n, _, err := carrier.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatal("no final response to the carrier's INVITE")
		}
		if m, err := sip.Parse(buf[:n]); err == nil && !m.IsRequest() && m.CallID() == callID && m.StatusCode >= 200 {
			final = m
		}
	}
	ack := fmt.Sprintf("ACK %s SIP/2.0\r\n%sTo: %s\r\nCall-ID: %s\r\nCSeq: 1 ACK\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
		ruri, head, final.Get(sip.HdrTo), callID)
	if _, err := carrier.WriteToUDPAddrPort([]byte(ack), inner.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if final.StatusCode != 503 {
		t.Fatalf("the INVITE answered %d %s, want 503", final.StatusCode, final.Reason)
	}
	var again *calls.Call
	select {
	case again = <-retried:
	case <-time.After(time.Second):
		t.Fatal("the leg did not start again while its media was being anchored")
	}
	// A leg ended as the INVITE is answered ends at once: one still up a
	// moment later stays up.
	for deadline := time.Now().Add(300 * time.Millisecond); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if live, ok := s.Calls.Get(key); !ok || live != again {
			break
		}
	}
	if live, ok := s.Calls.Get(key); !ok || live != again {
		t.Fatal("the leg started again ended with the first one's INVITE")
	}
	if n := anchor.deleted.Load(); n != 0 {
		t.Fatalf("%d media sessions deleted while the leg started again goes on", n)
	}
	for _, c := range s.Calls.Recent(16, callID) {
		if c.FromTag == "first" && c.Code != 487 {
			t.Errorf("the first leg's record: %d %q, want its own end (487)", c.Code, c.Reason)
		}
	}
	if _, ok := s.Calls.End(key, 200, "", "party"); !ok {
		t.Fatal("the leg started again did not end")
	}
	if n := anchor.deleted.Load(); n != 1 {
		t.Errorf("the leg started again ended with %d media sessions deleted, want its own", n)
	}
}
