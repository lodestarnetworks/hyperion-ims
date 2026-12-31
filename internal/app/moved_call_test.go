package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// otherPCSCF stands for the P-CSCF of the node the floating address has moved
// to: it answers requests for calls it does not know 481. It shares the
// address with this node's own listener (SO_REUSEPORT), as both run on one
// host here; with 64 sockets nearly every sender's packets reach it.
func otherPCSCF(t *testing.T, addr string) *atomic.Int32 {
	t.Helper()
	var got atomic.Int32
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1) })
	}}
	for range 64 {
		pc, err := lc.ListenPacket(context.Background(), "udp4", addr)
		if err != nil {
			t.Skip(err)
		}
		t.Cleanup(func() { pc.Close() })
		go func() {
			b := make([]byte, 65536)
			for {
				n, from, err := pc.ReadFrom(b)
				if err != nil {
					return
				}
				m, err := sip.Parse(append([]byte(nil), b[:n]...))
				if err != nil || m.StatusCode != 0 || m.Method == sip.MethodAck {
					continue
				}
				got.Add(1)
				_, _ = pc.WriteTo(sip.NewResponse(m, 481, "", "other").Bytes(), from)
			}
		}()
	}
	return &got
}

// joinCluster adds a node to a cluster that does nothing but keep its records.
func joinCluster(t *testing.T, to *cluster.Cluster, name string) *cluster.Cluster {
	t.Helper()
	dir := filepath.Join(t.TempDir(), name)
	tok, err := cluster.NewToken(to.Dir(), to.Addr(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.Join(dir, name, tok, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	cl, err := cluster.New(cluster.Options{Dir: dir, Node: name, Listen: "127.0.0.1:0", Peers: []string{to.Addr()}, Log: slog.New(slog.DiscardHandler),
		Heartbeat: 100 * time.Millisecond, DeadAfter: 700 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cl.Stop)
	eventuallyApp(t, name+" joined", func() bool { return cl.Alive(to.Name()) && to.Alive(name) })
	return cl
}

// TestCallWhoseAddressMoved: a node holds the floating address its P-CSCF is on
// and has a call up. The address moves to another node (the preferred one is
// back), whose relay carries the audio on but whose P-CSCF knows nothing of the
// call. When the far end hangs up, its BYE still comes to this node's S-CSCF,
// and ends what the P-CSCF holds for the call: its record and the bearer. When
// the phone hangs up, the other node gets its BYE. What this node holds ends
// when that node lets go of the silent media, and the far end is told then.
func TestCallWhoseAddressMoved(t *testing.T) {
	for _, farEnd := range []bool{true, false} {
		t.Run(fmt.Sprintf("the far end hangs up %v", farEnd), func(t *testing.T) { movedCall(t, farEnd, false) })
	}
}

// TestCallWhosePhoneMoved is the same with cluster.recover_mobile_calls: the
// phone has gone with the address. The other node is of a version that keeps the
// phones and not their calls, so this one keeps the call. The far end's BYE is
// for the other node, which can tell the phone. What this one holds ends with it
// all the same.
func TestCallWhosePhoneMoved(t *testing.T) {
	for _, farEnd := range []bool{true, false} {
		t.Run(fmt.Sprintf("the far end hangs up %v", farEnd), func(t *testing.T) { movedCall(t, farEnd, true) })
	}
}

func movedCall(t *testing.T, farEnd, phones bool) {
	fi := &fakeInterface{}
	fi.install(t)
	hss := &fakeHSS{}
	hss.start(t)
	carrier, atCarrier := dialogPeer(t, "127.0.0.72:0", "carrier")
	a, newUE := startIMS(t, hss, func(c *config.Config) {
		c.Listeners = []config.Listener{
			{Name: "p", Proto: "udp", Address: "127.0.0.1:25060"}, // the floating address
			{Name: "i", Proto: "udp", Address: "127.0.0.3:24060"},
			{Name: "s", Proto: "udp", Address: "127.0.0.3:26060"},
		}
		c.PCSCF.Media = "builtin"
		c.Media.Builtin.Address = "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 36400, 36499
		c.Media.Recording = config.Recording{Enabled: true, All: true}
		c.Node.Name, c.Node.Site = "n-b", "leeds"
		c.Cluster = config.Cluster{Enabled: true, Listen: "127.0.0.1:0", Heartbeat: config.D(100 * time.Millisecond),
			DeadAfter: config.D(700 * time.Millisecond), FailoverTimeout: config.D(time.Second),
			Floating: []config.FloatingAddress{{Address: "127.0.0.1/8", Interface: "lo", Priority: 100}}, RecoverMobileCalls: phones}
		if err := cluster.Init(filepath.Join(c.Data.Dir, "cluster"), "test", "n-b"); err != nil {
			t.Fatal(err)
		}
		c.Routing.Trunks = []config.Trunk{{ID: "a", Name: "Carrier", Enabled: true, Address: carrier.Local().String(),
			Transport: "udp", DialFormat: "e164", CLIFormat: "e164"}}
		c.Routing.Rules = []config.Rule{{ID: "uk", Name: "UK", Priority: 100, Enabled: true,
			Match: config.Match{Direction: "originating", Prefixes: []string{"44"}}, Action: "route", Trunks: []string{"a"}}}
	})
	vip := netip.MustParseAddr("127.0.0.1")
	eventuallyApp(t, "this node holds the address", func() bool { return a.float.holds(vip) })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	alice := newUE("001010000000001")
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	microphone := rtpSocket(t)
	alice.MediaPort = portOf(microphone)
	_, res, err := alice.Call(ctx, "tel:+442079460000")
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("call to the carrier: %v %+v", err, res)
	}
	var seq uint16
	eventuallyApp(t, "what the phone says, in the recording", func() bool {
		seq++
		if _, err := microphone.WriteToUDPAddrPort(rtpPCMA(7, seq, bytes.Repeat([]byte{0x12}, 160)), sdpTarget(t, res.Body)); err != nil {
			t.Fatal(err)
		}
		files, _ := filepath.Glob(filepath.Join(a.Env.Cfg().RecordingDir(), "*", "*.wav.part"))
		st, err := os.Stat(strings.Join(files, " "))
		return err == nil && st.Size() > 44
	})
	inv := nextRequest(atCarrier, sip.MethodInvite, 3*time.Second)
	if inv == nil {
		t.Fatal("no INVITE at the carrier")
	}
	var holder *cluster.Cluster
	if phones {
		holder = joinCluster(t, a.Cluster, "n-a")
		holder.SetLocal([]string{"pcscf"}, nil, []string{nsPhones + vip.String(), NSMedia}, "")
		holder.SetFloating([]failover.Claim{{Address: vip.String()}})
		eventuallyApp(t, "what the other node keeps", func() bool { m, _ := a.Cluster.Member("n-a"); return len(m.Wants) > 0 && len(m.Floating) > 0 })
	}
	a.stopFailover() // the address moves to the other node; this one goes on
	if a.float.holds(vip) {
		t.Fatal("the address is still here")
	}
	other := otherPCSCF(t, "127.0.0.1:25060")
	// The other node's sockets share the address with this one's, and a request
	// can reach the wrong one. What counts is whether it went out at all: one
	// that is handed over in memory arrives as the very same bytes.
	var sent, inMemory atomic.Int32
	var last atomic.Pointer[byte]
	a.TM.SetTrace(func(out bool, _ string, _, remote netip.AddrPort, data []byte) {
		switch {
		case out && remote == netip.MustParseAddrPort("127.0.0.1:25060") && bytes.HasPrefix(data, []byte("BYE ")):
			sent.Add(1)
			last.Store(&data[0])
		case !out && len(data) > 0 && last.Load() == &data[0]:
			inMemory.Add(1)
		}
	})
	if !farEnd {
		// The phone's BYE is the other node's business now (it answers 481).
		// Its relay lets go of the session when nothing comes any more.
		var key string
		for _, c := range a.Calls.Live() {
			if c.Function == "pcscf" {
				key = c.Key
			}
		}
		it, ok := a.Cluster.Get(NSMedia, key)
		if !ok || it.Del {
			t.Fatalf("no copy of the session %q", key)
		}
		if holder == nil {
			holder = joinCluster(t, a.Cluster, "n-a")
		}
		if _, err := holder.Put(NSMedia, key, json.RawMessage(it.Data), time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		eventuallyApp(t, "the session with the other node", func() bool { it, _ := a.Cluster.Get(NSMedia, key); return it.Node == "n-a" })
		if a.Calls.LiveCount() == 0 {
			t.Fatal("the call ended while the other node carries it")
		}
		holder.Delete(NSMedia, key)
		if nextRequest(atCarrier, sip.MethodBye, 5*time.Second) == nil {
			t.Error("the far end was not told that the call is over")
		}
		eventuallyApp(t, "every leg of the call ended here", func() bool { return a.Calls.LiveCount() == 0 })
		// The leg's record says where the call was recorded while it was here.
		for _, c := range a.Calls.Recent(8, "") {
			if c.Function != "pcscf" {
				continue
			}
			if c.MediaStats == nil || len(c.MediaStats.RecordingParts) != 1 || c.MediaStats.RecordingParts[0].Node != "n-b" {
				t.Errorf("the P-CSCF recorded %+v of the media", c.MediaStats)
			} else if _, err := os.Stat(c.MediaStats.RecordingParts[0].File); err != nil {
				t.Errorf("the P-CSCF names a recording: %v", err)
			}
		}
		return
	}
	contact, err := sip.ParseAddr(inv.First(sip.HdrContact))
	if err != nil {
		t.Fatal(err)
	}
	bye := &sip.Message{Method: sip.MethodBye, RequestURI: contact.URI.String()}
	bye.Headers = []sip.Header{{Name: sip.HdrMaxForwards, Value: "70"}}
	routes := inv.Values(sip.HdrRecordRoute)
	for _, rr := range routes {
		bye.Headers = append(bye.Headers, sip.Header{Name: sip.HdrRoute, Value: rr})
	}
	bye.Headers = append(bye.Headers, sip.Header{Name: sip.HdrFrom, Value: inv.Get(sip.HdrTo) + ";tag=carrier"}, sip.Header{Name: sip.HdrTo, Value: inv.Get(sip.HdrFrom)},
		sip.Header{Name: sip.HdrCallID, Value: inv.CallID()}, sip.Header{Name: sip.HdrCSeq, Value: "1 BYE"})
	first, err := sip.ParseAddr(routes[0])
	if err != nil {
		t.Fatal(err)
	}
	hop := netip.AddrPortFrom(netip.MustParseAddr(first.URI.HostAddr()), uint16(first.URI.PortOrDefault()))
	bctx, bcancel := context.WithTimeout(ctx, 4*time.Second)
	defer bcancel()
	code := 0 // none: the handset cannot be reached from here any more
	if res, err := carrier.Do(bctx, bye, hop, nil); err == nil {
		code = res.StatusCode
	}
	eventuallyApp(t, "every leg of the call ended here", func() bool { return a.Calls.LiveCount() == 0 })
	if n := other.Load(); n != 0 && !phones {
		t.Errorf("the other node was asked %d times about a call it does not know", n)
	}
	if n, kept := sent.Load(), inMemory.Load(); n == 0 || (kept == 0) != phones {
		t.Errorf("the BYE for the phone went %d times to its address, %d of them to this node's own P-CSCF; the phone is elsewhere: %v", n, kept, phones)
	}
	for _, c := range a.Calls.Recent(8, "") {
		if c.Function == "pcscf" && (c.Code != 200 || c.EndedBy != "network" || c.Reason != "BYE") {
			t.Errorf("the P-CSCF recorded %d %q by %s", c.Code, c.Reason, c.EndedBy)
		}
	}
	t.Logf("the carrier hung up and got %d", code)
}
