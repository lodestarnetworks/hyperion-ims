package app

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/trace"
)

// compatProbeNode starts a node whose S-CSCF listens on a UDP port of its
// own, with finished transactions kept for linger, and returns it with
// that port's address.
func compatProbeNode(t *testing.T, linger time.Duration) (*App, netip.AddrPort) {
	t.Helper()
	cfg := config.Default()
	old := cfg.IMS.Domain
	cfg.IMS.Domain = "ims.example.org"
	cfg.RederiveDomain(old)
	cfg.Listeners = []config.Listener{{Name: "s", Proto: "udp", Address: "127.0.0.1:0"}}
	cfg.PCSCF.Enabled, cfg.ICSCF.Enabled = false, false
	cfg.SCSCF.Listeners = []string{"s"}
	cfg.Timers.Linger = config.D(linger)
	cfg.HTTP.Listen = "127.0.0.1:0"
	cfg.Data.Dir = t.TempDir()
	cfg.Security.AdminPassword = "test"
	cfg.ApplyDefaults()
	a, err := New(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := a.Start(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); cancel() })
	for _, l := range a.TM.Listeners() {
		if l.Cfg.Name == "s" {
			return a, l.LocalAddr()
		}
	}
	t.Fatal("the S-CSCF listener is not open")
	return nil, netip.AddrPort{}
}

// compatOptions is an OPTIONS to dst with callID from the address of c,
// as the liveness check sends it, with its branch.
func compatOptions(c *net.UDPConn, dst netip.AddrPort, callID string) ([]byte, string) {
	me := netip.MustParseAddrPort(c.LocalAddr().String())
	branch := sip.NewBranch()
	m := &sip.Message{Method: sip.MethodOptions, RequestURI: "sip:" + dst.String()}
	m.Set(sip.HdrVia, sip.FormatVia("UDP", me.Addr().String(), int(me.Port()), branch, true))
	m.Set(sip.HdrMaxForwards, "70")
	m.Set(sip.HdrFrom, "<sip:+447700900123@ims.example.org>;tag="+sip.NewTag())
	m.Set(sip.HdrTo, "<sip:"+dst.String()+">")
	m.Set(sip.HdrCallID, callID)
	m.Set(sip.HdrCSeq, "1 "+sip.MethodOptions)
	m.Set(sip.HdrContentLength, "0")
	return m.Bytes(), branch
}

// compatSocket is a UDP socket on a loopback address.
func compatSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// compatAsk sends req from c to dst, again every half second while it has
// no answer (RFC 3261 §17.1.2.2), and returns the final response for
// branch.
func compatAsk(t *testing.T, c *net.UDPConn, dst netip.AddrPort, req []byte, branch string) *sip.Message {
	t.Helper()
	buf := make([]byte, 4096)
	for range 4 {
		if _, err := c.WriteToUDPAddrPort(req, dst); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		for {
			n, err := c.Read(buf)
			if err != nil {
				break
			}
			resp, err := sip.Parse(buf[:n])
			if err != nil || resp.IsRequest() || resp.StatusCode < 200 {
				continue
			}
			if via, ok := resp.TopVia(); ok && strings.Contains(via.Params, branch) {
				return resp
			}
		}
	}
	t.Fatalf("OPTIONS %s was not answered", branch)
	return nil
}

// compatServerTxns waits up to d for the node's server transactions to
// number want, and returns how many there are.
func compatServerTxns(a *App, want int, d time.Duration) int {
	deadline := time.Now().Add(d)
	for {
		srv, _ := a.TL.Counts()
		if srv == want || time.Now().After(deadline) {
			return srv
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestCompatProbeTransactionsEnd (R11-COMPAT-PROBE-TXNS): each liveness
// probe left a server transaction for timers.linger (64*T1, 32 s, by
// default), so the probes of ten listeners checked every few seconds kept
// well over a hundred: most of a quiet node's ims_transactions{kind=
// "server"}. A probe's transaction now ends once it is answered. A
// phone's OPTIONS, which is not a probe, keeps its transaction for the
// linger, absorbing the request sent again as before.
func TestCompatProbeTransactionsEnd(t *testing.T) {
	const linger = 3 * time.Second
	a, dst := compatProbeNode(t, linger)
	if n := compatServerTxns(a, 0, 2*time.Second); n != 0 {
		t.Fatalf("%d server transactions on an idle node", n)
	}
	// Ten listeners, three checks.
	c := compatSocket(t)
	for range 30 {
		req, branch := compatOptions(c, dst, trace.ProbeCallID())
		if resp := compatAsk(t, c, dst, req, branch); resp.StatusCode != 200 {
			t.Fatalf("probe answered %d", resp.StatusCode)
		}
	}
	if n := compatServerTxns(a, 0, linger/2); n != 0 {
		t.Fatalf("%d server transactions kept by 30 answered probes", n)
	}

	req, branch := compatOptions(c, dst, sip.NewCallID(""))
	if resp := compatAsk(t, c, dst, req, branch); resp.StatusCode < 200 {
		t.Fatalf("a phone's OPTIONS answered %d", resp.StatusCode)
	}
	time.Sleep(linger / 3)
	if n, _ := a.TL.Counts(); n != 1 {
		t.Fatalf("%d server transactions after a phone's OPTIONS, want its own", n)
	}
	// Sent again, it is absorbed by that transaction, which answers it.
	absorbed := a.TL.Stats.RxRetransmissions.Load()
	if resp := compatAsk(t, c, dst, req, branch); resp.StatusCode < 200 {
		t.Fatalf("a phone's OPTIONS sent again answered %d", resp.StatusCode)
	}
	if a.TL.Stats.RxRetransmissions.Load() == absorbed {
		t.Error("the phone's OPTIONS sent again was not taken as a retransmission")
	}
	if n, _ := a.TL.Counts(); n != 1 {
		t.Errorf("%d server transactions after the phone's OPTIONS came again", n)
	}
	if n := compatServerTxns(a, 0, linger+2*time.Second); n != 0 {
		t.Fatalf("%d server transactions after the linger", n)
	}
}

// TestCompatProbesOnlyThisNodes: what is answered as a probe, before any
// function sees it, is unchanged: an OPTIONS over UDP from an address of
// this host (loopback, or the listener's own) with a Call-ID only this
// process makes. Anything else goes to the function, with its own
// transaction.
func TestCompatProbesOnlyThisNodes(t *testing.T) {
	probe, other := trace.ProbeCallID(), sip.NewCallID("")
	local := netip.MustParseAddrPort("192.0.2.10:5060")
	for _, c := range []struct {
		what     string
		method   string
		callID   string
		recv     *sip.RecvInfo
		isAProbe bool
	}{
		{"from loopback", sip.MethodOptions, probe, &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort("127.0.0.1:40000"), Local: local}, true},
		{"from the listener's own address", sip.MethodOptions, probe, &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort("192.0.2.10:40000"), Local: local}, true},
		{"from another address", sip.MethodOptions, probe, &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort("198.51.100.7:5060"), Local: local}, false},
		{"over TCP", sip.MethodOptions, probe, &sip.RecvInfo{Proto: "TCP", Src: netip.MustParseAddrPort("127.0.0.1:40000"), Local: local}, false},
		{"handed over in memory", sip.MethodOptions, probe, &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort("127.0.0.1:40000"), Local: local, Loopback: true}, false},
		{"with another Call-ID", sip.MethodOptions, other, &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort("127.0.0.1:40000"), Local: local}, false},
		{"another method", sip.MethodInvite, probe, &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort("127.0.0.1:40000"), Local: local}, false},
		{"not received", sip.MethodOptions, probe, nil, false},
	} {
		m := &sip.Message{Method: c.method, RequestURI: "sip:" + local.String(), Recv: c.recv}
		m.Set(sip.HdrCallID, c.callID)
		if got := isProbe(m); got != c.isAProbe {
			t.Errorf("%s: taken as a probe %v, want %v", c.what, got, c.isAProbe)
		}
	}
}
