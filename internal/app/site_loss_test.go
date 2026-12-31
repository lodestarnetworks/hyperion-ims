package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

type siteLossCore struct {
	HSS, Dir, Peer string
	TAS            bool // with the built-in services
	Charged        bool // chargedCore
}

// Run the preferred I/S-CSCF in a separate copy of this test executable.
// Killing this child bypasses App.Close, the final replication flush and
// the cluster goodbye. The parent owns all temporary files.
func startSiteLossCore(t *testing.T, hss *fakeHSS, other *App, tweaks ...func(*siteLossCore)) *exec.Cmd {
	t.Helper()
	spec := siteLossCore{HSS: hss.addr, Dir: t.TempDir(), Peer: other.Cluster.Addr()}
	for _, f := range tweaks {
		f(&spec)
	}
	token, err := cluster.NewToken(other.Cluster.Dir(), spec.Peer, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.Join(spec.Dir, "core-a", token, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestSiteLossCallContinuity$", "-test.timeout=60s")
	cmd.Env = append(os.Environ(), "HYPERION_TEST_SITE_LOSS_CORE=1", "TMPDIR="+t.TempDir(), "GORACE=halt_on_error=1")
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		in.Close()
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	if err := json.NewEncoder(in).Encode(spec); err != nil {
		t.Fatal(err)
	}
	var ready bool
	if err := json.NewDecoder(out).Decode(&ready); err != nil || !ready {
		t.Fatalf("primary core did not start: %v", err)
	}
	return cmd
}

// prefersCoreA waits until core-b sees core-a, and the edge names core-a, at
// its own site, before core-b. It has to do so for a while: a node that has
// just come is named last, and the two did not come at the same moment.
func prefersCoreA(t *testing.T, edge, b *App) {
	t.Helper()
	var since time.Time
	eventuallyApp(t, "access prefers the local core and sees the survivor", func() bool {
		p := edge.Cluster.Pool("scscf", "")
		if len(p) != 2 || p[0].Name != "core-a" || p[1].Name != "core-b" || !b.Cluster.Alive("core-a") {
			since = time.Time{}
			return false
		}
		if since.IsZero() {
			since = time.Now()
		}
		return time.Since(since) > 400*time.Millisecond
	})
}

// TestSiteLossCallContinuity loses the serving core during a call. The
// P-CSCF, its RTP relay and a simulated HSS remain available on loopback.
func TestSiteLossCallContinuity(t *testing.T) {
	if os.Getenv("HYPERION_TEST_SITE_LOSS_CORE") == "1" {
		var spec siteLossCore
		if err := json.NewDecoder(os.Stdin).Decode(&spec); err != nil {
			t.Fatal(err)
		}
		kind := "core"
		if spec.TAS {
			kind = "full"
		}
		clusterNode(t, &fakeHSS{addr: spec.HSS}, "core-a", "alpha", kind, 24761, nil, func(c *config.Config) {
			c.Cluster.Dir, c.Cluster.Peers = spec.Dir, []string{spec.Peer}
			if spec.Charged {
				chargedCore(c)
			}
		})
		if err := json.NewEncoder(os.Stdout).Encode(true); err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, os.Stdin) // also exit if the parent disappears
		return
	}

	hss := &fakeHSS{}
	hss.start(t)
	b := clusterNode(t, hss, "core-b", "beta", "core", 24771, nil)
	edge := clusterNode(t, hss, "access", "alpha", "edge", 25761, b, func(c *config.Config) {
		c.PCSCF.Media = "builtin"
		c.Media.Builtin.Address = "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 37600, 37699
	})
	a := startSiteLossCore(t, hss, b)
	prefersCoreA(t, edge, b)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	phone := func(imsi string) (*ua.UA, *net.UDPConn) {
		t.Helper()
		tr, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		u, err := ua.New(tr, ua.Config{IMSI: imsi, Domain: testDomain, K: testK, OPc: testOPc,
			PCSCF: netip.MustParseAddrPort("127.0.0.1:25761")})
		if err != nil {
			t.Fatal(err)
		}
		rtp := rtpSocket(t)
		u.MediaPort, u.MediaSDP = rtp.LocalAddr().(*net.UDPAddr).Port, pcmaSDP
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
		return u, rtp
	}
	alice, aliceRTP := phone("001010000000001")
	bob, bobRTP := phone("001010000000002")
	registrations := func(origin string) {
		t.Helper()
		eventuallyApp(t, "both registrations from "+origin, func() bool {
			for _, u := range []*ua.UA{alice, bob} {
				r, ok := b.S.Reg.Get(u.IMPU)
				if !ok || r.State != "registered" || len(r.Contacts) != 1 || r.Contacts[0].URI != u.Contact {
					return false
				}
				it, ok := b.Cluster.Get(NSReg, registrar.Key(r))
				if !ok || it.Del || it.Node != origin {
					return false
				}
			}
			return true
		})
	}
	registrations("core-a")
	offers := make(chan *sip.Message, 4)
	bob.SetOnInvite(func(_ *ua.Dialog, inv *sip.Message) (int, []byte) {
		offers <- inv
		return 200, pcmaSDP(bob.MediaPort)
	})
	infos := make(chan *sip.Message, 4)
	bob.SetHooks(func(m *sip.Message) { infos <- m }, nil)

	call := func() (*ua.Dialog, netip.AddrPort, netip.AddrPort) {
		t.Helper()
		d, res, err := alice.Call(ctx, "tel:+"+bobPhone)
		if err != nil || res == nil || res.StatusCode != 200 {
			t.Fatalf("INVITE: %v %+v", err, res)
		}
		var offer *sip.Message
		select {
		case offer = <-offers:
		case <-ctx.Done():
			t.Fatal("no INVITE reached the called phone")
		}
		if offer.CallID() != d.CallID || len(edge.relay.Load().Sessions()) != 2 {
			t.Fatal("expected the offered dialog and two media anchors")
		}
		toBob, toAlice := sdpTarget(t, res.Body), sdpTarget(t, offer.Body)
		for _, dst := range []netip.AddrPort{toBob, toAlice} {
			if !dst.Addr().IsLoopback() || dst.Port() < 37600 || dst.Port() > 37699 {
				t.Fatalf("unexpected media target %v", dst)
			}
		}
		return d, toBob, toAlice
	}
	release := func(d *ua.Dialog, packets uint64) {
		t.Helper()
		if r, err := alice.Hangup(ctx, d); err != nil || r == nil || r.StatusCode != 200 {
			t.Fatalf("BYE: %v %+v", err, r)
		}
		eventuallyApp(t, "both core and edge legs released", func() bool {
			return b.Calls.LiveCount() == 0 && edge.Calls.LiveCount() == 0 && len(edge.relay.Load().Sessions()) == 0 &&
				bob.Dialog(d.CallID) == nil && len(b.Calls.Recent(8, d.CallID)) == 2 && len(edge.Calls.Recent(8, d.CallID)) == 2
		})
		for node, function := range map[*App]string{b: "scscf", edge: "pcscf"} {
			legs := map[string]bool{}
			for _, c := range node.Calls.Recent(8, d.CallID) {
				if c.CallID != d.CallID || c.Function != function || c.State != "ended" || c.Answered.IsZero() {
					t.Fatalf("unexpected %s record: %+v", function, c)
				}
				legs[c.Leg] = true
				if node == edge && (c.MediaStats == nil || c.MediaStats.FromCaller.Packets != packets || c.MediaStats.FromCallee.Packets != packets) {
					t.Fatalf("expected %d packets each way on %s: %+v", packets, c.Leg, c.MediaStats)
				}
			}
			if !legs["orig"] || !legs["term"] {
				t.Fatalf("%s recorded legs %v", function, legs)
			}
		}
	}

	d, toBob, toAlice := call()
	var seq uint16
	rtpBetween(t, aliceRTP, bobRTP, toBob, toAlice, 16, &seq)
	eventuallyApp(t, "both answered legs replicated from core-a", func() bool {
		for _, leg := range []string{"orig", "term"} {
			it, ok := b.Cluster.Get(NSDlg, calls.Key("scscf", d.CallID, leg))
			if !ok || it.Del || it.Node != "core-a" {
				return false
			}
		}
		return b.Calls.LiveCount() == 0
	})

	start := time.Now()
	if err := a.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	var crashed *exec.ExitError
	if err := a.Wait(); !errors.As(err, &crashed) || crashed.ExitCode() != -1 {
		t.Fatalf("expected abrupt primary process exit, got %v", err)
	}
	// Media must keep using exactly the same SDP endpoints and sockets.
	rtpBetween(t, aliceRTP, bobRTP, toBob, toAlice, 16, &seq)
	eventuallyApp(t, "both peers detect an unannounced loss", func() bool {
		for _, n := range []*App{edge, b} {
			m, ok := n.Cluster.Member("core-a")
			if !ok || m.State != "dead" {
				return false
			}
		}
		return true
	})
	detected := time.Since(start)
	const signal = "Signal=5\r\nDuration=160\r\n"
	if r, err := alice.Send(ctx, d, sip.MethodInfo, "application/dtmf-relay", []byte(signal)); err != nil || r == nil || r.StatusCode != 200 {
		t.Fatalf("INFO after primary loss: %v %+v", err, r)
	}
	select {
	case m := <-infos:
		if m.CallID() != d.CallID || string(m.Body) != signal {
			t.Fatal("wrong in-dialog INFO after primary loss")
		}
	case <-ctx.Done():
		t.Fatal("INFO never reached the called phone")
	}
	if live, answered := b.Calls.Count(); live != 2 || answered != 2 {
		t.Fatalf("survivor should have adopted both legs, got live=%d answered=%d", live, answered)
	}
	adopted := time.Since(start)
	rtpBetween(t, aliceRTP, bobRTP, toBob, toAlice, 16, &seq)
	release(d, 48)

	// A fresh INVITE must also work before either UE sends another REGISTER.
	registrations("core-a")
	fresh, toBob, toAlice := call()
	if fresh.CallID == d.CallID {
		t.Fatal("second call reused the first dialog")
	}
	rtpBetween(t, aliceRTP, bobRTP, toBob, toAlice, 16, &seq)
	release(fresh, 16)
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("refresh through surviving core: %v", err)
		}
	}
	registrations("core-b")
	t.Logf("abrupt core exit to observed loss %v, to successful INFO %v. 48 RTP packets each way on the existing call, 16 each way before registration refresh on a fresh call", detected, adopted)
}
