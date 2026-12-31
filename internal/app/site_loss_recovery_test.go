package app

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestSiteLossNewRegistration stops the whole first IMS process, including
// its P-CSCF and media relay. The simulated HSS remains independent. The
// test UEs explicitly select the second P-CSCF and open new sockets.
func TestSiteLossNewRegistration(t *testing.T) {
	const first, second = "127.0.0.1:25781", "127.0.0.1:25791"
	access := func(addr string, base int) func(*config.Config) {
		return func(c *config.Config) {
			c.Listeners = append(c.Listeners, config.Listener{Name: "p", Proto: "udp", Address: addr})
			c.PCSCF.Enabled, c.PCSCF.Listeners = true, []string{"p"}
			c.PCSCF.ICSCF = "sip:icscf.pool.test"
			c.PCSCF.Media = "builtin"
			c.Media.Builtin.Address = "127.0.0.1"
			c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = base, base+99
		}
	}
	if dir := os.Getenv("HYPERION_TEST_SITE_LOSS_PRIMARY"); dir != "" {
		hss := &fakeHSS{addr: os.Getenv("HYPERION_TEST_SITE_LOSS_HSS")}
		clusterNode(t, hss, "ims-a", "alpha", "core", 24781, nil, access(first, 37700), func(c *config.Config) {
			c.Cluster.Dir = dir
		})
		if err := os.WriteFile(filepath.Join(dir, "ready"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}

	hss := &fakeHSS{}
	hss.start(t)
	b := clusterNode(t, hss, "ims-b", "beta", "core", 24791, nil, access(second, 37800))
	dir := t.TempDir()
	token, err := cluster.NewToken(b.Cluster.Dir(), b.Cluster.Addr(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.Join(dir, "ims-a", token, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestSiteLossNewRegistration$", "-test.timeout=60s")
	cmd.Env = append(os.Environ(), "HYPERION_TEST_SITE_LOSS_PRIMARY="+dir, "HYPERION_TEST_SITE_LOSS_HSS="+hss.addr,
		"TMPDIR="+t.TempDir(), "GORACE=halt_on_error=1")
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	in, err := cmd.StdinPipe()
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
	eventuallyApp(t, "primary IMS ready", func() bool {
		_, err := os.Stat(filepath.Join(dir, "ready"))
		return err == nil && b.Cluster.Alive("ims-a")
	})
	time.Sleep(400 * time.Millisecond) // a node that has just come names the others first in its pools

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	// Keep the old sockets open. A stale route can still reach the old
	// instance, but only the new phone's INVITE and RTP can pass the test.
	phone := func(imsi, addr string) (*ua.UA, *net.UDPConn) {
		t.Helper()
		tr, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		u, err := ua.New(tr, ua.Config{IMSI: imsi, Domain: testDomain, K: testK, OPc: testOPc, PCSCF: netip.MustParseAddrPort(addr)})
		if err != nil {
			t.Fatal(err)
		}
		rtp := rtpSocket(t)
		u.MediaPort, u.MediaSDP = rtp.LocalAddr().(*net.UDPAddr).Port, pcmaSDP
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("REGISTER at %s: %v", addr, err)
		}
		return u, rtp
	}
	var seq uint16
	exercise := func(site, addr string, base uint16) string {
		t.Helper()
		alice, aRTP := phone("001010000000001", addr)
		bob, bRTP := phone("001010000000002", addr)
		eventuallyApp(t, "one current binding per UE via "+site, func() bool {
			for _, u := range []*ua.UA{alice, bob} {
				r, ok := b.S.Reg.Get(u.IMPU)
				if !ok || r.State != "registered" || len(r.Contacts) != 1 {
					return false
				}
				c := r.Contacts[0]
				it, ok := b.Cluster.Get(NSReg, registrar.Key(r))
				if !ok || it.Del || it.Node != site || c.URI != u.Contact || len(c.Path) != 1 || !strings.Contains(c.Path[0], "term@"+addr+";") {
					return false
				}
			}
			return true
		})
		offers := make(chan *sip.Message, 4)
		bob.SetOnInvite(func(_ *ua.Dialog, inv *sip.Message) (int, []byte) {
			offers <- inv
			return 200, pcmaSDP(bob.MediaPort)
		})
		d, answer, err := alice.Call(ctx, "tel:+"+bobPhone)
		if err != nil || answer == nil || answer.StatusCode != 200 {
			t.Fatalf("INVITE at %s: %v %+v", site, err, answer)
		}
		var offer *sip.Message
		select {
		case offer = <-offers:
		case <-ctx.Done():
			t.Fatalf("new phone never rang at %s", site)
		}
		if offer.CallID() != d.CallID || offer.Recv == nil || offer.Recv.Src != netip.MustParseAddrPort(addr) {
			t.Fatalf("terminating INVITE came through the wrong P-CSCF at %s", site)
		}
		toBob, toAlice := sdpTarget(t, answer.Body), sdpTarget(t, offer.Body)
		for _, target := range []netip.AddrPort{toBob, toAlice} {
			if !target.Addr().IsLoopback() || target.Port() < base || target.Port() > base+99 {
				t.Fatalf("%s media did not use its own relay: %v", site, target)
			}
		}
		rtpBetween(t, aRTP, bRTP, toBob, toAlice, 32, &seq)
		if r, err := alice.Hangup(ctx, d); err != nil || r == nil || r.StatusCode != 200 {
			t.Fatalf("BYE at %s: %v %+v", site, err, r)
		}
		eventuallyApp(t, "BYE at "+site, func() bool { return bob.Dialog(d.CallID) == nil })
		return d.CallID
	}

	firstID := exercise("ims-a", first, 37700)
	if n, _ := b.P.Count(); n != 0 || len(b.Calls.Recent(8, firstID)) != 0 || len(b.relay.Load().Sessions()) != 0 {
		t.Fatal("the standby was already serving the first call")
	}
	start := time.Now()
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	var crashed *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &crashed) || crashed.ExitCode() != -1 {
		t.Fatalf("primary IMS did not exit abruptly: %v", err)
	}
	eventuallyApp(t, "survivor detects complete primary loss", func() bool {
		m, ok := b.Cluster.Member("ims-a")
		return ok && m.State == "dead"
	})
	secondID := exercise("ims-b", second, 37800)
	if n, _ := b.P.Count(); n != 2 || firstID == secondID {
		t.Fatalf("expected a new call and two local registrations, got %d registrations", n)
	}
	eventuallyApp(t, "survivor releases all call legs and media", func() bool {
		return b.Calls.LiveCount() == 0 && len(b.relay.Load().Sessions()) == 0 && len(b.Calls.Recent(8, secondID)) == 4
	})
	want := map[string]bool{"pcscf/orig": true, "pcscf/term": true, "scscf/orig": true, "scscf/term": true}
	for _, c := range b.Calls.Recent(8, secondID) {
		if c.CallID != secondID || c.State != "ended" || c.Answered.IsZero() {
			t.Fatalf("incomplete recovery call record: %+v", c)
		}
		if c.Function == "pcscf" && (c.MediaStats == nil || c.MediaStats.FromCaller.Packets != 32 || c.MediaStats.FromCallee.Packets != 32) {
			t.Fatalf("wrong media counters: %+v", c.MediaStats)
		}
		delete(want, c.Function+"/"+c.Leg)
	}
	if len(want) != 0 {
		t.Fatalf("missing records after recovery: %v", want)
	}
	t.Logf("primary IMS exit through explicit UE re-registration, fresh call, 32 RTP packets each way and release: %v", time.Since(start))
}

// TestSiteLossRingingCall kills the core that is setting a call up while the
// other phone rings. The answer could only go back through that core. The
// caller must hear that the call failed, and the phone must stop ringing,
// within moments: both ends used to wait out the ringing time, minutes.
func TestSiteLossRingingCall(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	b := clusterNode(t, hss, "core-b", "beta", "core", 24771, nil)
	edge := clusterNode(t, hss, "access", "alpha", "edge", 25761, b)
	a := startSiteLossCore(t, hss, b)
	prefersCoreA(t, edge, b)
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	phone := func(imsi string) *ua.UA {
		t.Helper()
		tr, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		u, err := ua.New(tr, ua.Config{IMSI: imsi, Domain: testDomain, K: testK, OPc: testOPc, PCSCF: netip.MustParseAddrPort("127.0.0.1:25761")})
		if err != nil {
			t.Fatal(err)
		}
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
		return u
	}
	alice, bob := phone("001010000000001"), phone("001010000000002")
	bob.SetOnInvite(func(*ua.Dialog, *sip.Message) (int, []byte) { return 200, pcmaSDP(40000) })
	bob.SetRingDelay(20 * time.Second)
	type end struct {
		res *sip.Message
		at  time.Time
	}
	ended := make(chan end, 1)
	go func() {
		_, res, _ := alice.InviteBody(ctx, "tel:+447700900102", "application/sdp", pcmaSDP(40002))
		ended <- end{res, time.Now()}
	}()
	eventuallyApp(t, "the phone rings", func() bool {
		return edge.Calls.LiveCount() == 2 && edge.TL.Stats.ClientCreated.Load() > 0 && ringing(edge)
	})
	killed := time.Now()
	if err := a.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-ended:
		if e.res == nil || e.res.StatusCode < 400 {
			t.Fatalf("the caller got %s", statusOf(e.res))
		}
		if d := e.at.Sub(killed); d > 5*time.Second {
			t.Errorf("the caller waited %v", d)
		}
		t.Logf("the caller was told %d after %v", e.res.StatusCode, e.at.Sub(killed))
	case <-time.After(15 * time.Second):
		t.Fatal("the caller still waits for a call that cannot be answered")
	}
	// The phone's leg is over when it has answered the CANCEL.
	eventuallyApp(t, "both legs over at the edge", func() bool { return edge.Calls.LiveCount() == 0 })
	for _, r := range edge.Calls.Recent(4, "") {
		if r.State != "failed" || r.Leg == "term" && r.Code != 487 {
			t.Errorf("the %s leg: %s %d", r.Leg, r.State, r.Code)
		}
	}
}

// ringing reports whether a call leg at a node has got past its setup.
func ringing(a *App) bool {
	for _, c := range a.Calls.Live() {
		if c.State == "early" || c.State == "ringing" {
			return true
		}
	}
	return false
}
