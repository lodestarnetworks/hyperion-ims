//go:build linux

package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

const releaseRegistrar = groundTrunkVIP + ":28060"

type accountReleaseSpec struct {
	lossSpec
	Hangups bool
}

type accountReleaseStatus struct {
	groundStatus
	Accounts, Hangups, Dialogs, Reserved int
	Slots                                int64
}

func (n *lossNode) accountReleaseStatus(t *testing.T) accountReleaseStatus {
	t.Helper()
	var st accountReleaseStatus
	lossCheck(t, n.ask.Encode(groundAsk{}))
	lossCheck(t, n.reply.Decode(&st))
	return st
}

// Each core has the account and trunk listeners on the same floating IP.
// The status pipe only observes the cluster. Both endpoints use SIP and RTP.
func accountReleaseChild(t *testing.T) {
	in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.NewFile(3, "status"))
	var s accountReleaseSpec
	lossCheck(t, in.Decode(&s))
	a := clusterNode(t, &fakeHSS{addr: s.Role.HSS}, s.Name, s.Role.Site, "core", 5060, nil, s.layOut, chargedCore, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: releaseRegistrar})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Name: "sip:" + releaseRegistrar, Domain: voiceDomain, Realm: "test", Media: "none"}
		if s.Hangups {
			c.Cluster.RecoverCarrierHangups = true
		}
		if s.RecoverDialogs {
			c.Accounts.Media = "builtin"
			c.Cluster.RecoverAccountDialogs = true
		}
	})
	if s.Seed == "" {
		lossCheck(t, a.A.Users.Put(accounts.User{Username: deskNumber, Number: deskNumber, Enabled: true, PSTN: true, HA1: accounts.HA1(deskNumber, "test", deskPass)}))
	}
	for in.Decode(new(groundAsk)) == nil {
		var st accountReleaseStatus
		st.Holds, st.Accounts = failover.Held(s.floats()), len(a.A.Users.List())
		st.Live, st.Recent = a.Calls.Live(), a.Calls.Recent(16, "")
		for _, m := range a.Cluster.Members() {
			if m.Self || m.State == "alive" {
				st.Alive = append(st.Alive, m.Name)
			}
		}
		st.Relays, st.Copies = a.relay.Load().RelayCounts()
		_, free, total, _ := a.relay.Load().Capacity()
		st.Reserved = total - free
		st.Slots = a.Env.Routing().Trunk("carrier").Active.Load()
		st.Shared, st.Sessions = a.Cluster.Count(NSDlg), a.Cluster.Count(NSMedia)
		st.Hangups, st.Dialogs = a.Cluster.Count(NSCarrierHangup), a.Cluster.Count(NSAccountDialog)
		lossCheck(t, out.Encode(st))
	}
}

// launchLossNode always runs the protected handset fixture. Use the same
// isolated process wiring here with the combined account and carrier setup.
func accountReleaseCore(t *testing.T, g *lossGround, site string, priority int, builtin, enabled bool) *lossNode {
	t.Helper()
	role := &groundRole{Kind: "core", Site: site, HSS: g.hss.addr, Float: groundTrunkVIP, Trunk: true, Calls: 1, Silence: 10 * time.Second}
	n := &lossNode{lossSpec: lossSpec{Name: "core-" + site, IP: fmt.Sprintf("192.0.2.%d", len(g.nodes)+1), Dir: t.TempDir(), Data: t.TempDir(),
		Priority: priority, Heartbeat: lossHeartbeat(), DeadAfter: lossDeadAfter(), Role: role, RecoverDialogs: builtin}}
	var leader *lossNode
	if len(g.nodes) > 0 {
		leader = g.nodes[0]
	}
	n.enrol(t, leader)
	exe, err := os.Executable()
	lossCheck(t, err)
	cmd := exec.Command(exe, "-test.run=^TestSiteLossAccountRelease$", "-test.timeout=90s")
	n.cmd = cmd
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	cmd.Env = append(os.Environ(), "HYPERION_ACCOUNT_RELEASE_CHILD=1", "TMPDIR="+t.TempDir(), "GORACE="+os.Getenv("GORACE")+" halt_on_error=1")
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	stdin, err := cmd.StdinPipe()
	lossCheck(t, err)
	read, write, err := os.Pipe()
	lossCheck(t, err)
	t.Cleanup(func() { read.Close() })
	cmd.ExtraFiles = []*os.File{write}
	n.ask, n.reply = json.NewEncoder(stdin), json.NewDecoder(read)
	err = cmd.Start()
	_ = write.Close()
	lossCheck(t, err)
	n.stop = sync.OnceFunc(func() {
		_ = stdin.Close()
		if err := cmd.Wait(); err != nil && !(n.killed && cmd.ProcessState != nil && cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() == syscall.SIGKILL) {
			t.Errorf("%s failed: %v", n.Name, err)
		}
	})
	t.Cleanup(n.stop)
	n.wire(t, g.bridge)
	lossCheck(t, n.ask.Encode(accountReleaseSpec{lossSpec: n.lossSpec, Hangups: enabled}))
	g.nodes = append(g.nodes, n)
	if leader == nil {
		n.look(t) // ready to accept the other two nodes
	}
	return n
}

// Verify both directions of a charged call over a challenged carrier trunk.
// Compare losing the holder with exactly the same call on a healthy cluster.
// Run in the isolated Linux lab described on TestSiteLossProtectedMedia.
func TestSiteLossAccountRelease(t *testing.T) {
	requireLossNamespace(t)
	if os.Getenv("HYPERION_ACCOUNT_RELEASE_CHILD") == "1" {
		accountReleaseChild(t)
		return
	}
	for _, mode := range []string{"trunk", "builtin"} {
		for _, side := range []string{"phone", "carrier"} {
			for _, event := range []string{"control", "crash"} {
				t.Run(mode+"/"+side+"/"+event, func(t *testing.T) {
					runAccountRelease(t, mode == "builtin", side, event == "crash", true)
				})
			}
		}
	}
}

// Neither a recovered relay nor account-to-account release on its own
// authorises ending the original carrier call at a different core.
func TestSiteLossAccountReleaseDisabled(t *testing.T) {
	requireLossNamespace(t)
	for _, mode := range []string{"trunk", "builtin"} {
		for _, side := range []string{"phone", "carrier"} {
			t.Run(mode+"/"+side, func(t *testing.T) {
				runAccountRelease(t, mode == "builtin", side, true, false)
			})
		}
	}
}

// The first scan after a crash may see an owner gone for less than
// lostCallWait. Keep the original call talking beyond the next scan too.
func TestSiteLossAccountReleaseLong(t *testing.T) {
	requireLossNamespace(t)
	for _, side := range []string{"phone", "carrier"} {
		t.Run(side, func(t *testing.T) {
			runAccountReleaseFor(t, true, side, true, true, 2*lostCallWait+3*time.Second)
		})
	}
}

func runAccountRelease(t *testing.T, builtin bool, side string, crash, enabled bool) {
	runAccountReleaseFor(t, builtin, side, crash, enabled, 0)
}

func runAccountReleaseFor(t *testing.T, builtin bool, side string, crash, enabled bool, afterLoss time.Duration) {
	g := newLossGround(t)
	g.hss.grant.Store(600)
	holder := accountReleaseCore(t, g, "a", 200, builtin, enabled)
	next := accountReleaseCore(t, g, "b", 100, builtin, enabled)
	third := accountReleaseCore(t, g, "c", 50, builtin, enabled)
	g.ready(t, holder)
	eventuallyApp(t, "account replicated", func() bool {
		return next.accountReleaseStatus(t).Accounts == 1 && third.accountReleaseStatus(t).Accounts == 1
	})

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	carrier := g.carrier(t)
	const ip = "192.0.2.41"
	g.address(t, ip)
	tr, err := ua.Listen(ip + ":0")
	lossCheck(t, err)
	t.Cleanup(tr.Close)
	u, err := ua.New(tr, ua.Config{IMSI: deskNumber, Username: deskNumber, Password: deskPass, Domain: voiceDomain, PCSCF: netip.MustParseAddrPort(releaseRegistrar)})
	lossCheck(t, err)
	phone := &lossMobile{UA: u, lossEnd: newLossEnd(t, "phone", ip, 0xd1)}
	phone.MediaPort = portOf(phone.sock)
	phone.MediaSDP = func(port int) []byte { return pcmaSDPAt(ip, port, "sendrecv") }
	atPhone := make(chan *sip.Message, 4)
	phone.SetHooks(nil, func(m *sip.Message) { groundNote(atPhone, m) })
	lossCheck(t, phone.Register(ctx, 600))
	d := phone.callCarrier(t, ctx, carrier)
	inv := carrier.last(sip.MethodInvite)
	seq, _, ok := inv.CSeq()
	if !ok || int(seq) != d.CSeq+1 || inv.Get(sip.HdrProxyAuthorization) == "" || !carrier.acknowledged() || inv.Recv.Src != netip.MustParseAddrPort(groundTrunkVIP+":5080") {
		t.Fatal("expected an authenticated INVITE from the floating trunk and its ACK")
	}
	wantHangups := 0
	if enabled {
		wantHangups = 1
	}
	var before []calls.Call
	eventuallyApp(t, "answered account and serving legs and carrier hang-up publication", func() bool {
		st := holder.accountReleaseStatus(t)
		before = st.Live
		return st.answered("accounts", d.CallID) == 1 && st.answered("scscf", d.CallID) == 1 && st.Hangups == wantHangups
	})
	for _, n := range []*lossNode{next, third} {
		eventuallyApp(t, "standby media and dialog state at "+n.Name, func() bool {
			st := n.accountReleaseStatus(t)
			return st.Copies > 0 && st.Shared > 0 && st.Hangups == wantHangups
		})
	}
	audio := startLossTalk(&phone.lossEnd, &carrier.lossEnd)
	if !audio.both(0, 50, 5*time.Second) {
		close(audio.quit)
		for _, e := range audio.ends {
			_ = e.sock.SetReadDeadline(time.Now())
		}
		audio.done.Wait()
		t.Fatal("missing two-way RTP before the crash")
	}
	audio.lose()
	owner := holder
	if crash {
		holder.kill(t)
		owner = next
	}
	if afterLoss > 0 {
		// Use one continuous sequence in each direction. A fresh batch
		// must arrive each second, including after the last scan.
		for until := time.Now().Add(afterLoss); time.Now().Before(until); {
			from := int(audio.sent.Load())
			if !audio.both(from, 50, 5*time.Second) {
				t.Errorf("two-way RTP stopped after packet %d", from)
				break
			}
		}
	}
	if !audio.end(t, lossDeadAfter()+3*time.Second) {
		t.Fatal("missing two-way RTP in the second half of the call")
	}
	eventuallyApp(t, "one holder with the original media", func() bool {
		for _, n := range g.nodes {
			if n.killed {
				continue
			}
			st := n.accountReleaseStatus(t)
			if crash && enabled && n == owner && (st.answered("scscf", d.CallID) != 1 || st.Slots != 1) {
				return false
			}
			if st.Holds != (n == owner) || (st.Relays > 0) != (n == owner) || st.Hangups != wantHangups {
				return false
			}
		}
		return true
	})
	if len(atPhone) != 0 || carrier.last(sip.MethodBye) != nil {
		t.Fatal("an endpoint was disconnected before either side hung up")
	}
	if afterLoss > 0 {
		// The charging peer keeps the complete history, including a
		// premature close even if another session was opened afterwards.
		for app, final := range map[string]uint32{"Ro": 3, "Rf": 4} {
			reports := g.hss.chargesOf(app)
			if len(reports) == 0 {
				t.Fatalf("no %s session before BYE", app)
			}
			for _, report := range reports {
				if report.Type == final {
					t.Fatalf("%s closed before either endpoint hung up", app)
				}
			}
		}
	}

	// Finish before the ten-second inactivity watchdog could release media.
	start := time.Now()
	one, stop := context.WithTimeout(ctx, 4*time.Second)
	defer stop()
	var res, bye *sip.Message
	if side == "phone" {
		res, err = phone.Hangup(one, d)
	} else {
		res, err = carrier.bye(one, d.CallID)
	}
	lossCheck(t, err)
	if !enabled {
		if res == nil || res.StatusCode != 481 || res.CallID() != d.CallID {
			t.Fatalf("%s BYE with recovery disabled: %s, want 481", side, statusOf(res))
		}
		select {
		case <-carrier.byes:
			t.Fatal("carrier received a BYE with recovery disabled")
		case <-atPhone:
			t.Fatal("phone received a BYE with recovery disabled")
		case <-time.After(time.Second):
		}
		if carrier.last(sip.MethodBye) != nil {
			t.Fatal("carrier saw a rejected BYE with recovery disabled")
		}
		return
	}
	if res == nil || res.StatusCode != 200 || res.CallID() != d.CallID {
		t.Fatalf("%s BYE: %s, want 200 for the original call", side, statusOf(res))
	}
	if side == "phone" {
		groundNext(t, one, carrier.byes, "accepted BYE at the carrier")
		bye = carrier.last(sip.MethodBye)
	} else {
		bye = groundNext(t, one, atPhone, "BYE at the phone")
	}
	wantSeq, from, to := seq+1, inv.Get(sip.HdrFrom), d.Remote
	if side == "carrier" {
		wantSeq, from, to = 1, d.Remote, d.Local
	}
	if n, method, ok := bye.CSeq(); !ok || n != wantSeq || method != sip.MethodBye || bye.CallID() != d.CallID || bye.Get(sip.HdrFrom) != from || bye.Get(sip.HdrTo) != to {
		t.Errorf("%s BYE: Call-ID match %v, From match %v, To match %v, CSeq %q, want %d BYE", side, bye.CallID() == d.CallID, bye.Get(sip.HdrFrom) == from, bye.Get(sip.HdrTo) == to, bye.Get(sip.HdrCSeq), wantSeq)
	}
	checkAccountRelease(t, g, owner, before, start)
	if len(atPhone) != 0 || len(carrier.byes) != 0 || phone.Dialog(d.CallID) != nil {
		t.Fatal("duplicate BYE or phone still in the dialog")
	}
}

// The active core alone must close the two original legs and both
// charging sessions. Allow asynchronous cleanup and accounting to settle,
// then check again after another reporting interval for a second close.
func checkAccountRelease(t *testing.T, g *lossGround, owner *lossNode, before []calls.Call, start time.Time) {
	t.Helper()
	pending := func() string {
		for _, n := range g.nodes {
			if n.killed {
				continue
			}
			st := n.accountReleaseStatus(t)
			want := 0
			if n == owner {
				want = len(before)
			}
			if st.Holds != (n == owner) || len(st.Recent) != want || st.Slots != 0 ||
				len(st.Live)+st.Relays+st.Copies+st.Reserved+st.Shared+st.Sessions+st.Hangups+st.Dialogs != 0 {
				return fmt.Sprintf("%s: holder=%v records=%d/%d slots=%d live=%d relays=%d copies=%d ports=%d serving=%d media=%d hangups=%d dialogs=%d",
					n.Name, st.Holds, len(st.Recent), want, st.Slots, len(st.Live), st.Relays, st.Copies, st.Reserved, st.Shared, st.Sessions, st.Hangups, st.Dialogs)
			}
		}
		ro, rf := g.hss.chargesOf("Ro"), g.hss.chargesOf("Rf")
		if len(ro) == 0 || ro[len(ro)-1].Type != 3 || len(rf) == 0 || rf[len(rf)-1].Type != 4 {
			return fmt.Sprintf("waiting for final charging reports (Ro=%d Rf=%d)", len(ro), len(rf))
		}
		return ""
	}
	for {
		left := pending()
		if left == "" {
			break
		}
		if time.Since(start) > 6*time.Second {
			t.Fatalf("release incomplete: %s", left)
		}
		time.Sleep(30 * time.Millisecond)
	}
	time.Sleep(1100 * time.Millisecond)
	if left := pending(); left != "" {
		t.Fatalf("release changed after settling: %s", left)
	}
	original := map[string]calls.Call{}
	for _, c := range before {
		original[c.Key] = c
	}
	for _, rec := range owner.accountReleaseStatus(t).Recent {
		c, ok := original[rec.Key]
		if !ok || rec.State != "ended" || rec.Code != 200 || rec.Ended.Before(start) || rec.CallID != c.CallID ||
			rec.Caller != c.Caller || rec.Callee != c.Callee || rec.FromTag != c.FromTag || rec.ToTag != c.ToTag ||
			!rec.Created.Equal(c.Created) || !rec.Answered.Equal(c.Answered) {
			t.Errorf("missing, duplicate or changed %s/%s record: %s code %d", rec.Function, rec.Leg, rec.State, rec.Code)
		}
		delete(original, rec.Key)
	}
	if len(original) != 0 {
		t.Errorf("missing %d original records", len(original))
	}
	for _, tc := range []struct {
		app         string
		first, last uint32
	}{{"Ro", 1, 3}, {"Rf", 2, 4}} {
		got := g.hss.chargesOf(tc.app)
		_, stopped := oneSession(t, tc.app, got, tc.last)
		starts, stops := 0, 0
		for _, c := range got {
			if !c.Repeat && c.Type == tc.first {
				starts++
			}
			if !c.Repeat && c.Type == tc.last {
				stops++
			}
		}
		if starts != 1 || stops != 1 || stopped != "scscf-"+owner.Name+"."+testDomain {
			t.Errorf("%s: %d starts, %d stops, closed by %s, expected one session closed by %s", tc.app, starts, stops, stopped, owner.Name)
		}
	}
}
