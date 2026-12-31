//go:build linux

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestSiteLossProtectedReturn uses the isolated runner documented on
// TestSiteLossProtectedMedia. The crashed registrar returns after the
// successor has released the call. Only then is the successor stopped.
func TestSiteLossProtectedReturn(t *testing.T) {
	requireLossNamespace(t)
	runProtectedLoss(t, "caller", returnAfterRelease)
}

// Read the real periodic checkpoints. Do not request a flush, copy a
// replica, edit a record or log any SIP identities or SRTP material.
func lossCheckpoint(t *testing.T, n *lossNode, id string) bool {
	t.Helper()
	load := func(path string, v any) bool {
		b, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			return false
		}
		lossCheck(t, err)
		lossCheck(t, json.Unmarshal(b, v))
		return true
	}
	var checkpoint struct{ Items []cluster.Item }
	var bindings []accounts.Binding
	if !load(filepath.Join(n.Dir, "replica.json"), &checkpoint) ||
		!load(filepath.Join(n.Data, "accounts-bindings.json"), &bindings) || len(bindings) != 2 {
		return false
	}
	var mediaRows, core, dialog int
	for _, it := range checkpoint.Items {
		if it.Del || it.Node != n.Name || it.Expired(time.Now()) {
			continue
		}
		switch it.NS {
		case NSMedia:
			var snap media.Snapshot
			lossCheck(t, json.Unmarshal(it.Data, &snap))
			if snap.CallID == id && len(snap.Streams) != 0 && snap.Incarnation != "" {
				mediaRows++
			}
		case NSDlg:
			var rec dialogRecord
			lossCheck(t, json.Unmarshal(it.Data, &rec))
			if rec.Call.CallID == id && rec.Call.State == "answered" {
				core++
			}
		case NSAccountDialog:
			if it.Key == id && len(it.Data) > 0 {
				dialog++
			}
		}
	}
	return mediaRows == 2 && core == 1 && dialog == 1
}

func lossEmpty(st lossStatus) bool {
	return len(st.Live) == 0 && len(st.Sessions) == 0 && st.Reserved == 0 && st.Media == 0 && st.CoreDialogs == 0 && len(st.Dialogs) == 0
}

func verifyLossReturn(t *testing.T, ctx context.Context, bridge netlink.Link, old, active, spare *lossNode, alice, bob *lossPhone, stale *sip.Message) {
	t.Helper()
	old.stop()
	if !lossCheckpoint(t, old, stale.CallID()) {
		t.Fatal("the killed process did not leave the live call checkpoint on disk")
	}
	spec := old.lossSpec
	spec.Returning = true
	// Two media rows, one serving leg and the sealed release descriptor.
	// Prove the same withdrawals arrive, not just an empty local table.
	withdrawn := active.read(t).Withdrawn
	if len(withdrawn) != 4 || !maps.Equal(withdrawn, spare.read(t).Withdrawn) {
		t.Fatal("survivors did not agree on all four release revisions")
	}
	for key, rev := range withdrawn {
		if rev <= 0 || !strings.Contains(key, "|"+active.Name+"|") || !strings.Contains(key, stale.CallID()) {
			t.Fatal("unexpected writer or call in release revisions")
		}
	}
	started := time.Now()
	// Same directory, certificate, saved peer list, user store and bindings.
	// No join token, user creation, additional REGISTER or preemption.
	back := runLossNode(t, bridge, &lossNode{lossSpec: spec})
	var converged time.Time
	eventuallyApp(t, "returned member reconciles before planned failback", func() bool {
		sample := time.Now()
		a := back.read(t)
		aAt := time.Since(sample)
		b := active.read(t)
		bAt := time.Since(sample)
		c := spare.read(t)
		cAt := time.Since(sample)
		if a.Held || a.HasVIP || !b.Held || !b.HasVIP || c.Held || c.HasVIP {
			t.Fatal("returning member interrupted the incumbent's floating address")
		}
		if !lossEmpty(b) || !lossEmpty(c) || len(b.Recent) != 3 || len(c.Recent) != 0 ||
			!maps.Equal(withdrawn, b.Withdrawn) || !maps.Equal(withdrawn, c.Withdrawn) {
			t.Fatal("old checkpoint resurrected call state on a surviving member")
		}
		if !a.Ready || !a.SurvivorAlive || !b.PrimaryAlive || !c.PrimaryAlive || a.Bindings != 2 ||
			len(a.Recent) != 0 || !lossEmpty(a) || !maps.Equal(withdrawn, a.Withdrawn) {
			if !converged.IsZero() {
				t.Fatalf("returning node regressed after reconciliation after %v, sample offsets=%v/%v/%v, "+
					"users=%t incumbent_alive=%t returned_at_incumbent=%t returned_at_spare=%t "+
					"bindings=%d recent=%d live=%d sessions=%d reserved=%d media=%d serving=%d "+
					"dialogs=%d withdrawals=%d published=%d same_revisions=%t",
					time.Since(converged), aAt, bAt, cAt, a.Ready, a.SurvivorAlive, b.PrimaryAlive, c.PrimaryAlive,
					a.Bindings, len(a.Recent), len(a.Live), len(a.Sessions), a.Reserved, a.Media, a.CoreDialogs,
					len(a.Dialogs), len(a.Withdrawn), a.Published, maps.Equal(withdrawn, a.Withdrawn))
			}
			return false
		}
		if converged.IsZero() {
			converged = time.Now()
		}
		// Longer than dead_after (700 ms), including the first election.
		return time.Since(converged) >= time.Second
	})
	t.Logf("return to four matching release revisions %v, current holder retained address for a further %v", converged.Sub(started), time.Since(converged))
	move := time.Now()
	active.stop()
	eventuallyApp(t, "graceful transfer to the recovered member", func() bool {
		a, c := back.read(t), spare.read(t)
		if c.Held || c.HasVIP || !lossEmpty(a) || !lossEmpty(c) {
			t.Fatal("unexpected ownership or stale call on planned transfer")
		}
		return a.Held && a.HasVIP && !a.SurvivorAlive && !c.SurvivorAlive && a.Ready && a.Bindings == 2
	})
	t.Logf("planned failback observed in %v from shutdown request, original two UDP registrations restored", time.Since(move))
	// A failed stream reader may leave packets on the original phone sockets.
	// Keep the failure and do not attribute queued packets to a second call.
	if t.Failed() {
		t.Fatal("fresh call ungraded after earlier failure on shared phone sockets")
	}
	verifyReturnCall(t, ctx, back, spare, alice, bob, stale)
	// The new periodic checkpoint must also supersede the stale disk copy.
	eventuallyApp(t, "reconciled releases persisted by the returning registrar", func() bool {
		data, err := os.ReadFile(filepath.Join(back.Dir, "replica.json"))
		lossCheck(t, err)
		var file struct{ Items []cluster.Item }
		lossCheck(t, json.Unmarshal(data, &file))
		saved := map[string]int64{}
		for _, it := range file.Items {
			switch it.NS {
			case NSMedia, NSDlg, NSAccountDialog:
				if !it.Del {
					return false
				}
				saved[it.NS+"|"+it.Node+"|"+it.Key] = it.Rev
			}
		}
		return len(saved) == 8 && maps.Equal(saved, back.read(t).Withdrawn) && maps.Equal(saved, spare.read(t).Withdrawn)
	})
	t.Log("both releases persisted, all eight deletion revisions agree on the remaining pair")
}

// A second, separately counted call uses the original SIP and media
// sockets, new media keys and fresh sequence spaces, with no redirection.
func returnLeg(t *testing.T, p *lossPhone, ssrc uint32) (*lossPhone, []byte) {
	t.Helper()
	key, err := media.NewSDESKey(1, "AES_CM_128_HMAC_SHA1_80")
	lossCheck(t, err)
	tx, err := media.NewSRTPSession(key)
	lossCheck(t, err)
	body := bytes.ReplaceAll(savpSDP(portOf(p.sock), "sendrecv", key), []byte("127.0.0.1"), []byte(lossClients))
	return &lossPhone{UA: p.UA, sock: p.sock, ssrc: ssrc, tx: tx}, body
}

func verifyReturnCall(t *testing.T, ctx context.Context, holder, spare *lossNode, alice, bob *lossPhone, stale *sip.Message) {
	t.Helper()
	a, offer := returnLeg(t, alice, 0x31)
	b, answer := returnLeg(t, bob, 0x42)
	offers := make(chan []byte, 1)
	acks := make(chan string, 1)
	var invites atomic.Int32
	b.SetOnInvite(func(_ *ua.Dialog, m *sip.Message) (int, []byte) {
		if invites.Add(1) == 1 {
			offers <- bytes.Clone(m.Body)
		}
		return 200, answer
	})
	b.SetOnAck(func(m *sip.Message) {
		select {
		case acks <- m.CallID():
		default:
		}
	})
	started := time.Now()
	d, res, err := a.InviteBody(ctx, "sip:"+deskNoPSTN+"@"+voiceDomain, "application/sdp", offer)
	if err != nil {
		t.Fatalf("fresh INVITE after handback: %v (new offers received %d)", err, invites.Load())
	}
	vip := netip.MustParseAddrPort(lossRegistrar)
	if d == nil || d.CallID == stale.CallID() || res == nil || res.StatusCode != 200 || res.Recv == nil || res.Recv.Src != vip {
		t.Fatalf("fresh call after failback: %s", statusOf(res))
	}
	select {
	case id := <-acks:
		if id != d.CallID {
			t.Fatal("wrong dialog acknowledged")
		}
	case <-ctx.Done():
		t.Fatal("no ACK on fresh call")
	}
	connected := time.Since(started)
	a.negotiate(t, res.Body)
	select {
	case body := <-offers:
		b.negotiate(t, body)
	case <-ctx.Done():
		t.Fatal("no offer on fresh call")
	}
	eventuallyApp(t, "only the fresh call on both members", func() bool {
		live, copy := holder.read(t), spare.read(t)
		for _, st := range []lossStatus{live, copy} {
			if len(st.Sessions) != 2 || st.Media != 2 || st.Reserved != 4 || len(st.Dialogs) != 1 || st.Dialogs[0] != d.CallID || st.CoreDialogs != 1 {
				return false
			}
			for _, s := range st.Sessions {
				if s.CallID != d.CallID || s.SRTP == "" || s.Standby == st.Held {
					return false
				}
			}
		}
		return live.Held && live.HasVIP && !copy.Held && !copy.HasVIP && len(live.Live) == 3 && len(copy.Live) == 0
	})
	// A new SIP transaction for the original dialog must not end this one.
	rejected, err := alice.T.Do(ctx, stale, vip, nil)
	if err != nil {
		t.Fatalf("late BYE from old call: %v (new offers received %d)", err, invites.Load())
	}
	if rejected == nil || rejected.StatusCode != 481 || rejected.Recv == nil || rejected.Recv.Src != vip || bob.byes.Load() != 1 {
		t.Fatal("released dialog was not rejected after failback")
	}
	const packets = 24
	for _, p := range []*lossPhone{a, b} {
		lossCheck(t, p.sock.SetReadDeadline(time.Now().Add(2*time.Second)))
	}
	inA, inB := a.listen(b.ssrc), b.listen(a.ssrc)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for i := range packets {
		<-tick.C
		for _, p := range []*lossPhone{a, b} {
			wire, err := p.tx.ProtectRTP(nil, lossPacket(p.ssrc, i))
			lossCheck(t, err)
			_, err = p.sock.WriteToUDPAddrPort(wire, p.target)
			lossCheck(t, err)
		}
	}
	end := time.Now().Add(150 * time.Millisecond)
	lossCheck(t, a.sock.SetReadDeadline(end))
	lossCheck(t, b.sock.SetReadDeadline(end))
	for _, in := range []<-chan lossArrival{inA, inB} {
		got := 0
		for event := range in {
			lossCheck(t, event.err)
			if event.i != got {
				t.Fatalf("unexpected fresh packet %d, want %d", event.i, got)
			}
			got++
		}
		if got != packets {
			t.Fatalf("fresh call received %d/%d", got, packets)
		}
	}
	closing := time.Now()
	bye, err := a.Hangup(ctx, d)
	if err != nil {
		t.Fatalf("fresh call BYE: %v (new offers received %d)", err, invites.Load())
	}
	if bye == nil || bye.StatusCode != 200 || bye.Recv == nil || bye.Recv.Src != vip {
		t.Fatalf("fresh BYE: %s", statusOf(bye))
	}
	eventuallyApp(t, "fresh media and both replicas withdrawn", func() bool {
		live, copy := holder.read(t), spare.read(t)
		for _, r := range live.Recent {
			if r.CallID != d.CallID || r.State != "ended" {
				t.Fatal("old dialog returned to the call records")
			}
		}
		return lossEmpty(live) && lossEmpty(copy) && live.Held && live.HasVIP && !copy.Held && !copy.HasVIP && len(live.Recent) == 3 && len(copy.Recent) == 0
	})
	if invites.Load() != 1 || alice.byes.Load() != 0 || bob.byes.Load() != 2 || a.Dialog(d.CallID) != nil || b.Dialog(d.CallID) != nil {
		t.Fatal("duplicate or incomplete call after failback")
	}
	t.Logf("fresh INVITE to ACK %v, stale BYE 481, protected packets %d/%d each way, hangup to cleanup %v", connected, packets, packets, time.Since(closing))
}

// TestSiteLossProtectedLiveReturn brings the failed owner back before
// either phone hangs up. The elected successor must keep the original
// dialog and media. This trial deliberately does not move a live call back.
func TestSiteLossProtectedLiveReturn(t *testing.T) {
	requireLossNamespace(t)
	for _, side := range []string{"caller", "callee"} {
		t.Run(side, func(t *testing.T) { runProtectedLoss(t, side, returnWhileLive) })
	}
}

// Keep sending with the very same ticker, ports, keys, and packet indices
// while the test thread starts the returning process and polls all members.
func liveOwnerReturn(t *testing.T, bridge netlink.Link, old, owner, spare *lossNode,
	alice, bob *lossPhone, id string, ticker *time.Ticker, replicas func(lossStatus, bool) bool) (returned *lossNode, total int) {
	t.Helper()
	type result struct {
		total int
		err   error
	}
	stop := make(chan struct{})
	done := make(chan result, 1)
	const limit = 500 // receive channel holds 512, including the original stream
	go func() {
		out := result{total: lossInitialPackets}
		defer func() { done <- out }()
		for out.total < limit {
			select {
			case <-stop:
				return
			case <-ticker.C:
			}
			for _, p := range []*lossPhone{alice, bob} {
				if err := p.say(out.total); err != nil {
					out.err = err
					return
				}
			}
			out.total++
		}
	}()
	defer func() {
		close(stop)
		out := <-done
		lossCheck(t, out.err)
		if out.total >= limit {
			t.Error("owner return exceeded bounded media window")
		}
		total = out.total
	}()

	valid := func(st lossStatus, active bool) bool {
		want := 0
		if active {
			want = 2
		}
		return st.Held == active && st.HasVIP == active && st.ActiveTokens == want && replicas(st, !active) &&
			st.Published == 2 && len(st.Dialogs) == 1 && st.Dialogs[0] == id && st.CoreDialogs == 1 &&
			len(st.Live)+len(st.Recent)+len(st.Withdrawn) == 0
	}
	before, copy := owner.read(t), spare.read(t)
	if before.PrimaryAlive || copy.PrimaryAlive || !valid(before, true) || !valid(copy, false) {
		t.Fatal("successor not established before live return")
	}
	old.stop()
	if !lossCheckpoint(t, old, id) {
		t.Fatal("no stale live checkpoint")
	}
	spec := old.lossSpec
	spec.Returning = true
	started := time.Now()
	back := runLossNode(t, bridge, &lossNode{lossSpec: spec})
	var joined time.Time
	eventuallyApp(t, "non-preempting member rejoins during active SRTP", func() bool {
		sample := time.Now()
		a := back.read(t)
		aAt := time.Since(sample)
		b := owner.read(t)
		bAt := time.Since(sample)
		c := spare.read(t)
		cAt := time.Since(sample)
		if !valid(b, true) || !valid(c, false) || a.Held || a.HasVIP || a.ActiveTokens != 0 || len(a.Live)+len(a.Recent) != 0 {
			t.Fatal("returning node preempted the holder or duplicated the active call")
		}
		if !a.Ready || !a.SurvivorAlive || !b.PrimaryAlive || !c.PrimaryAlive || a.Bindings != 2 || !valid(a, false) {
			if !joined.IsZero() {
				t.Fatalf("returning replica regressed while the call was active after %v, sample offsets=%v/%v/%v, "+
					"users=%t incumbent_alive=%t returned_at_incumbent=%t returned_at_spare=%t "+
					"bindings=%d recent=%d live=%d sessions=%d reserved=%d media=%d serving=%d "+
					"dialogs=%d withdrawals=%d published=%d same_media=%t same_dialog=%t",
					time.Since(joined), aAt, bAt, cAt, a.Ready, a.SurvivorAlive, b.PrimaryAlive, c.PrimaryAlive,
					a.Bindings, len(a.Recent), len(a.Live), len(a.Sessions), a.Reserved, a.Media, a.CoreDialogs,
					len(a.Dialogs), len(a.Withdrawn), a.Published, replicas(a, true), len(a.Dialogs) == 1 && a.Dialogs[0] == id)
			}
			return false
		}
		if joined.IsZero() {
			joined = time.Now()
		}
		return time.Since(joined) >= time.Second
	})
	t.Logf("live rejoin %v, sole successor observed a further %v, two active relay legs and four standby copies", joined.Sub(started), time.Since(joined))
	return back, 0
}

func releaseReturnedCall(t *testing.T, parent context.Context, side string, sender, peer *lossPhone, id string, before []calls.Call, back, owner, spare *lossNode) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	d, far := sender.Dialog(id), peer.Dialog(id)
	if d == nil || far == nil || d.RemoteTag != far.LocalTag || far.RemoteTag != d.LocalTag {
		t.Fatal("original dialog lost while owner returned")
	}
	duplicate := lossBye(d)
	dst := netip.MustParseAddrPort(lossRegistrar)
	started := time.Now()
	res, err := sender.Hangup(ctx, d)
	lossCheck(t, err)
	if res == nil || res.StatusCode != 200 || res.CallID() != id || res.Recv == nil || res.Recv.Src != dst {
		t.Fatalf("original BYE after live rejoin: got %s, want 200 from the successor, peer deliveries=%d", statusOf(res), peer.byes.Load())
	}
	select {
	case <-far.Ended:
	case <-ctx.Done():
		t.Fatal("peer did not release original call")
	}
	m := peer.lastBye.Load()
	if m == nil || m.Recv == nil || m.Recv.Src != dst || m.CallID() != id || m.FromTag() != far.RemoteTag || m.ToTag() != far.LocalTag || m.Get(sip.HdrCSeq) != duplicate.Get(sip.HdrCSeq) {
		t.Fatal("wrong BYE after member rejoin")
	}
	for {
		a, b, c := back.read(t), owner.read(t), spare.read(t)
		if a.Held || a.HasVIP || !b.Held || !b.HasVIP || c.Held || c.HasVIP || !b.PrimaryAlive || len(a.Recent)+len(c.Recent) != 0 {
			t.Fatal("changed owner or duplicate call records on release")
		}
		if lossEmpty(a) && lossEmpty(b) && lossEmpty(c) && len(b.Recent) == 3 && len(b.Withdrawn) == 4 && maps.Equal(b.Withdrawn, a.Withdrawn) && maps.Equal(b.Withdrawn, c.Withdrawn) {
			checkLossRecords(t, side, before, b.Recent, started)
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("release failed to converge on all three members within 5 seconds")
		case <-time.After(20 * time.Millisecond):
		}
	}
	elapsed := time.Since(started)
	replay, err := sender.T.Do(ctx, duplicate, dst, nil)
	lossCheck(t, err)
	if replay == nil || replay.StatusCode != 481 || peer.byes.Load() != 1 || sender.byes.Load() != 0 || sender.Dialog(id) != nil || peer.Dialog(id) != nil {
		t.Fatal("late BYE changed the completed call")
	}
	t.Logf("original BYE 200, peer deliveries=1, release and four withdrawals on all three members in %v, late BYE 481", elapsed)
}
