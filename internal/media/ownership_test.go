package media

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

func ownershipRelay(t *testing.T) (*Relay, netip.Addr) {
	t.Helper()
	vip := netip.MustParseAddr("127.83.71.1")
	failover.SetFloating([]netip.Addr{vip})
	t.Cleanup(func() { failover.SetFloating(nil) })
	return relay(t, Interface{Bind: vip}), vip
}

func ownershipLeg(t *testing.T, r *Relay, key, id string, count int) SessionToken {
	t.Helper()
	a, b := newParty(t, "127.83.71.11", 1), newParty(t, "127.83.71.12", 2)
	d := SDP{Key: key, CallID: id, FromCaller: true, Body: a.sdp("sendrecv")}
	offer, err := r.Offer(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	token, ok := r.ActiveToken(key)
	if !ok || !validIncarnation(token.Incarnation) || token.CallID != id || token.Key != key {
		t.Fatal("no active token for offer")
	}
	d.FromCaller, d.Body = false, b.sdp("sendrecv")
	answer, err := r.Answer(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	exchange(t, a, b, target(t, answer), target(t, offer), count)
	if got, ok := r.ActiveToken(key); !ok || got != token {
		t.Fatal("answer or latch changed session generation")
	}
	return token
}

func ownershipSnapshot(t *testing.T, r *Relay, want SessionToken) Snapshot {
	t.Helper()
	s, ok := r.Snapshot(want.Key)
	if !ok || s.Incarnation != want.Incarnation {
		t.Fatal("generation omitted from snapshot")
	}
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var copy Snapshot
	if err := json.Unmarshal(data, &copy); err != nil {
		t.Fatal(err)
	}
	return copy
}

func TestDeleteActiveGeneration(t *testing.T) {
	r, vip := ownershipRelay(t)
	old := ownershipLeg(t, r, "leg", "call", 1)
	r.Standby(vip)
	if r.DeleteActive(old) {
		t.Fatal("standby consumed")
	}
	r.Activate(vip)
	if !r.DeleteActive(old) {
		t.Fatal("promoted session not released")
	}
	next := ownershipLeg(t, r, "leg", "call", 1)
	otherVIP, otherCall := next, next
	otherVIP.Addr = vip.Next()
	otherCall.CallID = "other"
	if r.DeleteActive(old) || r.DeleteActive(otherVIP) || r.DeleteActive(otherCall) {
		t.Fatal("release reached a replacement or another owner")
	}
	var wg sync.WaitGroup
	done := make(chan bool, 8)
	for range cap(done) {
		wg.Go(func() {
			if r.DeleteActive(next) {
				done <- true
			}
		})
	}
	wg.Wait()
	if len(done) != 1 || r.FreePorts() != r.PortPairs() {
		t.Fatalf("released %d times, %d/%d ports free", len(done), r.FreePorts(), r.PortPairs())
	}
}

func TestRelayPairHandover(t *testing.T) {
	r, vip := ownershipRelay(t)
	backup := relay(t, Interface{Bind: netip.MustParseAddr("127.83.71.2")})
	pair := [2]SessionToken{ownershipLeg(t, r, "o", "call", 2), ownershipLeg(t, r, "t", "call", 4)}
	if !r.PairActive(pair) || pair[0].Addr != vip || pair[1].Addr != vip {
		t.Fatal("missing pair on owner")
	}
	for _, tok := range pair {
		snap := ownershipSnapshot(t, r, tok)
		for range 2 { // repeated refresh of the same standby generation
			if err := backup.Restore(snap); err != nil {
				t.Fatal(err)
			}
		}
		if _, ok := backup.ActiveToken(tok.Key); ok || backup.Carries(tok.Key) || !r.Carries(tok.Key) {
			t.Fatal("standby exposed as live")
		}
	}
	if _, ok := backup.DeletePair(pair); ok {
		t.Fatal("standby consumed")
	}
	r.Standby(vip)
	if r.PairActive(pair) || r.Carries("o") {
		t.Fatal("withdrawn holder could still authorise release")
	}
	if keys := backup.Activate(vip); len(keys) != 2 || !backup.PairActive(pair) || !backup.Carries("o") {
		t.Fatal("promotion lost original tokens")
	}
	for _, tok := range pair {
		backup.DropStandby(tok.Key)
		if s := ownershipSnapshot(t, backup, tok); s.CallID != tok.CallID || s.Addr != tok.Addr {
			t.Fatal("promoted identity changed")
		}
	}
	if _, ok := backup.DeletePair(pair); !ok {
		t.Fatal("promoted owner could not release both legs")
	}
	if n, free, total, _ := backup.Capacity(); n != 0 || free != total {
		t.Fatalf("promotion leaked ports %d %d/%d", n, free, total)
	}
}

func TestRelayPairStaleOrConflicting(t *testing.T) {
	r, vip := ownershipRelay(t)
	pair := [2]SessionToken{ownershipLeg(t, r, "o", "call", 0), ownershipLeg(t, r, "t", "call", 0)}
	for _, alter := range []func(*SessionToken){
		func(tok *SessionToken) { tok.Key = "missing" },
		func(tok *SessionToken) { tok.CallID = "another" },
		func(tok *SessionToken) { tok.Addr = vip.Next() },
		func(tok *SessionToken) { tok.Incarnation = "" },
		func(tok *SessionToken) { tok.Incarnation = newIncarnation() },
		func(tok *SessionToken) { *tok = pair[0] },
	} {
		bad := pair
		alter(&bad[1])
		if _, ok := r.DeletePair(bad); ok || r.PairActive(bad) || !r.PairActive(pair) {
			t.Fatal("mismatched release changed the active pair")
		}
	}
	other := ownershipLeg(t, r, "third", "another", 0)
	if _, ok := r.DeletePair([2]SessionToken{pair[0], other}); ok {
		t.Fatal("different calls combined")
	}
	if _, err := r.Delete(t.Context(), "t"); err != nil {
		t.Fatal(err)
	}
	replacement := [2]SessionToken{pair[0], ownershipLeg(t, r, "t", "call", 1)}
	if _, ok := r.DeletePair(pair); ok || !r.PairActive(replacement) {
		t.Fatal("old BYE reached a newer call with reused identifiers")
	}
}

func TestRelayPairConcurrentRelease(t *testing.T) {
	r, _ := ownershipRelay(t)
	pair := [2]SessionToken{ownershipLeg(t, r, "t", "call", 5), ownershipLeg(t, r, "o", "call", 3)}
	var wg sync.WaitGroup
	results := make(chan [2]Stats, 12)
	for range cap(results) {
		wg.Go(func() {
			if stats, ok := r.DeletePair(pair); ok {
				results <- stats
			}
		})
	}
	wg.Wait()
	if len(results) != 1 {
		t.Fatalf("completed release %d times", len(results))
	}
	stats := <-results
	for i, want := range []uint64{5, 3} {
		if stats[i].FromCaller.Packets != want || stats[i].FromCallee.Packets != want {
			t.Fatalf("leg %d lost final statistics", i)
		}
	}
	if n, free, total, _ := r.Capacity(); n != 0 || free != total {
		t.Fatal("leaked or double-released pairs")
	}
	if all := r.Traffic(); len(all) != 1 || all[0].RTPPacketsIn != 16 || all[0].RTPPacketsOut != 16 {
		t.Fatal("lost cumulative packet counters")
	}
}

func TestRelayPairRetirementAndReuse(t *testing.T) {
	r, _ := ownershipRelay(t)
	pair := [2]SessionToken{ownershipLeg(t, r, "o", "call", 1), ownershipLeg(t, r, "t", "call", 1)}
	// Delay socket retirement so new calls reuse the exact keys and
	// Call-ID while the old release is still running.
	old := r.sessions["o"]
	old.mu.Lock()
	unlock := sync.OnceFunc(old.mu.Unlock)
	defer unlock()
	done := make(chan bool, 1)
	go func() { _, ok := r.DeletePair(pair); done <- ok }()
	for until := time.Now().Add(time.Second); ; {
		if _, ok := r.ActiveToken("o"); !ok {
			break
		}
		if time.Now().After(until) {
			t.Fatal("could not detach blocked pair")
		}
		time.Sleep(time.Millisecond)
	}
	if _, ok := r.ActiveToken("t"); ok {
		t.Fatal("partially detached pair")
	}
	next := [2]SessionToken{ownershipLeg(t, r, "o", "call", 1), ownershipLeg(t, r, "t", "call", 1)}
	unlock()
	if !<-done || !r.PairActive(next) {
		t.Fatal("late socket retirement damaged replacement")
	}
	// Deliver a previously queued deletion after the new legs exist.
	var notifications []bool
	capture := func(_ string, deleted bool) { notifications = append(notifications, deleted) }
	r.notifyChange("o", true, capture)
	r.notifyChange("o", false, capture)
	if len(notifications) != 1 || notifications[0] {
		t.Fatal("late deletion published after key reuse")
	}
	if _, ok := r.DeletePair(pair); ok {
		t.Fatal("replayed release succeeded")
	}
	if _, ok := r.DeletePair(next); !ok || r.FreePorts() != r.PortPairs() {
		t.Fatal("new pair cleanup failed")
	}
	r.notifyChange("o", false, capture)
	r.notifyChange("o", true, capture)
	if len(notifications) != 2 || !notifications[1] {
		t.Fatal("retired session published as active")
	}
}

func TestRelaySnapshotIncarnation(t *testing.T) {
	r, vip := ownershipRelay(t)
	tok := ownershipLeg(t, r, "o", "call", 1)
	s := ownershipSnapshot(t, r, tok)
	backup := relay(t, Interface{Bind: netip.MustParseAddr("127.83.71.2")})
	if err := backup.Restore(s); err != nil {
		t.Fatal(err)
	}
	original := backup.sessions[s.Key]
	for _, id := range []string{"short", strings.Repeat("0", 32), strings.Repeat("F", 32), strings.Repeat("0", 33)} {
		bad := s
		bad.Incarnation = id
		if err := backup.Restore(bad); err == nil || backup.sessions[s.Key] != original {
			t.Fatal("invalid identity replaced standby")
		}
	}
	for _, alter := range []func(*Snapshot){
		func(x *Snapshot) { x.Addr = vip.Next() },
		func(x *Snapshot) { x.CallID = "other" },
		func(x *Snapshot) { x.Streams = []StreamSnapshot{{Ports: [2]int{65535, 2}}} },
		func(x *Snapshot) { x.Streams = make([]StreamSnapshot, maxSessionStreams+1) },
	} {
		bad := s
		alter(&bad)
		if err := backup.Restore(bad); err == nil || backup.sessions[s.Key] != original {
			t.Fatal("malformed snapshot disturbed current standby")
		}
	}
	// Identical ports, Call-ID and key may be a different call lifetime.
	s.Incarnation = newIncarnation()
	if err := backup.Restore(s); err != nil {
		t.Fatal(err)
	}
	if backup.sessions[s.Key] == original {
		t.Fatal("copied old session state into a different generation")
	}
	backup.Activate(vip)
	if got, ok := backup.ActiveToken(s.Key); !ok || got.Incarnation != s.Incarnation || got == tok {
		t.Fatal("promoted generation mismatch")
	}
	if err := backup.Restore(s); !errors.Is(err, ErrLive) {
		t.Fatal("overwrote active owner")
	}
	backup.Standby(vip)
	s.Incarnation = ""
	if err := backup.Restore(s); err != nil {
		t.Fatal(err)
	}
	backup.Activate(vip)
	if _, ok := backup.ActiveToken(s.Key); ok {
		t.Fatal("legacy generation gained release authority")
	}
	legacy, ok := backup.Snapshot(s.Key)
	if !ok || legacy.Incarnation != "" {
		t.Fatal("legacy media not preserved")
	}
	body, _ := json.Marshal(legacy)
	if bytes.Contains(body, []byte("incarnation")) {
		t.Fatal("legacy snapshot unexpectedly acquired a token")
	}
}

func TestDetachAccount(t *testing.T) {
	r, _ := ownershipRelay(t)
	core, account := ownershipLeg(t, r, "core", "call", 0), ownershipLeg(t, r, "account", "call", 0)
	stale := core
	stale.Incarnation = newIncarnation()
	if _, ok := r.DetachAccount(stale, account); ok || !r.PairActive([2]SessionToken{core, account}) {
		t.Fatal("stale core detached the account")
	}
	if _, ok := r.DetachAccount(core, account); !ok {
		t.Fatal("matching account was not released")
	}
	if keep, ok := r.ActiveToken(core.Key); !ok || keep != core {
		t.Fatal("account release detached the serving relay")
	}
	next := ownershipLeg(t, r, "account", "call", 1)
	if _, ok := r.DetachAccount(core, account); ok || !r.PairActive([2]SessionToken{core, next}) {
		t.Fatal("stale account detached a replacement")
	}
}
