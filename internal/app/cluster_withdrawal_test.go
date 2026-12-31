package app

import (
	"bytes"
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestClusterWithdrawalReplay returns the preferred core twice. Its first
// checkpoint contains a competing contact refresh older than the withdrawal.
// The second contains that withdrawal, now older than a fresh REGISTER.
// Calls are tested after repair, without assuming quorum during isolation.
func TestClusterWithdrawalReplay(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	ephemeral := func(cfg *config.Config) {
		for i := range cfg.Listeners {
			cfg.Listeners[i].Address = []string{"127.0.0.1:0", "127.0.0.2:0"}[i]
		}
	}
	east := clusterNode(t, hss, "east", "east", "core", 0, nil, ephemeral)
	west := clusterNode(t, hss, "west", "west", "core", 0, east, ephemeral)
	edge := clusterNode(t, hss, "gateway", "west", "edge", 0, east, ephemeral)
	connected := func() bool {
		pool := edge.Cluster.Pool("scscf", "probe")
		return len(pool) == 2 && pool[0].Name == "west" && west.Cluster.Alive("east") && east.Cluster.Alive("west") && west.Cluster.Alive("gateway")
	}
	eventuallyApp(t, "both serving cores", connected)
	edge.mu.Lock()
	port := edge.listeners["p"].l.Port()
	edge.mu.Unlock()
	phone := func(imsi string) *ua.UA {
		t.Helper()
		tr, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		u, err := ua.New(tr, ua.Config{IMSI: imsi, Domain: testDomain, K: testK, OPc: testOPc, PCSCF: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	const aliceID = "001010000000001"
	const target = "tel:+" + alicePhone
	old, bob, neighbour := phone(aliceID), phone("001010000000002"), phone("001010000000003")
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	for _, u := range []*ua.UA{old, bob, neighbour} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
	}
	record, ok := west.S.Reg.Get(target)
	if !ok || len(record.Contacts) != 1 {
		t.Fatal("missing initial contact")
	}
	key := registrar.Key(record)
	var original cluster.Item
	eventuallyApp(t, "initial registration and its neighbours replicated", func() bool {
		original, ok = west.Cluster.Get(NSReg, key)
		remote, found := east.Cluster.Get(NSReg, key)
		for _, id := range []string{target, "tel:+" + bobPhone, "tel:+" + carolPhone} {
			if live, _, _ := east.S.Reg.InviteContacts(id); len(live) != 1 {
				return false
			}
		}
		return ok && !original.Del && found && remote.Rev == original.Rev && remote.Node == original.Node
	})
	call := func(peer *App, id string) {
		t.Helper()
		dlg, _, err := bob.Call(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if bye, err := bob.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
			t.Fatalf("hangup failed: %v", err)
		}
		eventuallyApp(t, "call handled by "+peer.Cluster.Name(), func() bool { return servedBy(peer, dlg.CallID) })
	}
	call(west, target)
	var staleRings atomic.Int32
	old.SetOnInvite(func(*ua.Dialog, *sip.Message) (int, []byte) { staleRings.Add(1); return 486, nil })
	isolate := func() {
		t.Helper()
		west.Close()
		eventuallyApp(t, "east alone serves the edge", func() bool { return !east.Cluster.Alive("west") && !edge.Cluster.Alive("west") })
	}
	isolate()
	// Write an independent revision through the stopped member's own
	// persistent store, with no links or clocks modified on a live node.
	offline, err := cluster.New(cluster.Options{Dir: west.Cluster.Dir(), Site: "west", Log: west.Log})
	if err != nil {
		t.Fatal(err)
	}
	record.Contacts[0].CSeq++
	record.Contacts[0].Expires = time.Now().Add(time.Hour)
	late, err := offline.Put(NSReg, key, record, record.Expiry().Add(2*time.Minute))
	offline.Stop()
	if err != nil || !late.Newer(original) || late.Node != "west" {
		t.Fatal("conflicting refresh missing")
	}
	if err := old.Register(ctx, 0); err != nil {
		t.Fatal(err)
	}
	var tomb cluster.Item
	eventuallyApp(t, "confirmed withdrawal at east", func() bool {
		tomb, ok = east.Cluster.Get(NSReg, key)
		return ok && tomb.Del && tomb.Node == "east" && tomb.Newer(late) && len(tomb.Data) == 0 && !tomb.Expired(time.Now())
	})
	heal := func(stale, want cluster.Item, contact string) {
		t.Helper()
		// Check the stale state really made it to disk. An empty restart
		// that successfully bootstraps from east would not test replay.
		verify, err := cluster.New(cluster.Options{Dir: west.Cluster.Dir(), Site: "west", Log: west.Log})
		if err != nil {
			t.Fatal(err)
		}
		held, found := verify.Get(NSReg, key)
		if !found || held.Rev != stale.Rev || held.Node != stale.Node || held.Del != stale.Del || !bytes.Equal(held.Data, stale.Data) || held.Expired(time.Now()) {
			t.Fatal("missing conflicting revision on disk")
		}
		start := time.Now()
		west = restartNode(t, west, east.Cluster.Addr(), edge.Cluster.Addr())
		eventuallyApp(t, "returned site linked", connected)
		west.Cluster.Sync()
		east.Cluster.Sync()
		eventuallyApp(t, "same revision and all alias routes repaired", func() bool {
			for _, core := range []*App{east, west} {
				got, ok := core.Cluster.Get(NSReg, key)
				if !ok || got.Rev != want.Rev || got.Node != want.Node || got.Del != want.Del || got.Expired(time.Now()) {
					return false
				}
				for _, id := range []string{old.IMPU, "sip:+" + alicePhone + "@" + testDomain, target} {
					live, _, _ := core.S.Reg.InviteContacts(id)
					if want.Del && len(live) != 0 || !want.Del && (len(live) != 1 || live[0].URI != contact) {
						return false
					}
				}
			}
			return true
		})
		t.Logf("returned core converged in %s (withdrawn=%t)", time.Since(start).Round(time.Millisecond), want.Del)
	}
	heal(late, tomb, "")
	_, res, err := bob.Call(ctx, target)
	if err == nil || res == nil || res.StatusCode != 480 {
		t.Fatalf("expected unavailable after withdrawal: %v", err)
	}
	eventuallyApp(t, "returned core handled the unavailable call", func() bool { return servedBy(west, res.CallID()) })
	call(west, "tel:+"+carolPhone)
	if staleRings.Load() != 0 {
		t.Fatal("withdrawn handset rang")
	}
	isolate()
	fresh := phone(aliceID)
	if fresh.Contact == old.Contact {
		t.Fatal("expected a different contact")
	}
	if err := fresh.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	var latest cluster.Item
	eventuallyApp(t, "fresh authenticated registration", func() bool {
		latest, ok = east.Cluster.Get(NSReg, key)
		return ok && !latest.Del && latest.Newer(tomb) && latest.Node == "east"
	})
	heal(tomb, latest, fresh.Contact)
	var freshRings atomic.Int32
	fresh.SetOnInvite(func(*ua.Dialog, *sip.Message) (int, []byte) { freshRings.Add(1); return 200, fresh.SDP(41000) })
	call(west, target)
	if staleRings.Load() != 0 || freshRings.Load() != 1 {
		t.Fatalf("wrong recipient: stale=%d fresh=%d", staleRings.Load(), freshRings.Load())
	}
}
