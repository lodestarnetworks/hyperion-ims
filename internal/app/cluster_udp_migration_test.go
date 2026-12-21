package app

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// A fixed phone retries its REGISTER at a second registrar on the original
// socket. The first registrar still has the older, unexpired UDP contact.
// Keep both copies but send exactly one INVITE to this phone.
func TestClusterFixedUDPMigration(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a := clusterNode(t, hss, "first", "alpha", "full", 24310, nil)
	b := clusterNode(t, hss, "second", "beta", "full", 24320, a)
	for _, user := range []string{deskNumber, deskNoPSTN} {
		if err := a.A.Users.Put(accounts.User{Username: user, Enabled: true, HA1: accounts.HA1(user, "lodestar", deskPass)}); err != nil {
			t.Fatal(err)
		}
	}
	eventuallyApp(t, "sites linked with accounts", func() bool {
		_, x := b.A.Users.Get(deskNumber)
		_, y := b.A.Users.Get(deskNoPSTN)
		return x && y && a.Cluster.Alive("second") && b.Cluster.Alive("first")
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	first := netip.MustParseAddrPort("127.0.0.1:24313")
	second := netip.MustParseAddrPort("127.0.0.1:24323")
	phone := func(name string, port int) *ua.UA {
		tr, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		u, err := ua.New(tr, ua.Config{IMSI: name, Username: name, Password: deskPass, Domain: voiceDomain, PCSCF: first})
		if err != nil {
			t.Fatal(err)
		}
		u.MediaSDP, u.MediaPort = pcmaSDP, port
		if err = u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
		return u
	}
	moved := phone(deskNumber, 41900)
	caller := phone(deskNoPSTN, 41902)
	eventuallyApp(t, "peer sees first contacts", func() bool {
		return len(b.A.RemoteNodes(deskNumber, nil)) == 1 && len(b.A.RemoteNodes(deskNoPSTN, nil)) == 1
	})
	moved.Cfg.PCSCF = second
	if err := moved.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	eventuallyApp(t, "first sees updated registration", func() bool { return len(a.A.RemoteNodes(deskNumber, nil)) == 1 })
	if len(a.A.Bindings(deskNumber)) != 1 || len(b.A.Bindings(deskNumber)) != 1 {
		t.Fatal("expected both raw leases")
	}
	if here, there := a.A.CallTargets(deskNumber); len(here) != 0 || len(there) != 1 {
		t.Fatal("stale local copy remains routable")
	}
	if here, there := b.A.CallTargets(deskNumber); len(here) != 1 || len(there) != 0 {
		t.Fatal("stale remote copy remains routable")
	}
	hits := make(chan string, 8)
	moved.SetOnInvite(func(d *ua.Dialog, m *sip.Message) (int, []byte) {
		hits <- m.First(sip.HdrVia)
		time.Sleep(150 * time.Millisecond)
		return 200, pcmaSDP(moved.MediaPort)
	})
	d, r, err := caller.Call(ctx, "sip:"+deskNumber+"@"+voiceDomain)
	if err != nil || r == nil || r.StatusCode != 200 {
		t.Fatalf("INVITE %v", err)
	}
	if bye, err := caller.Hangup(ctx, d); err != nil || bye == nil || bye.StatusCode != 200 {
		t.Fatalf("BYE %v", err)
	}
	seen := map[string]bool{}
	for len(hits) > 0 {
		seen[<-hits] = true
	}
	if len(seen) != 1 {
		t.Fatalf("%d distinct INVITE branches reached one fixed phone", len(seen))
	}
}
