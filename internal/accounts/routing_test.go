package accounts

import (
	"slices"
	"sync"
	"testing"
	"time"
)

func registeredUDP() Binding {
	return Binding{User: "desk", Contact: "sip:desk@192.0.2.10:5060;transport=udp", Received: "198.51.100.8:41001", Listener: "acc", Proto: "UDP", CallID: "reg@phone.invalid", CSeq: 2, Expires: time.Now().Add(time.Hour)}
}

func TestCallTargetsAfterCheckpointAndRejoin(t *testing.T) {
	old := registeredUDP()
	current := old
	current.CSeq = 4
	a := loadBindings(t, []Binding{old})
	a.SetRemote("new", old.User, []Binding{current})
	connected := false
	a.PeerURI = func(node string) string {
		// Membership callbacks must not run under the registrar mutex.
		a.Counts()
		if connected {
			return "sip:" + node
		}
		return ""
	}
	check := func(local int, peers ...string) {
		t.Helper()
		got, dsts := a.CallTargets(old.User)
		if len(got) != local || !slices.Equal(dsts, peers) {
			t.Fatalf("got %d local and %v peers", len(got), dsts)
		}
	}
	check(1)
	connected = true
	check(0, "sip:new")
	connected = false
	check(1)
	connected = true
	if got := a.Bindings(old.User); len(got) != 1 || got[0].CSeq != 2 {
		t.Fatal("raw checkpoint mutated")
	}
	if got := a.RemoteBindings()["new"]; len(got) != 1 || got[0].CSeq != 4 {
		t.Fatal("remote lease mutated")
	}
	a.SetRemote("new", old.User, nil)
	check(1)
	// Neither an expired row nor a different account under the same key can
	// suppress a valid phone.
	expired := current
	expired.Expires = time.Now().Add(-time.Second)
	other := current
	other.User = "different"
	a.SetRemote("new", old.User, []Binding{expired, other})
	check(1)
	// A later authenticated retry on the original site must take precedence.
	prev := old
	prev.CSeq = 1
	a.SetRemote("new", old.User, []Binding{prev})
	check(1)
	// A third node with the newest registration should be the only target.
	a.SetRemote("third", old.User, []Binding{current})
	check(0, "sip:third")
	// Another legitimate phone behind a peer still needs a fork there.
	distinct := prev
	distinct.Contact += ";line=other"
	a.SetRemote("new", old.User, []Binding{prev, distinct})
	check(0, "sip:new", "sip:third")
}

func TestCallTargetsKeepDistinctPhonesAndFlows(t *testing.T) {
	b := registeredUDP()
	a := loadBindings(t, []Binding{b})
	a.PeerURI = func(string) string { return "sip:peer" }
	for name, change := range map[string]func(*Binding){
		"listener":           func(x *Binding) { x.Listener = "different" },
		"call ID":            func(x *Binding) { x.CallID += "2" },
		"URI parameters":     func(x *Binding) { x.Contact += ";line=other" },
		"source socket":      func(x *Binding) { x.Received = "198.51.100.8:41002" },
		"stream":             func(x *Binding) { x.Proto = "TLS" },
		"ambiguous sequence": func(x *Binding) { x.CSeq = b.CSeq },
		"invalid sequence":   func(x *Binding) { x.CSeq = 1 << 31 },
	} {
		t.Run(name, func(t *testing.T) {
			x := b
			x.CSeq++
			change(&x)
			a.SetRemote("peer", b.User, []Binding{x})
			local, peers := a.CallTargets(b.User)
			if len(local) != 1 || len(peers) != 1 {
				t.Fatal("independent phone suppressed")
			}
		})
	}
	x := b
	x.CSeq++
	a.SetRemote("peer", b.User, []Binding{x})
	a.PeerURI = nil
	if local, peers := a.CallTargets(b.User); len(local) != 1 || len(peers) != 0 {
		t.Fatal("no known peer endpoints")
	}
}

func TestCallTargetsConcurrentReplicas(t *testing.T) {
	b := registeredUDP()
	a := loadBindings(t, []Binding{b})
	a.PeerURI = func(node string) string { return "sip:" + node }
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			x := b
			for i := range 400 {
				x.CSeq = uint32(3 + i)
				a.SetRemote("peer", b.User, []Binding{x})
				local, remote := a.CallTargets(b.User)
				if len(local)+len(remote) != 1 {
					t.Errorf("lost or duplicated migration")
					return
				}
				a.SetRemote("peer", b.User, nil)
			}
		})
	}
	wg.Wait()
}
