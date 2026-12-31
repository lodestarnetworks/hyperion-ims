package diameter

import (
	"errors"
	"testing"
	"time"
)

func TestServingRestorationDirectPeer(t *testing.T) {
	n := NewNode(Config{OriginHost: "scscf.test", OriginRealm: "test", Logger: quietLog(), Routes: []Route{{Realm: "test", Peers: []string{"relay.test"}}}})
	relay := testPeer(n, "relay.test", time.Now())
	// Ordinary traffic can still route via this peer.
	if got := n.route("hss.test", "test", AppCx); len(got) != 1 || got[0] != relay {
		t.Fatal("ordinary realm routing changed")
	}
	for _, hosts := range [][]string{nil, {""}, {"hss.test"}, {"hss.test", "relay.test"}} {
		m := NewRequest(CmdServerAssignment, AppCx).Add(DestinationRealm.Str("test"))
		for _, host := range hosts {
			m.Add(DestinationHost.Str(host))
		}
		if _, err := n.SendDirect(t.Context(), m); !errors.Is(err, ErrNoRoute) {
			t.Fatalf("hosts %q: %v", hosts, err)
		}
	}
}
