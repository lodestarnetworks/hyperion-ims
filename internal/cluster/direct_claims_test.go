package cluster

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

// Use the real heartbeat and answer paths with endpoints joined by
// in-memory frame queues. No elections or local wall clock adjustments.
func TestDirectClaims(t *testing.T) {
	node := func(name, other, restart string) *Cluster {
		c := &Cluster{
			opt:     Options{Heartbeat: time.Second, DeadAfter: 5 * time.Second},
			epoch:   time.Now(),
			self:    Member{Name: name, Self: true, State: "alive", Started: time.Now()},
			members: map[string]*Member{other: {Name: other, State: "alive", Seen: time.Now()}},
			links:   map[string]*link{},
		}
		c.links[other] = &link{name: other, c: c, urgent: make(chan *Frame, 4), quit: make(chan struct{})}
		c.SetFloating([]failover.Claim{{Address: vip, Restart: restart}})
		return c
	}
	for _, test := range []string{"normal", "newer gossip", "other peer", "replacement link", "closed", "stale echo",
		"wrong echo", "uncertain", "no echo", "unsolicited", "withdrawn", "changed peer", "local change", "lapsed", "expired"} {
		t.Run(test, func(t *testing.T) {
			a := node("a", "b", "offer.b.turn")
			b := node("b", "a", "wait.a.turn")
			a.members["b"].Started = b.self.Started
			b.members["a"].Started = a.self.Started
			ab, ba := a.links["b"], b.links["a"]
			reply := func() *Frame {
				a.ping(time.Now())
				b.dispatch(ba, <-ab.urgent)
				return <-ba.urgent
			}
			snapshot := func() Member {
				for _, m := range a.Members() {
					if m.Name == "b" {
						return m
					}
				}
				t.Fatal("missing peer")
				return Member{}
			}
			got := reply()
			if snapshot().DirectClaims {
				t.Fatal("accepted claims before the answer arrived")
			}
			heard := got.Member.Hears["a"]
			switch test {
			case "stale echo":
				heard.Said = got.Sent - 1
			case "wrong echo":
				heard.Floating = []failover.Claim{{Address: vip, Restart: "offer.b.previous"}}
			case "uncertain":
				heard.Unsure = true
			case "unsolicited":
				got.Sent--
			}
			got.Member.Hears["a"] = heard
			if test == "no echo" {
				got.Member.Hears = nil
			}
			a.dispatch(ab, got)
			before := snapshot()
			switch test {
			case "stale echo", "wrong echo", "uncertain", "no echo", "unsolicited":
				if before.DirectClaims || before.Late {
					t.Fatal("invalid proof should affect only restart qualification")
				}
				return
			}
			if !before.DirectClaims {
				t.Fatal("actual current two-way heartbeat did not qualify")
			}
			switch test {
			case "normal":
				// A new ping carrying exactly the same claims and echo
				// must not invalidate a still-fresh answer.
				b.ping(time.Now())
				a.received(ab, <-ba.urgent)
				raw, err := json.Marshal(before)
				var roundtrip Member
				if err != nil || json.Unmarshal(raw, &roundtrip) != nil || roundtrip.DirectClaims {
					t.Fatal("direct confirmation was sent on the wire")
				}
			case "newer gossip", "other peer":
				who := "b"
				if test == "other peer" {
					who = "other"
				}
				a.members["third"] = &Member{Name: "third", State: "alive", Hears: map[string]Heard{
					who: {Said: got.Member.Said + 1, Floating: []failover.Claim{{Address: vip, Held: true}}},
				}}
				if test == "newer gossip" && !snapshot().Floating[0].Held {
					t.Fatal("test did not exercise replacement by the relayed claim")
				}
			case "replacement link":
				late := reply()
				a.links["b"] = &link{name: "b", c: a, quit: make(chan struct{})}
				a.dispatch(ab, late)
			case "closed":
				close(ab.quit)
			case "withdrawn", "changed peer":
				claims := slices.Clone(b.self.Floating)
				claims[0].Restart = "run.a.different"
				if test == "withdrawn" {
					claims = nil
				}
				b.SetFloating(claims)
				b.ping(time.Now())
				a.received(ab, <-ba.urgent)
			case "local change":
				old := a.self.Floating
				a.SetFloating(nil)
				a.SetFloating(old)
			case "lapsed":
				a.FloatingUntil(time.Now().Add(-time.Second))
				a.FloatingUntil(time.Now().Add(time.Second))
			case "expired":
				// Unrelated traffic can keep the peer alive. It must
				// never extend the deadline on an older confirmation.
				ab.claimReply -= int64(3 * time.Second)
			}
			want := test == "normal" || test == "other peer"
			if m := snapshot(); m.DirectClaims != want || m.Late || m.State != "alive" {
				t.Fatalf("direct claims=%t, want %t, late=%t, state=%s", m.DirectClaims, want, m.Late, m.State)
			}
		})
	}
}
