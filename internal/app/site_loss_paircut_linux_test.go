//go:build linux

package app

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

// checkDualEdge already checks the phones' routes, media destinations and
// associations. Verify ownership again after the audio warmup and random
// delay. An election in that interval can otherwise look like a fast cut.
func (n *lossNode) cutPair(t *testing.T, spare *lossNode, talk *lossTalk) (time.Time, time.Time) {
	t.Helper()
	if spare.Role == nil || !spare.Role.Dual || !spare.Role.Phones || n.Role.Float != groundEdgeVIP ||
		spare.Role.Float != n.Role.Float || spare.Role.IPsec != n.Role.IPsec {
		t.Fatal("before the cut: expected two edges serving the same pair of phone addresses")
	}
	link, err := netlink.LinkByName(n.Name + "br")
	lossCheck(t, err)
	if link.Attrs().Flags&net.FlagUp == 0 {
		t.Fatalf("before the cut: %s already down", link.Attrs().Name)
	}
	n.checkPairHolder(t, "before")
	if st := spare.tell(t, groundAsk{CountsOnly: true}); st.Holds || st.Holds6 || st.Phones != 0 || st.Relays != 0 {
		t.Fatalf("before the cut: standby %s IPv4=%v IPv6=%v phones=%d relays=%d", spare.Name, st.Holds, st.Holds6, st.Phones, st.Relays)
	}
	// Exclude the checks above from the measured interval. Bracket the
	// kernel operation so an event during the cut cannot count as proof.
	at := talk.markLoss()
	down := n.cutPort(t, link)
	return at, down
}

func (n *lossNode) checkPairHolder(t *testing.T, phase string) {
	t.Helper()
	st := n.tell(t, groundAsk{CountsOnly: true})
	if !st.Holds || !st.Holds6 || st.Phones != 2 || st.Relays != 2 || (n.Role.IPsec && st.Protected != 2) {
		t.Fatalf("%s the cut: %s IPv4=%v IPv6=%v phones=%d protected=%d relays=%d", phase, n.Name, st.Holds, st.Holds6, st.Phones, st.Protected, st.Relays)
	}
}

func (n *lossNode) checkPairCut(t *testing.T, at, down time.Time) {
	t.Helper()
	n.checkPairHolder(t, "after")
	observed := time.Now()
	when, err := n.pairCutEvent(n.nodeEvents(t), down, observed)
	if err != nil {
		t.Fatalf("after the cut: %s: %v", n.Name, err)
	}
	// As in tookAddress, the log truncates to milliseconds. Report the
	// upper bound from the start of the cut, including the kernel operation.
	t.Logf("PROVEN oldPair=true standbyEmpty=true newPair=true phones=2 relays=2 after_us=%d (upper bound, cut_us=%d)",
		when.Add(time.Millisecond).Sub(at).Microseconds(), down.Sub(at).Microseconds())
}

// Each trial has a fresh standby log. Require one unambiguous transfer of
// the two addresses to this interface, strictly after netlink acknowledged
// the fault. Do not round up a stale or same-millisecond event to qualify it.
func (s lossSpec) pairCutEvent(log string, down, observed time.Time) (time.Time, error) {
	var when time.Time
	for line := range strings.Lines(log) {
		head, fields, found := strings.Cut(line, ` msg="floating address taken" `)
		if !found {
			continue
		}
		if !when.IsZero() {
			return time.Time{}, fmt.Errorf("standby took the address more than once")
		}
		stamp, _, _ := strings.Cut(strings.TrimPrefix(head, "time="), " ")
		at, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil || !at.After(down) || at.After(observed) {
			return time.Time{}, fmt.Errorf("takeover time %q outside (%v, %v]", stamp, down, observed)
		}
		got := strings.Fields(fields)
		for _, want := range []string{"address=" + s.floats().Prefix.String(), "together=" + s.floats6().Prefix.String(), "interface=" + s.Name, "calls=2", "phones=2"} {
			if !slices.Contains(got, want) {
				return time.Time{}, fmt.Errorf("takeover event lacks %s", want)
			}
		}
		when = at
	}
	if when.IsZero() {
		return time.Time{}, fmt.Errorf("standby has not taken the address pair")
	}
	return when, nil
}

func TestPairCutEvent(t *testing.T) {
	s := lossSpec{Name: "edge-b", Role: &groundRole{Float: groundEdgeVIP, Dual: true, Phones: true}}
	down := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	want, observed := down.Add(80*time.Millisecond), down.Add(time.Second)
	event := `time=2026-01-02T03:04:05.080Z level=INFO msg="floating address taken" address=192.0.2.10/24 interface=edge-b calls=2 phones=2 together=2001:db8:92::10/64` + "\n"
	if got, err := s.pairCutEvent(event, down, observed); err != nil || !got.Equal(want) {
		t.Fatalf("paired event: got %v, %v, want %v", got, err, want)
	}
	for _, tc := range []struct{ name, log string }{
		{"missing", ""},
		{"malformed", strings.Replace(event, "05.080Z", "bad", 1)},
		{"old", strings.Replace(event, "05.080Z", "04.999Z", 1)},
		{"same millisecond", strings.Replace(event, "05.080Z", "05.000Z", 1)},
		{"future", strings.Replace(event, "05.080Z", "06.001Z", 1)},
		{"repeated", event + event},
		{"other interface", strings.Replace(event, "edge-b", "edge-b2", 1)},
		{"wrong IPv4", strings.Replace(event, ".10/24", ".11/24", 1)},
		{"wrong IPv6", strings.Replace(event, "::10/64", "::11/64", 1)},
		{"unpaired", strings.Replace(event, "together=", "other=", 1)},
		{"one phone", strings.Replace(event, "phones=2", "phones=1", 1)},
		{"one relay", strings.Replace(event, "calls=2", "calls=1", 1)},
	} {
		if got, err := s.pairCutEvent(tc.log, down, observed); err == nil {
			t.Errorf("accepted %s at %v", tc.name, got)
		}
	}
}
