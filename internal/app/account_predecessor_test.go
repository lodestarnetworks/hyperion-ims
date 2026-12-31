package app

import (
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

func TestAccountReleaseWitness(t *testing.T) {
	vip := netip.MustParseAddr("192.0.2.5")
	before := time.Now().UTC()
	claim := func(held bool) []failover.Claim { return []failover.Claim{{Address: vip.String(), Held: held}} }
	original := cluster.Member{Name: "first", State: "dead", Started: before, Floating: claim(true)}
	successor := cluster.Member{Name: "second", Self: true, State: "alive", Floating: claim(false)}
	third := cluster.Member{Name: "third", State: "alive", Floating: claim(false)}
	election := []cluster.Member{original, successor, third}
	witness := witnessHolder(vip, election, 3, 2)
	if witness.name != original.Name || !witness.started.Equal(before) {
		t.Fatal("missing predecessor")
	}
	if witnessHolder(vip, election, 3, 1).name != "" || witnessHolder(vip, election, 2, 2).name != "" {
		t.Fatal("missing quorum passed")
	}
	election[2].Floating = claim(true)
	if witnessHolder(vip, election, 3, 2).name != "" {
		t.Fatal("competing owner passed")
	}
	election[2].State = "dead"
	if witnessHolder(vip, election, 4, 3).name != "" {
		t.Fatal("ambiguous previous owner passed")
	}
	check := func(label string, want bool, w failedHolder, issued time.Time, old, other cluster.Member) {
		t.Helper()
		if got := releaseMajority(vip, original.Name, issued, w, []cluster.Member{successor, old, other}); got != want {
			t.Errorf("%s: allowed=%v", label, got)
		}
	}
	check("legacy dead", true, failedHolder{}, time.Time{}, original, third)
	check("wrong dead process", false, witness, before.Add(time.Second), original, third)
	missing := third
	missing.State = "dead"
	check("minority", false, witness, before, original, missing)
	back := original
	back.State = "alive"
	back.Floating = claim(false)
	check("same process reconnected", false, witness, before, back, third)
	back.Started = before.Add(-time.Second)
	check("clock moved back", false, witness, before, back, third)
	back.Started = before.Add(time.Second)
	check("new process standing by", true, witness, before, back, third)
	check("legacy returned", false, witness, time.Time{}, back, third)
	check("lost tenure", false, failedHolder{}, before, back, third)
	check("wrong witness", false, failedHolder{"third", before}, before, back, third)
	check("wrong release", false, witness, before.Add(-time.Second), back, third)
	rival := third
	rival.Floating = claim(true)
	check("competing claim", false, witness, before, back, rival)
	back.Floating = claim(true)
	check("competing owner", false, witness, before, back, third)
	back.Floating = nil
	check("missing standby", false, witness, before, back, third)
	back.State = "left"
	check("departed", false, witness, before, back, third)
}
