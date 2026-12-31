package cluster

import (
	"slices"
	"testing"
)

func placementCore(name, site string) Member {
	// Legacy peers omit Wants and subscribe to every namespace.
	return Member{Name: name, Site: site, State: "alive", Roles: []string{"scscf"}}
}

func TestShadowPlacementDirectory(t *testing.T) {
	members := []Member{
		placementCore("aa", "a"), placementCore("ab", "a"), placementCore("ba", "b"),
		placementCore("ca", "c"), placementCore("da", "d"), placementCore("ea", "e"),
	}
	sites := map[string]string{}
	for _, m := range members {
		sites[m.Name] = m.Site
	}
	items := []Item{{NS: "reg", Key: "example", Node: "aa"}}
	var previous [bucketCount]placement
	for replicas := 1; replicas <= maxShadowReplicas; replicas++ {
		var reference [bucketCount]placement
		for i, self := range members {
			var targets []publicationTarget
			for j, m := range members {
				if i != j {
					targets = append(targets, publicationTarget{m: m})
				}
			}
			s := &placementShadow{stats: PlacementStats{Replicas: replicas}}
			s.observe(self, targets, items)
			slices.Reverse(targets)
			s.observe(self, targets, items)
			if s.stats.Rebuilds != 1 || s.stats.Shortfall != 0 || s.stats.Sites != 5 || s.stats.Candidates != 6 {
				t.Fatalf("bad directory: %+v", s.stats)
			}
			if i != 0 && reference != s.directory {
				t.Fatal("placement depends on observing node")
			}
			reference = s.directory
		}
		for bucket, plan := range reference {
			seen := map[string]bool{}
			for j, name := range plan {
				if j > replicas {
					if name != "" {
						t.Fatal("exceeded requested replica count")
					}
					continue
				}
				site := sites[name]
				if site == "" || seen[site] {
					t.Fatalf("partition %d: missing or repeated site in %v", bucket, plan)
				}
				seen[site] = true
				if replicas > 1 && j < replicas && previous[bucket][j] != name {
					t.Fatal("adding a replica moved an existing copy")
				}
			}
		}
		previous = reference
	}
}

func TestShadowPlacementFailback(t *testing.T) {
	self := placementCore("a", "north")
	west := placementCore("b", "west")
	peers := []publicationTarget{
		{m: west}, {m: placementCore("c", "north")}, {m: placementCore("unlabelled", "")},
		{m: Member{Name: "edge", Site: "south", State: "alive", Roles: []string{"pcscf"}}},
		{m: Member{Name: "opt-out", Site: "south", State: "alive", Roles: []string{"scscf"}, Wants: []string{"svc"}}},
	}
	items := []Item{{NS: "reg", Key: "key", Node: "a"}, {NS: "svc", Key: "key"}}
	s := &placementShadow{stats: PlacementStats{Replicas: 1}}
	s.observe(self, peers, items[1:])
	if s.stats.Rebuilds != 0 || s.stats.Publications != 0 {
		t.Fatal("unrelated traffic counted")
	}
	s.observe(self, peers, items)
	before := s.directory
	if s.stats.Candidates != 3 || s.stats.Sites != 2 || s.stats.Shortfall != 0 || s.stats.MeshRecipients != 4 {
		t.Fatalf("invalid eligibility: %+v", s.stats)
	}
	peers[0].m.State = "dead"
	items[0].Del = true
	s.observe(self, peers, items)
	var moved uint64
	for i, plan := range s.directory {
		if plan[0] != "a" && plan[0] != "c" || plan[1] != "" {
			t.Fatalf("unavailable or duplicate site in partition %d: %v", i, plan)
		}
		if before[i][0] == "b" {
			moved++
		} else if plan[0] != before[i][0] {
			t.Fatal("unaffected primary moved")
		}
	}
	if moved == 0 || s.stats.MovedPartitions != moved || s.stats.Withdrawals != 1 || s.stats.Shortfall != 1 {
		t.Fatalf("failed withdrawal accounting: %+v", s.stats)
	}
	peers[0].m = west
	s.observe(self, peers, items)
	if s.directory != before || s.stats.MovedPartitions != 2*moved {
		t.Fatal("original allocation not restored on failback")
	}
	self.State = "left"
	s.observe(self, nil, items)
	if s.stats.MissingPrimary != 1 || s.stats.Shortfall != 2 || s.stats.Publications != 4 {
		t.Fatalf("empty topology: %+v", s.stats)
	}
	copy := s.snapshot()
	copy.Replicas = 0
	if s.snapshot().Replicas != 1 {
		t.Fatal("status reader modified placement")
	}
}
