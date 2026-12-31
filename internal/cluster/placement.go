package cluster

import (
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"strings"
	"sync"
)

const maxShadowReplicas = 3

// PlacementStats compares local registration publications against a
// hypothetical directory. Recipients count intended remote deliveries,
// not acknowledgements. Counters include withdrawals, exclude repairs and
// reset on restart. Topology counts describe the last observed batch.
type PlacementStats struct {
	Replicas            int    `json:"replicas"`
	Candidates          int    `json:"candidates"`
	Sites               int    `json:"sites"`
	Publications        uint64 `json:"publications"`
	Withdrawals         uint64 `json:"withdrawals"`
	MeshRecipients      uint64 `json:"mesh_recipients"`
	ProjectedRecipients uint64 `json:"projected_recipients"`
	DifferentPrimary    uint64 `json:"different_primary"`
	MissingPrimary      uint64 `json:"missing_primary"`
	Shortfall           uint64 `json:"shortfall"`
	Rebuilds            uint64 `json:"directory_rebuilds"`
	MovedPartitions     uint64 `json:"moved_partitions"`
}

// The existing 256 repair buckets double as virtual partitions. The
// directory holds no subscriber keys, addresses or payloads. A node with
// a different view of its peers can compute a different plan. This is
// strictly observational and never used for ownership or delivery.
type placementShadow struct {
	mu        sync.Mutex
	stats     PlacementStats
	members   []placementMember
	directory [bucketCount]placement
}

type placementMember struct{ site, name string }
type placement [1 + maxShadowReplicas]string // primary first, then other sites

func (p *placementShadow) snapshot() *PlacementStats {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	stats := p.stats
	return &stats
}

func placementRank(bucket byte, kind byte, value string) uint64 {
	h := sha256.New()
	h.Write([]byte{bucket, kind})
	h.Write([]byte(value))
	var sum [sha256.Size]byte
	return binary.BigEndian.Uint64(h.Sum(sum[:0]))
}

// Rank sites independently from the cores within each site. Adding a
// core to one site cannot move another site's primary partitions. Sorted
// names resolve tied scores and make peer discovery order irrelevant.
func choosePlacement(members []placementMember, bucket byte, replicas int) placement {
	var names placement
	var ranks [len(names)]uint64
	for len(members) > 0 {
		site := members[0].site
		score := placementRank(bucket, 's', site)
		best := ""
		var high uint64
		for len(members) > 0 && members[0].site == site {
			name := members[0].name
			if h := placementRank(bucket, 'n', name); best == "" || h > high {
				best, high = name, h
			}
			members = members[1:]
		}
		for i := 0; i <= replicas; i++ {
			if names[i] == "" || score > ranks[i] {
				copy(names[i+1:replicas+1], names[i:replicas])
				copy(ranks[i+1:replicas+1], ranks[i:replicas])
				names[i], ranks[i] = best, score
				break
			}
		}
	}
	return names
}

// observe runs after normal fan-out using the same link snapshot.
// Unlabelled sites and peers without the registrar are never candidates.
// We report missing copies instead of counting two cores at the same site.
func (p *placementShadow) observe(self Member, peers []publicationTarget, items []Item) {
	if !slices.ContainsFunc(items, func(it Item) bool { return it.NS == "reg" }) {
		return
	}
	members := make([]placementMember, 0, len(peers)+1)
	add := func(m Member) {
		if m.State == "alive" && m.Has("scscf") && m.WantsNS("reg") && m.Site != "" && m.Name != "" {
			members = append(members, placementMember{m.Site, m.Name})
		}
	}
	add(self)
	var fanout uint64
	for _, peer := range peers {
		if peer.m.WantsNS("reg") {
			fanout++
		}
		add(peer.m)
	}
	slices.SortFunc(members, func(a, b placementMember) int {
		if a.site != b.site {
			return strings.Compare(a.site, b.site)
		}
		return strings.Compare(a.name, b.name)
	})
	p.mu.Lock()
	defer p.mu.Unlock()
	s := &p.stats
	if s.Rebuilds == 0 || !slices.Equal(p.members, members) {
		p.members = members
		s.Candidates, s.Sites = len(members), 0
		for i, m := range members {
			if i == 0 || m.site != members[i-1].site {
				s.Sites++
			}
		}
		for i, old := range p.directory {
			next := choosePlacement(members, byte(i), s.Replicas)
			if s.Rebuilds != 0 && old[0] != next[0] {
				s.MovedPartitions++
			}
			p.directory[i] = next
		}
		s.Rebuilds++
	}
	for _, it := range items {
		if it.NS != "reg" {
			continue
		}
		s.Publications++
		if it.Del {
			s.Withdrawals++
		}
		s.MeshRecipients += fanout
		selected := p.directory[bucketOf(it.Key)]
		if selected[0] == "" {
			s.MissingPrimary++
		} else if selected[0] != it.Node {
			s.DifferentPrimary++
		}
		for _, name := range selected[:1+s.Replicas] {
			if name == "" {
				s.Shortfall++
				break
			}
			if name != self.Name {
				s.ProjectedRecipients++
			}
		}
	}
}
