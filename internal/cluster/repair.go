package cluster

import (
	"bytes"
	"time"
)

// Selective repair v1 is agreed per TLS link in hello. Its frame types are
// deliberately distinct: interpreting a partial version list as the legacy
// full list would request every other item in the namespace. Ordinary
// items, want, tombstones and conflict resolution are unchanged.
//
// One side sends a namespace root. For mismatches the peer returns its
// 256 leaf hashes. Only divergent leaves exchange versions and both sides
// can repair them in the same pass. Joining, reconnecting and periodic
// sync use the same path. A manual Sync may still start at either end.
func (c *Cluster) startRepair(l *link) {
	if !l.selective || c.self.Name < l.name {
		c.sendDigest(l)
	}
}

func (c *Cluster) onRoots(l *link, roots map[string]string) {
	now := time.Now()
	self, peer := c.repairMembers(l)
	diffs := make(map[string][]byte)
	for ns, remote := range roots {
		if self.WantsNS(ns) && peer.WantsNS(ns) && c.st.bucketRoot(ns, now) != remote {
			diffs[ns] = c.st.bucketSums(ns, now)
		}
	}
	for _, ns := range c.st.namespaces() {
		if _, present := roots[ns]; !present && self.WantsNS(ns) && peer.WantsNS(ns) {
			diffs[ns] = c.st.bucketSums(ns, now)
		}
	}
	if len(diffs) > 0 {
		l.send(&Frame{T: "leaves1", Buckets: diffs})
	}
}

func (c *Cluster) onLeaves(l *link, leaves map[string][]byte) {
	now := time.Now()
	self, peer := c.repairMembers(l)
	for ns, remote := range leaves {
		if len(remote) != bucketCount*digestSize || !self.WantsNS(ns) || !peer.WantsNS(ns) {
			continue
		}
		local := c.st.bucketSums(ns, now)
		// Bound a cold restart's version response. Each frame is independent
		// so neither peer needs a pending cursor or a reassembly cache.
		var indexes []byte
		flush := func() bool {
			if len(indexes) == 0 {
				return true
			}
			vs := c.st.leafVersions(ns, indexes, now)
			ok := l.send(&Frame{T: "vers1", Buckets: map[string][]byte{ns: indexes}, Vers: map[string][]Ver{ns: vs}})
			indexes = nil
			return ok
		}
		for i := range bucketCount {
			start := i * digestSize
			if !bytes.Equal(local[start:start+digestSize], remote[start:start+digestSize]) {
				indexes = append(indexes, byte(i))
				if len(indexes) == 16 && !flush() {
					return
				}
			}
		}
		if !flush() {
			return
		}
	}
}

func (s *store) leafVersions(ns string, indexes []byte, now time.Time) []Ver {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := s.ns[ns]
	if n == nil {
		return nil
	}
	var size int
	for _, i := range indexes {
		size += len(n.buckets[i].items)
	}
	out := make([]Ver, 0, size)
	for _, i := range indexes {
		out = n.buckets[i].versions(out, now)
	}
	return out
}

func validLeaves(indexes []byte, versions []Ver) bool {
	if len(indexes) == 0 || len(indexes) > 16 {
		return false
	}
	var selected [bucketCount]bool
	for _, i := range indexes {
		if selected[i] {
			return false
		}
		selected[i] = true
	}
	for _, v := range versions {
		if !selected[bucketOf(v.Key)] {
			return false
		}
	}
	return true
}
