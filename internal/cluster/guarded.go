package cluster

import "time"

// WithCurrent serialises local consumption with replication.
// The callback must not write to the same namespace. This is
// not consensus. The caller must establish ownership separately.
func (c *Cluster) WithCurrent(expected Item, visit func(Item)) bool {
	return !expected.Del && c.withRevision(expected, visit)
}

// WithDeletion consumes a tombstone only while it is the current revision.
// The callback must not publish to the same namespace or run cleanup.
func (c *Cluster) WithDeletion(expected Item, visit func(Item)) bool {
	return expected.Del && c.withRevision(expected, visit)
}

func (c *Cluster) withRevision(expected Item, visit func(Item)) bool {
	mu := c.nsLock(expected.NS, true)
	mu.Lock()
	defer mu.Unlock()
	cur, ok := c.st.get(expected.NS, expected.Key)
	if !ok || cur.Del != expected.Del || cur.Rev != expected.Rev || cur.Node != expected.Node || cur.Expired(time.Now()) {
		return false
	}
	visit(cur)
	return true
}

// DeleteCurrent consumes one unexpired revision.
func (c *Cluster) DeleteCurrent(expected Item) bool {
	return c.WithCurrent(expected, func(cur Item) { c.deleteLocked(cur.NS, cur.Key) })
}

// DeleteMatching inspects the latest revision under the writer lock.
func (c *Cluster) DeleteMatching(ns, key string, matches func(Item) bool) bool {
	mu := c.nsLock(ns, true)
	mu.Lock()
	defer mu.Unlock()
	it, ok := c.st.get(ns, key)
	if !ok || it.Del || !matches(it) {
		return false
	}
	c.deleteLocked(ns, key)
	return true
}

// Publish snapshots local state under the same lock as DeleteMatching.
// Unlike Update, a failed export leaves any existing revision alone.
func (c *Cluster) Publish(ns, key string, export func() (any, time.Time, bool)) bool {
	mu := c.nsLock(ns, true)
	mu.Lock()
	defer mu.Unlock()
	data, exp, ok := export()
	if !ok {
		return false
	}
	_, err := c.putLocked(ns, key, data, exp)
	return err == nil
}
