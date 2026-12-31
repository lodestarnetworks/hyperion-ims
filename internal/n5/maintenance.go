package n5

// Activity samples all three maps under the same lock. Pending releases
// are a subset of tracked sessions. Counts never reveal resource handles.
func (c *Client) Activity() (tracked, creating, deleting int) {
	c.smu.Lock()
	defer c.smu.Unlock()
	return len(c.sessions), len(c.pendingCreates), len(c.deletes)
}
