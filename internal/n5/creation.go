package n5

type pendingCreate struct{ lost, terminated bool }

// Track only the bounded set of HTTP requests in flight. Notifications
// received before the POST returns must outrank its success response.
func (c *Client) beginCreate(sid string, progress *pendingCreate) bool {
	c.smu.Lock()
	defer c.smu.Unlock()
	if c.journal != nil && len(c.sessions)+len(c.pendingCreates) >= c.journal.limit {
		c.journal.full.Add(1)
		return false
	}
	if len(c.pendingCreates) >= maxPendingDeletes || len(c.deletes) >= maxPendingDeletes ||
		c.pendingCreates[sid] != nil || c.sessions[sid] != "" {
		return false
	}
	if c.pendingCreates == nil {
		c.pendingCreates = make(map[string]*pendingCreate)
	}
	c.pendingCreates[sid] = progress
	return true
}

func (c *Client) finishCreate(sid string) {
	c.smu.Lock()
	delete(c.pendingCreates, sid)
	c.smu.Unlock()
}

// Active distinguishes a usable binding from one awaiting deletion.
func (c *Client) Active(sid string) bool {
	c.smu.Lock()
	defer c.smu.Unlock()
	return c.sessions[sid] != "" && !c.deletingLocked(sid)
}

// PendingCreates counts current POSTs, excluding active sessions.
func (c *Client) PendingCreates() int {
	c.smu.Lock()
	defer c.smu.Unlock()
	return len(c.pendingCreates)
}
