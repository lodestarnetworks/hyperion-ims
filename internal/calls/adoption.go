package calls

// Snapshot copies one live leg under the table lock. Like the copy handed
// to OnAnswer it omits local dialog state and resource cleanup functions.
func (t *Table) Snapshot(key string) (Call, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.live[key]
	if c == nil {
		return Call{}, false
	}
	snap := *c
	snap.Data, snap.cleanups = nil, nil
	return snap, true
}

// AdoptAnsweredPair installs both Accounts legs of a recovered dialog or
// neither. Its caller must verify the surviving node owns the dialog and
// supply private copies with all local routing state already attached.
// On success the table owns those exact pointers for EndOwned. Neither leg
// starts a new call or reports another answer.
func (t *Table) AdoptAnsweredPair(pair [2]*Call) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closing {
		return false
	}
	for _, c := range pair {
		if c == nil || t.live[c.Key] != nil || c.done || len(c.cleanups) != 0 ||
			c.Function != "accounts" || c.Emergency || c.State != "answered" ||
			c.Created.IsZero() || c.Answered.IsZero() || c.Answered.Before(c.Created) || !c.Ended.IsZero() ||
			c.CallID == "" || c.FromTag == "" || c.ToTag == "" || c.FromTag == c.ToTag {
			return false
		}
	}
	orig, term := pair[0], pair[1]
	if orig.Leg == "term" {
		orig, term = term, orig
	}
	if orig.Leg != "orig" || term.Leg != "term" || orig.CallID != term.CallID ||
		orig.Key != Key("accounts", orig.CallID, "o") || term.Key != Key("accounts", orig.CallID, "t") ||
		orig.FromTag != term.FromTag || orig.ToTag != term.ToTag {
		return false
	}
	for _, c := range pair {
		if c.Data == nil {
			c.Data = make(map[string]any)
		}
		t.live[c.Key] = c
	}
	t.answered += len(pair)
	return true
}

// Bare copies a leg as other nodes get it: without what belongs to this
// process. The table is locked, or the leg is not in it.
func (c *Call) Bare() Call {
	bare := *c
	bare.Data, bare.cleanups, bare.done = nil, nil, false
	return bare
}

// Adopt puts a leg into the table that another node has had until now, with
// what releases the things it holds. It is no new call and no new answer, so
// nobody is told of it. It reports false when there is a leg with that key, or
// the table takes no more.
func (t *Table) Adopt(c *Call, release ...func(*Call)) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closing || c.done || t.live[c.Key] != nil {
		return false
	}
	if c.Data == nil {
		c.Data = map[string]any{}
	}
	c.cleanups = append(c.cleanups, release...)
	t.live[c.Key] = c
	if c.State == "answered" {
		t.answered++
	}
	return true
}
