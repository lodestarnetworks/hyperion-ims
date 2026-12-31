package calls

// MatchesRelease checks a live, answered leg without waiting for the call
// table or exposing the mutable record to the transaction layer. A busy
// table declines extra capacity. Normal BYE processing is unchanged.
func (t *Table) MatchesRelease(key, callID, ue, from, to string) bool {
	if t == nil || from == "" || to == "" || callID == "" || ue == "" || !t.mu.TryLock() {
		return false
	}
	defer t.mu.Unlock()
	c := t.live[key]
	return c != nil && !c.Emergency && c.State == "answered" && c.CallID == callID && c.UE == ue && c.FromTag == from && c.ToTag == to
}
