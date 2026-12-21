package ua

// Detach retires a simulator's request handler from a shared transport.
// It sends no messages, leaves the SIP binding intact, and never removes a
// newer handler created for the same contact. Finish UA activity first.
func (u *UA) Detach() {
	t := u.T
	t.mu.Lock()
	if t.uas[u.Cfg.IMSI] == u {
		delete(t.uas, u.Cfg.IMSI)
	}
	t.mu.Unlock()
}
