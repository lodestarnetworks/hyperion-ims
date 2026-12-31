package app

import "fmt"

// A snapshot cannot tell whether a particular call failed. Normal traffic
// also has ACKs in flight, and the counters cover the whole process lifetime.
func (a *App) ackHealth() (Check, bool) {
	if a.TL == nil {
		return Check{}, false
	}
	st := &a.TL.Stats
	pending, yields, expired := a.TL.PendingACKs(), st.ACKYields.Load(), st.ACKWaitExpired.Load()
	if pending == 0 && yields == 0 && expired == 0 {
		return Check{}, false
	}
	return Check{
		ID:     "ack_handling",
		Title:  "Call answer acknowledgements (ACK)",
		Status: "ok",
		Detail: fmt.Sprintf("The current ACK backlog for this process is %d. Since startup, local senders yielded CPU %d times to let ACKs run. The 500 ms wait limit was reached %d times with an ACK still outstanding.",
			pending, yields, expired),
		Hint: "If the expiry count rises, check CPU load and delays reaching the next server. Use a SIP trace to confirm what happened on an individual call.",
	}, true
}
