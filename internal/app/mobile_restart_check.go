package app

import (
	"fmt"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
)

// The check is local. Neither an owner nor a standby can guarantee that
// the other member will publish a final checkpoint after it stops.
func (r *mobileRestart) check(members []cluster.Member) Check {
	f := r.edge.a.float
	pending := r.edge.a.P != nil && r.edge.a.P.RestartPending()
	f.mu.Lock()
	defer f.mu.Unlock()
	result := Check{ID: "mobile_restart", Title: "Coordinated phone restart", Status: "warn",
		Hint: "Keep one edge serving. Check the peer and let phones register again if the two nodes cannot agree."}
	switch {
	case r.unsafe:
		result.Detail = "This process saw uncertain ownership and cannot certify a coordinated restart."
	case pending:
		result.Detail = "A phone registration is still being processed. Wait for it to finish before maintenance."
		result.Hint = "Refresh this check after new registrations have stopped."
	case r.yielding != "" || r.offer != "" || time.Now().Before(r.resume):
		result.Detail = "The two edges are still checking which saved registrations can be used."
	case f.held[r.edge.at] && r.running != "":
		result.Detail = fmt.Sprintf("This edge holds the phones. Check coordinated restart on %s before stopping either edge.", r.peer)
		result.Hint = "For planned maintenance, end calls first. Stop the confirmed standby first and this owner last."
		result.Status = "ok"
	case r.attempted:
		result.Detail = "This standby has already tried to take the address. It cannot confirm another owner's final checkpoint in this run."
	default:
		result.Detail = fmt.Sprintf("This standby has no current confirmation of the owner %s.", r.peer)
		if r.witness == "" {
			break
		}
		verified := false
		for _, m := range members {
			if m.Self {
				continue
			}
			c, overlap := r.single(m.Floating)
			if !overlap {
				continue
			}
			if verified || !r.readyPeer(m) || c.Since <= 0 || !c.Held || c.Restart != "run."+r.self+"."+r.witness {
				return result
			}
			verified = true
		}
		if verified {
			result.Status = "ok"
			result.Detail = fmt.Sprintf("This standby directly confirmed that %s holds the phones.", r.peer)
			result.Hint = "End active calls first. Stop this standby before the owner, then start both edges together."
		}
	}
	return result
}
