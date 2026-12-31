package tas

import (
	"context"
	"strings"
	"time"
)

// The durable rating helper uses the UUID supplied at authorization. A SIP
// Call-ID, account name or number must never select a call for these commands.
func (t *TAS) ratingControl(verb, rest string) string {
	args := strings.Fields(rest)
	if (verb == "uuid_exists" && len(args) != 1) ||
		(verb == "uuid_kill" && (len(args) != 2 || args[1] != "NORMAL_CLEARING")) {
		return "-ERR invalid rating command\n"
	}
	v, found := t.rating.grants.Load(args[0])
	if verb == "uuid_exists" {
		if found {
			return "true\n"
		}
		return "false\n"
	}
	if !found {
		return "-ERR No such channel\n"
	}
	t.revokeRatedCall(v.(*ratedCall))
	return "+OK\n"
}

func (t *TAS) revokeRatedCall(rc *ratedCall) {
	rc.mu.Lock()
	rc.revoked = true
	if rc.done.Load() || rc.releasing {
		rc.mu.Unlock()
		return
	}
	if pending := rc.pending; pending != nil {
		rc.mu.Unlock()
		pending.CancelPending()
		return
	}
	d := rc.dialog
	if d == nil {
		rc.mu.Unlock()
		return
	}
	rc.releasing = true
	tk := rc.transfer
	rc.mu.Unlock()
	// Acknowledge receipt immediately, as the event socket client has a
	// shorter timeout than a SIP BYE. Failed releases remain visible to its
	// next reconciliation pass. A crossed 2xx after CANCEL uses this path too.
	t.revoking(rc, func() {
		t.stopRatedTransfer(tk)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		caller, callee := t.Node.Terminate(ctx, d, `SIP;cause=200;text="Rating authorization revoked"`, 4*time.Second)
		ended := func(code int) bool { return code/100 == 2 || code == 481 }
		if ended(caller) && ended(callee) {
			t.finishRatedCall(rc)
		} else {
			t.Log.Warn("rating revocation not confirmed by both call legs", "caller_status", caller, "callee_status", callee)
		}
		rc.mu.Lock()
		rc.releasing = false
		rc.mu.Unlock()
	})
}
