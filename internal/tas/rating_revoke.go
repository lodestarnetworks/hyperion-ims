package tas

import "lodestarnetworks.co.uk/hyperion-ims/internal/safe"

// revoking runs the release that revokeRatedCall began (rc.releasing set)
// on a goroutine of its own. A panic in it ends that release only, logged
// and counted, as a release the call's legs did not confirm ends: the
// reservation is left as it is and rc.releasing is cleared, so that the
// rating helper's next pass (uuid_kill) releases the call again.
func (t *TAS) revoking(rc *ratedCall, release func()) {
	safe.Go(t.Log, "tas rating revocation", func() {
		defer safe.Handle(t.Log, "tas rating revocation", func(any) {
			rc.mu.Lock()
			rc.releasing = false
			rc.mu.Unlock()
		})
		release()
	})
}
