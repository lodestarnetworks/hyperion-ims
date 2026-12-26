package tas

import (
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// releaseLeg releases what a call the TAS makes holds, when the work that
// makes it stops on a panic before anything else has taken the call over:
// the call is hung up once answered, and before that ended here, as a
// call that fails is (invite's caller ends it), and its media endpoint is
// closed. A panic in the hang-up is logged and counted under where.
// Without this, the endpoint stays open (for good, when the call was not
// answered), and an answered call up, until the other party ends it: a
// recall tried again after each such panic used up every media port of
// the TAS within a second.
func (t *TAS) releaseLeg(where string, leg *dialog, answered bool, ep *mrf.Endpoint) {
	if leg != nil && !leg.done() {
		safe.Run(t.Log, where, func() {
			if answered {
				leg.hangup("")
			} else {
				leg.end("tas")
			}
		})
	}
	if ep != nil {
		ep.Close()
	}
}
