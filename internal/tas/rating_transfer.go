package tas

import (
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// grantAtAnswer pins the reservation to the call record. watchAnswer
// can run before the rating callback on this same INVITE, or at another
// entry after the rating callback has already captured the dialog.
func (t *TAS) grantAtAnswer(r *proxy.Request, resp *sip.Message) *ratedCall {
	v, ok := t.rating.m.Load(r.In.CallID())
	if !ok {
		return nil
	}
	rc := v.(*ratedCall)
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.pending == r || rc.dialog != nil && rc.fromTag == r.In.FromTag() && rc.toTag == resp.ToTag() {
		return rc
	}
	return nil
}

// Caller holds rc.mu. Both tags belong to the grant's answered dialog.
func (rc *ratedCall) matchesTakeover(tk *takeover) bool {
	return rc.callID == tk.d.callID && tk.own != "" && tk.party != "" &&
		(rc.fromTag == tk.party && rc.toTag == tk.own || rc.fromTag == tk.own && rc.toTag == tk.party)
}

// bindGrant serialises the start of a transfer with a credit cut-off.
// A failed transfer gives its claim back. An expired call cannot acquire
// another call's grant even if its SIP identifiers have been reused.
func (pc *proxiedCall) bindGrant(tk *takeover) bool {
	rc := pc.grant
	if rc == nil {
		return true
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.done.Load() || rc.revoked || rc.dialog == nil || !rc.matchesTakeover(tk) ||
		rc.transfer != nil && rc.transfer.state.Load() != takeoverDropped {
		return false
	}
	tk.rated = rc.dialog
	rc.transfer = tk
	return true
}

// stopRatedTransfer complements the two BYEs on the original rating
// path. While pending, cancel the attempted bridge just as a departing
// transferee would. Once bridged, locally end the TAS's side so that its
// normal end hooks disconnect the other call. The hooks may wait for a
// SIP response, so never delay the original BYEs or send them twice.
func (t *TAS) stopRatedTransfer(tk *takeover) {
	if tk == nil {
		return
	}
	if tk.state.CompareAndSwap(takeoverPending, takeoverGone) {
		close(tk.gone)
	} else if tk.ready() && !tk.d.done() {
		safe.Go(t.Log, "tas rated transfer release", func() { tk.d.end("tas") })
	}
}
