package accounts

import (
	"context"
	"log/slog"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestCallTargetsPanicFreesLock (VB13R2-2): finding the phones an account's
// call rings (CallTargets, with the cluster's peers) lets the registrar's
// lock go by a deferred call, as listing the bindings does: a panic while
// the bindings are walked leaves it free. Before, it was let go after the
// walk only, and such a panic left it held for every registration and
// call after.
func TestCallTargetsPanicFreesLock(t *testing.T) {
	a := registrarPanicAccounts(t, nil)
	a.PeerURI = func(string) string { return "" }
	a.mu.Lock()
	a.binds["desk"] = []*Binding{nil}
	a.mu.Unlock()
	before := safe.Panics()
	if safe.Run(slog.New(slog.DiscardHandler), "finding call targets", func() { a.CallTargets("desk") }) {
		t.Fatal("finding the call targets did not panic: the test's broken binding was not reached")
	}
	registrarPanicked(t, before, "for the call targets")
	registrarLockFree(t, a, "while an account's call targets were found")
}

// TestMediaPanicFreesAnchorLock (VB13R2-2): the lock the forks of a call
// share their media anchor under (anchorMu) is let go by a deferred call:
// a panic while a call's anchor is set up leaves it free for every
// call's media after. Before, it was let go after the setup only.
func TestMediaPanicFreesAnchorLock(t *testing.T) {
	quiet := slog.New(slog.DiscardHandler)
	cfg := config.Default()
	cfg.Accounts.Media = "builtin"
	table := calls.NewTable(16, "")
	a := registrarPanicAccounts(t, core.NewEnv(cfg, quiet, nil, nil, table))
	const callID = "anchor-panic@voice.example"
	key := calls.Key("accounts", callID, "o")
	table.Start(&calls.Call{Key: key})
	// A call whose data is broken: the anchor's setup panics as it keeps
	// the forks' shared media there (forkMediaOf).
	table.Update(key, func(c *calls.Call) { c.Data = nil })
	m := &sip.Message{Method: sip.MethodInvite}
	m.Add(sip.HdrCallID, callID)
	m.Add(sip.HdrFrom, "<sip:desk@voice.example>;tag=f1")
	r := &proxy.Request{Ctx: context.Background(), In: m, Out: m}
	before := safe.Panics()
	if safe.Run(quiet, "anchoring a call's media", func() { a.media(r, key, true, false, false) }) {
		t.Fatal("anchoring the media did not panic: the test's broken call was not reached")
	}
	registrarPanicked(t, before, "for the media")
	if !a.anchorMu.TryLock() {
		t.Fatal("the lock of the calls' media anchors is held after the panic")
	}
	a.anchorMu.Unlock()
}
