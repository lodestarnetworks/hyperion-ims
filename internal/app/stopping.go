package app

import (
	"net/netip"
	"slices"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
)

// The calls that are being set up when this node stops as planned.
//
// An answered call goes on without the node: other cores have what they need to
// know of it. Of a call that is being set up nobody else knows anything. A phone
// would ring for a caller who has been told that the call failed, whoever picks
// it up would hear nothing, and the credit reserved for the call would stay so. So
// they are ended before the node goes, within a time that nobody notices. Emergency
// calls are left alone (txn.Layer.EndSetups).

const (
	// setupsEnd is how long the far ends of such calls get to confirm that they
	// have heard of the end. One that is silent is not waited for any longer.
	setupsEnd = 250 * time.Millisecond
	// legsLetGo is how long an address stays after that for the legs of these
	// calls to let go of the relay, and mediaTold how long until the other nodes
	// know that. The word that an address is free overtakes it. The next holder
	// would go on with the audio, and keep its ports until the relay's timeout.
	legsLetGo = 50 * time.Millisecond
	mediaTold = 20 * time.Millisecond
	// legsEnd is how long the credit and policy servers get to close what the
	// legs of these calls had there.
	legsEnd = time.Second

	stoppingReason = `SIP;cause=503;text="The server is stopping"`
)

// endSetups ends the calls that are being set up here. This node still has its
// floating addresses, from which carriers and phones expect to hear of it. The
// other nodes of the cluster get no failure: they learn from this node's goodbye
// that it has gone, and send what does not ring yet to another one.
func (a *App) endSetups() {
	over := func() bool {
		n := a.TL.SettingUp(netip.Addr{})
		return n.Calls+n.Answered == 0
	}
	settle := func(within time.Duration, done func() bool) {
		for until := time.Now().Add(within); time.Now().Before(until) && !done(); {
			time.Sleep(5 * time.Millisecond)
		}
	}
	none := over()
	a.TL.TakeNoCalls(netip.Addr{})
	a.TL.EndSetups(netip.Addr{}, stoppingReason)
	settle(setupsEnd, over)
	a.TL.DropSetups(netip.Addr{})
	// Their callers get an answer, and their legs end.
	settle(legsLetGo, func() bool { return over() && !a.TL.Handling() })
	if !none && a.Cluster != nil {
		time.Sleep(mediaTold)
	}
}

// peerNode reports whether an address is where another live node takes SIP.
func (a *App) peerNode(at netip.AddrPort) bool {
	if a.Cluster == nil {
		return false
	}
	at = netip.AddrPortFrom(at.Addr().Unmap(), at.Port())
	return slices.ContainsFunc(a.Cluster.Members(), func(m cluster.Member) bool {
		return !m.Self && m.State == "alive" && slices.Contains(sipAddrs(m), at)
	})
}

// closeSetupLegs ends the legs that are left of such calls, and gives the credit
// and policy servers a moment to close the sessions of all that have just ended:
// the functions of this node and the connections to these servers go next.
func (a *App) closeSetupLegs() {
	live := a.Calls.Live()
	spared := map[string]bool{} // the Call-IDs of answered and of emergency calls
	for _, c := range live {
		spared[c.CallID] = spared[c.CallID] || c.Emergency || !c.Answered.IsZero()
	}
	var ending sync.WaitGroup
	for _, c := range live {
		if owner, ok := a.Calls.Get(c.Key); ok && !spared[c.CallID] {
			ending.Go(func() { a.Calls.EndOwned(c.Key, owner, 487, "Server stopped", "system") })
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ending.Wait()
		for a.Calls.Ending() {
			time.Sleep(2 * time.Millisecond)
		}
	}()
	select {
	case <-done:
	case <-time.After(legsEnd):
		a.Log.Warn("credit or policy sessions of calls that ended with this server may still be open")
	}
}
