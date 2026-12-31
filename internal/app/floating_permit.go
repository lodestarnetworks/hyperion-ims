package app

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

const (
	permitWaiting = "waiting"
	permitGranted = "granted"
)

// A local interlock for an external owner. This is deliberately not a vote
// or a lease from a peer. The controller must exclude the old owner before
// giving another process its grant. A timeout cannot do that.
//
// Only the election loop touches the files. The two atomic fields let the
// console and claim publisher observe it without doing I/O under a lock.
type floatingPermit struct {
	path, node, boot, request string
	dir, grant                *os.File
	active                    atomic.Bool
	fault                     atomic.Bool
}

func (p *floatingPermit) check() Check {
	c := Check{ID: "floating_permit", Title: "Floating address permit", Status: "warn",
		Detail: "This process cannot take a floating address without a matching local grant.",
		Hint:   "Confirm that the previous owner is fenced before authorising this process."}
	switch {
	case p.fault.Load():
		c.Status = "fail"
		c.Detail = "The permit was refused or the local address could not be confirmed absent."
		c.Hint = "Check the local directory, interface and other claimants. Resolve the cause before issuing a new grant."
	case p.active.Load():
		c.Detail = "This process has a local grant. Address ownership still depends on the election."
		c.Hint = "Verify the actual address holder and external fencing before transferring service."
	}
	return c
}

func (p *floatingPermit) close() {
	p.active.Store(false)
	if p.grant != nil {
		p.grant.Close()
		p.grant = nil
	}
	if p.dir != nil {
		p.dir.Close()
		p.dir = nil
	}
}

// Issue a fresh challenge only after an unheld, locally absent group has
// been observed. A failed release cannot be mistaken for a new turn.
// The boot identifier stays the same on revocation but changes on restart.
func (a *App) requestPermit() {
	f := a.float
	p := f.permit
	if p.boot == "" {
		p.boot = rand.Text()
	}
	if p.dir == nil {
		return
	}
	for _, x := range f.addrs {
		if f.holds(x.Prefix.Addr()) {
			return
		}
		present, err := f.present(x)
		if err != nil || present {
			if !p.fault.Swap(true) {
				a.Log.Error("floating permit withheld until the address is absent", "address", x.Prefix, "err", err)
			}
			return
		}
	}
	next := fmt.Sprintf("hyperion-v1 %s %s %s\n", p.node, p.boot, rand.Text())
	if err := p.publish(next); err != nil {
		if !p.fault.Swap(true) {
			a.Log.Error("floating permit request unavailable", "err", err)
		}
		return
	}
	p.request = next
	a.Log.Info("floating address waiting for an explicit local permit")
}

// An incompatible claimant, including a peer still advertising a grant,
// consumes the local grant. A later link outage cannot revive that grant.
func (f *floating) conflictsWithPermit(members []cluster.Member) bool {
	for _, m := range members {
		if m.Self || !standing(m) {
			continue
		}
		for _, c := range m.Floating {
			for _, x := range f.addrs {
				if c.Address == x.Prefix.Addr().String() && (c.Permit != permitWaiting || !c.Waiting || c.Held) {
					return true
				}
			}
		}
	}
	return false
}

func (a *App) checkPermit(members []cluster.Member) bool {
	f := a.float
	p := f.permit
	if p.request == "" {
		a.requestPermit()
		return false
	}
	grant, err := p.match()
	was := p.active.Load()
	conflict := grant != nil && f.conflictsWithPermit(members)
	if grant != nil && !was {
		// Reject a stale interface entry that appeared after the request.
		// EEXIST in the ordinary acquire path does not prove ownership.
		for _, x := range f.addrs {
			if present, e := f.present(x); e != nil || present {
				conflict = true
			}
		}
	}
	if grant != nil && !conflict {
		if was {
			grant.Close()
			return false
		}
		p.grant = grant
		p.fault.Store(false)
		p.active.Store(true)
		a.Log.Info("floating permit accepted, normal election still required")
		a.Env.Emit("cluster.floating.permit", "cluster", p.node, "Local permit accepted. Check the election for actual ownership.", nil)
		return true
	}
	if grant != nil {
		grant.Close()
	}
	if conflict || err != nil {
		if !p.fault.Swap(true) {
			a.Log.Error("floating permit refused", "conflicting_claim", conflict, "err", err)
		}
	}
	if !was && !conflict {
		return false
	}
	// Release before any early return for a paused voter, a short lease,
	// a withdrawal, pending setups or a missed election. Never recycle a
	// previous grant even if the file subsequently reappears.
	p.active.Store(false)
	if p.grant != nil {
		p.grant.Close()
		p.grant = nil
	}
	p.request = ""
	a.Log.Warn("floating permit retired, releasing the address group")
	a.Env.Emit("cluster.floating.permit", "cluster", p.node, "Local permit retired. Verify address removal before any transfer.", nil)
	for _, x := range f.addrs {
		if ip := x.Prefix.Addr(); ip != f.pair.companion.Prefix.Addr() && f.holds(ip) {
			a.dropFloating(x)
		}
	}
	a.requestPermit()
	return true
}

// Watch for a controller action rather than spending up to a quarter of
// a heartbeat waiting to notice it. Only the normal election can act.
func (a *App) watchPermit(wg *sync.WaitGroup) func() {
	f := a.float
	w, err := f.permit.watch()
	if err != nil {
		a.Log.Warn("floating permit changes use election polling", "err", err)
		return func() {}
	}
	wg.Go(func() {
		defer safe.Recover(a.Log, "floating permit watcher")
		var events [4096]byte
		for {
			if _, err := w.Read(events[:]); err != nil {
				if !errors.Is(err, os.ErrClosed) {
					a.Log.Warn("floating permit watch stopped, using election polling", "err", err)
				}
				return
			}
			f.poke()
		}
	})
	return func() { w.Close() }
}
