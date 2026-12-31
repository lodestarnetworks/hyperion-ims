package app

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Maintenance is local to this process. Quiet is an observation of the call
// path, never a shutdown permit or a promise about remote peers.
type Maintenance struct {
	Node               string    `json:"node"`
	Draining           bool      `json:"draining"`
	Expected           string    `json:"expected"`
	Since              time.Time `json:"since,omitzero"`
	ActiveLegs         int       `json:"active_legs"`
	AnsweredLegs       int       `json:"answered_legs"`
	InviteTransactions int64     `json:"invite_transactions"`
	ActiveRelays       int       `json:"active_relays"`
	StandbyRelays      int       `json:"standby_relays"`
	PendingRecords     int       `json:"pending_records"`
	RecordsDegraded    bool      `json:"records_degraded"`
	RatingEnabled      bool      `json:"rating_enabled"`
	RatingDegraded     bool      `json:"rating_degraded"`
	RatingActive       int       `json:"rating_active"`
	RatingPending      int       `json:"rating_pending"`
	RatingUnresolved   int       `json:"rating_unresolved"`
	N5Enabled          bool      `json:"n5_enabled"`
	N5Sessions         int       `json:"n5_sessions"`
	N5Creates          int       `json:"n5_creates"`
	N5Deletes          int       `json:"n5_deletes"`
	Rejected           uint64    `json:"rejected"`
	Quiet              bool      `json:"quiet"`
}

type maintenanceState struct {
	mu             sync.Mutex
	node, revision string
	since          time.Time
}

func (m *maintenanceState) rotate() {
	var id [16]byte
	rand.Read(id[:])
	m.revision = hex.EncodeToString(id[:])
}

func (a *App) maintenanceNode() string {
	if a.Cluster != nil {
		return a.Cluster.Name()
	}
	if name := a.Env.Cfg().Node.Name; name != "" {
		return name
	}
	return "local"
}

func (a *App) Maintenance() Maintenance {
	a.maintenance.mu.Lock()
	defer a.maintenance.mu.Unlock()
	return a.maintenanceLocked()
}

func (a *App) maintenanceLocked() Maintenance {
	m := &a.maintenance
	if name := a.maintenanceNode(); m.node != name || m.revision == "" {
		m.node = name
		m.rotate()
	}
	s := Maintenance{Node: m.node, Expected: m.revision, Since: m.since, Draining: a.TL.CallDraining()}
	s.InviteTransactions, s.Rejected = a.TL.InviteActivity()
	s.ActiveLegs, s.AnsweredLegs, s.PendingRecords, s.RecordsDegraded = a.Calls.DrainCounts()
	if r := a.relay.Load(); r != nil {
		s.ActiveRelays, s.StandbyRelays = r.RelayCounts()
	}
	if a.T != nil {
		rating := a.T.RatingStatus()
		s.RatingEnabled, s.RatingDegraded = rating.Enabled, rating.Degraded
		s.RatingActive = rating.Authorizing + rating.Active
		s.RatingPending, s.RatingUnresolved = rating.Pending, rating.Unresolved
	}
	if a.P != nil && a.P.N5 != nil {
		s.N5Enabled = true
		s.N5Sessions, s.N5Creates, s.N5Deletes = a.P.N5.Activity()
	}
	s.Quiet = s.Draining && s.InviteTransactions == 0 && s.ActiveLegs == 0 && s.AnsweredLegs == 0 &&
		s.ActiveRelays == 0 && s.PendingRecords == 0 && !s.RecordsDegraded &&
		s.RatingActive == 0 && s.RatingPending == 0 && s.RatingUnresolved == 0 && !s.RatingDegraded &&
		s.N5Creates == 0 && s.N5Deletes == 0
	return s
}

// SetMaintenance compares the revision from the operator's review and
// applies one local transition. A stale page, restart, or wrong member
// cannot overwrite another operator's decision.
func (a *App) SetMaintenance(want bool, expected, actor string) (Maintenance, bool) {
	m := &a.maintenance
	m.mu.Lock()
	defer m.mu.Unlock()
	current := a.maintenanceLocked()
	if current.Expected != expected {
		return current, false
	}
	if current.Draining == want {
		return current, true
	}
	m.rotate()
	m.since = time.Time{}
	action := "Resumed ordinary calls"
	if want {
		m.since = time.Now().UTC()
		action = "Started draining ordinary calls"
	}
	if want && a.float != nil {
		a.leavesSoon()
	}
	a.TL.SetCallDrain(want)
	a.Env.Emit("system.maintenance", "system", m.node, action+" by "+actor, map[string]any{"draining": want})
	if a.float != nil {
		if want {
			a.tellStaying()
		}
		a.float.poke() // another node is to do what only a holder can (staysFor)
	}
	return a.maintenanceLocked(), true
}

// staysFor says what keeps a floating address at this node, its holder, while the
// operator drains it, or "" when another node is to have it. A drained node takes
// no calls, and only the holder of a trunk's address can place those to the carrier,
// for the other cores too. The calls that are up go on at the next holder. What
// phones, SIP accounts and the application server have at an address would not.
func (a *App) staysFor(ip netip.Addr) string {
	const more = "it is not for carriers alone"
	ip = ip.Unmap()
	if a.S == nil || a.P != nil || a.A != nil || a.TURN.Load() != nil {
		return more
	}
	for _, n := range a.Engine.Nodes() {
		for _, l := range n.Listeners() {
			if n != a.S.Node && l.LocalAddr().Addr().Unmap() == ip {
				return more
			}
		}
	}
	if at, _ := netip.ParseAddr(a.Env.Cfg().TAS.Media.Address); a.T != nil && at.Unmap() == ip {
		if m := a.T.Media(); m != nil && m.Active() > 0 {
			return "the application server has the audio of calls there"
		}
	}
	return a.S.StaysFor(ip)
}

// tellStaying says in the events which addresses a drain leaves at this node.
func (a *App) tellStaying() {
	f := a.float
	for _, addr := range f.addrs {
		ip := addr.Prefix.Addr()
		why := a.staysFor(ip)
		f.mu.Lock()
		held, others := f.held[ip], f.others[ip]
		f.mu.Unlock()
		if why == "" && !slices.ContainsFunc(others, mayTake) {
			why = "no other node can take it now"
		}
		if held && why != "" {
			a.Env.Emit("cluster.floating", "cluster", ip.String(), fmt.Sprintf("Floating address %s stays at this node during the drain: %s", addr.Prefix, why), nil)
		}
	}
}

// leavesSoon notes which addresses another node is to have when this one is drained,
// for the calls that come before the next election does (stillTakes).
func (a *App) leavesSoon() {
	f := a.float
	for _, addr := range f.addrs {
		ip := addr.Prefix.Addr()
		if a.staysFor(ip) != "" {
			continue
		}
		f.mu.Lock()
		if f.held[ip] && slices.ContainsFunc(f.others[ip], mayTake) {
			f.left[ip] = true
		}
		f.mu.Unlock()
	}
}

// mayTake reports whether another node would take an address that this one leaves.
func mayTake(o failover.NodeClaim) bool { return o.Alive && o.Priority > 0 }

// stillTakes reports whether this node takes a new call although it is drained: the
// call needs an address that is on its way to another node, and until it has got
// there no other can take it. The other cores send theirs to this node's own address
// (scscf/exit.go).
func (a *App) stillTakes(m *sip.Message) bool {
	return a.float.moving(m.Recv.Local.Addr()) || m.Has(core.HdrExit) && a.Engine.FromCore(m) && a.float.moving(netip.Addr{})
}

func (a *App) maintenanceMetrics() {
	reg := a.Env.M.Reg
	reg.Gauge("ims_call_draining", "New ordinary calls held back for local maintenance", func() float64 {
		if a.TL.CallDraining() {
			return 1
		}
		return 0
	})
	reg.Gauge("ims_call_drain_refused", "Ordinary INVITE attempts refused during drains since startup", func() float64 {
		_, n := a.TL.InviteActivity()
		return float64(n)
	})
	reg.Gauge("ims_invite_transactions", "Retained incoming and outgoing INVITE transactions including linger", func() float64 {
		n, _ := a.TL.InviteActivity()
		return float64(n)
	})
}
