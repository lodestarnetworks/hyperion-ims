// Package failover moves floating addresses between the nodes of a
// cluster, so that one node can stand in for another under the same
// address: carriers, phones and the parties of calls keep sending to it.
//
// Each node configured with a floating address claims it with a priority
// (gossiped with its cluster heartbeats). The live node holding it keeps
// it; when it fails (or leaves), the best live candidate takes it over:
// it adds the address to its interface and announces it (gratuitous ARP
// for IPv4, an unsolicited neighbour advertisement for IPv6), so the
// network sends its packets there at once. With three or more nodes in the
// cluster a node only holds a floating address while it sees a majority
// of them, so a node cut off from the others gives the address up instead
// of fighting for it.
//
// Sockets on floating addresses are bound with IP_FREEBIND, so a standby
// listens (and keeps its copy of the calls' media sessions) before it
// holds the address, and takes over without binding anything.
//
// The holder's interface has the address on loan (Address.Keep): the holder
// extends the loan while it holds the address, and the kernel removes the
// address when it does not. A process that is dead or frozen cannot give an
// address up itself, and its interface would go on answering for it beside
// the next holder's.
package failover

import (
	"errors"
	"net/netip"
	"sort"
	"sync"
	"syscall"
	"time"
)

// ErrNotAnnounced is wrapped in the error of Acquire when the interface
// has the address but the network was not told: the node holds it, and
// the network learns of it only from a later announcement.
var ErrNotAnnounced = errors.New("failover: address not announced")

// ErrGone is wrapped in the error of Renew when the interface does not have
// the address (any more).
var ErrGone = errors.New("failover: address gone from its interface")

// ErrLate is wrapped in the error of Acquire and Renew when the right to the
// address had ended before it could be put on the interface: the process had stood
// still, and another node may have the address by now.
var ErrLate = errors.New("failover: another node may have the address by now")

// Address is a floating address as configured on one node.
type Address struct {
	Prefix    netip.Prefix // the address and its prefix length on the interface
	Interface string
	Priority  int  // the higher, the preferred holder
	Preempt   bool // take the address from a lower-priority holder that is alive
	// Keep is how long the interface keeps the address after Acquire and
	// each Renew, in whole seconds (0: until Release).
	Keep time.Duration
	// Until is when the right to the address ends (zero: it does not). Neither
	// Acquire nor Renew puts it on the interface after that, or announces it.
	Until time.Time
}

// late reports whether the right to the address has ended. It is asked in the last
// moment before the kernel is: a process can be stopped at any point, and goes on
// from there however much later.
func (a Address) late() bool { return !a.Until.IsZero() && time.Now().After(a.Until) }

// ShortestLoan is the least time in which an interface has lost an address for
// certain: it can be told no less than a second, and be one late.
const ShortestLoan = 2 * time.Second

// KeepFor is the Keep of an address that another node may take over once d
// has passed. The kernel counts in whole seconds and removes an address up
// to one late, so it is told one less. With d below ShortestLoan the address can
// stay for longer.
func KeepFor(d time.Duration) time.Duration {
	return max(d.Truncate(time.Second)-time.Second, time.Second)
}

// Claim is a node's claim on a floating address, as gossiped. A node that leaves
// the address to others, as it is drained, has priority 0, less than any other.
type Claim struct {
	// Together names the other address of a dual-stack mobile edge. Both
	// claims are published in the same heartbeat with identical election data.
	Together string `json:"together,omitempty"`
	Address  string `json:"address"` // the address alone
	// Priority is as configured, from 1 to 255. It is lower for a node that is
	// behind (Rank).
	Priority int `json:"priority"`
	// Behind says of a node that stands by for an address with phones and calls that
	// go with it how far its copies are behind what the holder has: LacksFew,
	// LacksMany or not at all. The holder says LacksMany while it has phones that it
	// has not told the others of. A node of an earlier version says nothing of it.
	Behind  int  `json:"behind,omitempty"`
	Preempt bool `json:"preempt,omitempty"`
	Held    bool `json:"held,omitempty"`
	// Waiting says that the node cannot take the address now: it has just
	// started, or does not hear a majority of the cluster. Nobody stands back
	// for it, or gives way to it.
	Waiting bool `json:"waiting,omitempty"`
	// Permit describes local eligibility only. No permission travels
	// in a claim. An empty value identifies the original election.
	Permit string `json:"permit,omitempty"`
	// Gave is when the node last gave the address up because another one has it,
	// by its own clock. It may be the last that the network has heard of, also
	// when the two had it for less than a millisecond and the other never knew.
	// The holder announces the address again when it sees this change.
	Gave int64 `json:"gave,omitempty"`
	// Restart is a turn identifier for an opt-in coordinated mobile
	// restart. It is neither a grant nor a registration record.
	Restart string `json:"restart,omitempty"`
	// Since orders the times that nodes have held the address: the next holder
	// begins above every one it knows of, whatever its clock says. It is when
	// this node has taken it last (0: never, or it does not say).
	Since int64 `json:"since,omitempty"`
}

// How far a node can be behind (Claim.Behind).
const (
	LacksFew  = 1 // it lacks some that its kernel has refused
	LacksMany = 2 // it has just started, or has not heard the holder for a while
)

// lowered is what each step behind takes from a priority: more than there is between
// any two.
const lowered = 1000

// Rank is the priority that a node claims an address with when it is so far behind.
// It comes after every node that is not so far, whatever their priorities are, and
// their order stays the same among those that are behind alike. The claims have it
// in the priority, so that nodes of every version come to the same result: two that
// did not would both take the address, or neither of them.
func Rank(priority, behind int) int { return priority - behind*lowered }

// LastRank is that of a node which leaves the address even to those that are behind.
const LastRank = -(LacksMany + 1) * lowered

// NodeClaim is another node's claim and whether that node is alive.
type NodeClaim struct {
	Node  string
	Alive bool
	Claim
}

// Outranks orders candidates: priority, then name.
func Outranks(aNode string, a Claim, bNode string, b Claim) bool {
	if a.Priority != b.Priority {
		return a.Priority > b.Priority
	}
	return aNode < bNode
}

// Decide says whether this node should hold an address now. mine.Held says
// whether it holds it; others are the other nodes' claims on the same
// address; total and alive count the cluster's nodes (this one included)
// for the majority rule, applied when quorum is set.
func Decide(self string, mine Claim, others []NodeClaim, total, alive int, quorum bool) bool {
	if quorum && alive*2 <= total {
		return false // cut off from most of the cluster: let go
	}
	var live []NodeClaim
	for _, o := range others {
		if o.Alive && o.Node != self {
			live = append(live, o)
		}
	}
	// A better candidate that preempts, or another holder that has taken the
	// address after this node: give way. There are two holders when a split
	// heals, or a machine goes on that was suspended and does not know it. The
	// later one has the calls that began since, and the network sends to it.
	// Where one does not say since when, the better one keeps it.
	for _, o := range live {
		if mine.Held && o.Held && mine.Since != 0 && o.Since != 0 && mine.Since != o.Since {
			if o.Since > mine.Since {
				return false
			}
			continue
		}
		if !Outranks(o.Node, o.Claim, self, mine) {
			continue
		}
		if o.Held || mine.Held && o.Preempt {
			return false
		}
	}
	if mine.Held {
		return true // the holder keeps it while alive
	}
	for _, o := range live {
		if o.Held {
			return false // held elsewhere (preempting waits for its release)
		}
	}
	// Nobody holds it: the best candidate takes it.
	for _, o := range live {
		if Outranks(o.Node, o.Claim, self, mine) {
			return false
		}
	}
	return true
}

var (
	floatMu  sync.RWMutex
	floating = map[netip.Addr]bool{}
)

// SetFloating records the floating addresses of this node (for binding
// sockets on them before the node holds them).
func SetFloating(addrs []netip.Addr) {
	floatMu.Lock()
	defer floatMu.Unlock()
	floating = map[netip.Addr]bool{}
	for _, a := range addrs {
		floating[a.Unmap()] = true
	}
}

// IsFloating reports whether an address is one of this node's floating
// addresses.
func IsFloating(a netip.Addr) bool {
	floatMu.RLock()
	defer floatMu.RUnlock()
	return floating[a.Unmap()]
}

// Floating lists the floating addresses, sorted.
func Floating() []netip.Addr {
	floatMu.RLock()
	defer floatMu.RUnlock()
	var out []netip.Addr
	for a := range floating {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

// BindControl is a net.ListenConfig control function that lets a socket
// bind a floating address the node does not hold yet (IP_FREEBIND). It
// leaves other sockets alone.
func BindControl(network, address string, c syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !IsFloating(ap.Addr()) {
		return nil
	}
	var serr error
	if err := c.Control(func(fd uintptr) { serr = freeBind(fd) }); err != nil {
		return err
	}
	return serr
}
