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
package failover

import (
	"errors"
	"net/netip"
	"sort"
	"sync"
	"syscall"
)

// ErrNotAnnounced is wrapped in the error of Acquire when the interface
// has the address but the network was not told: the node holds it, and
// the network learns of it only from a later announcement.
var ErrNotAnnounced = errors.New("failover: address not announced")

// Address is a floating address as configured on one node.
type Address struct {
	Prefix    netip.Prefix // the address and its prefix length on the interface
	Interface string
	Priority  int  // the higher, the preferred holder
	Preempt   bool // take the address from a lower-priority holder that is alive
}

// Claim is a node's claim on a floating address, as gossiped.
type Claim struct {
	Address  string `json:"address"` // the address alone
	Priority int    `json:"priority"`
	Preempt  bool   `json:"preempt,omitempty"`
	Held     bool   `json:"held,omitempty"`
}

// NodeClaim is another node's claim and whether that node is alive.
type NodeClaim struct {
	Node  string
	Alive bool
	Claim
}

// outranks orders candidates: priority, then name.
func outranks(aNode string, a Claim, bNode string, b Claim) bool {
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
	// A better candidate that preempts, or another holder that outranks
	// this node (two holders after a split heals): give way.
	for _, o := range live {
		if !outranks(o.Node, o.Claim, self, mine) {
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
		if outranks(o.Node, o.Claim, self, mine) {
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
