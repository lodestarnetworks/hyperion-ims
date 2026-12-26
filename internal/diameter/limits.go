package diameter

import (
	"net/netip"
	"sync"
)

const (
	// maxCapabilitiesSize bounds the first message on a connection, the
	// CER or CEA, which carries a few identities and application ids. A
	// peer has not been identified until it has been handled, so it may
	// not make the node set aside room for a large message.
	maxCapabilitiesSize = 64 << 10

	// maxPendingPerSource bounds the connections from one address that
	// have not finished the capabilities exchange, so that one host
	// cannot hold every place. A peer opens a connection at a time, and
	// its CER is handled as soon as it arrives; several Diameter nodes on
	// one host connecting at once stay well within it.
	maxPendingPerSource = 8
)

// inboundLimits counts the connections the listeners have accepted, so
// that connections that never identify themselves cannot exhaust memory
// or, for SCTP, threads (each association's reader blocks a thread).
type inboundLimits struct {
	mu      sync.Mutex
	total   int
	pending int // not yet through the capabilities exchange
	bySrc   map[netip.Addr]int
}

// take admits a connection from src, or says why not.
func (l *inboundLimits) take(src netip.Addr, maxTotal, maxPending int) (*inboundSlot, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.total >= maxTotal:
		return nil, "too many inbound connections"
	case l.pending >= maxPending:
		return nil, "too many connections awaiting a capabilities exchange"
	case l.bySrc[src] >= maxPendingPerSource:
		return nil, "too many connections from this address awaiting a capabilities exchange"
	}
	if l.bySrc == nil {
		l.bySrc = map[netip.Addr]int{}
	}
	l.total++
	l.pending++
	l.bySrc[src]++
	return &inboundSlot{l: l, src: src}, ""
}

// inboundSlot is one accepted connection's share of the limits.
type inboundSlot struct {
	l        *inboundLimits
	src      netip.Addr
	exchange sync.Once
	end      sync.Once
}

// exchanged gives up the connection's place among those awaiting a
// capabilities exchange: its CER has been handled, or it has closed.
func (s *inboundSlot) exchanged() {
	if s == nil {
		return
	}
	s.exchange.Do(func() {
		s.l.mu.Lock()
		s.l.pending--
		if s.l.bySrc[s.src]--; s.l.bySrc[s.src] <= 0 {
			delete(s.l.bySrc, s.src)
		}
		s.l.mu.Unlock()
	})
}

// release gives up the connection's share when it has ended.
func (s *inboundSlot) release() {
	if s == nil {
		return
	}
	s.exchanged()
	s.end.Do(func() {
		s.l.mu.Lock()
		s.l.total--
		s.l.mu.Unlock()
	})
}
