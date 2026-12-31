//go:build linux

package app

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// Available only when the separate laboratory socket provider is linked.
// The standby's namespace holds the media address throughout. Each process
// gets its own Go socket, referring to the same kernel queue. Only one reads.
type drillSocketProvider interface {
	LabSockets(func(netip.AddrPort) (*net.UDPConn, bool, error), func(*net.UDPConn))
}

type drillQueue struct {
	path     string
	listener *net.UnixListener    // primary receives references from the backup
	pending  map[int]*net.UDPConn // owned by the one command loop
	released bool
	wake     chan struct{}
	events   *drillEvents
	waiters  sync.Map // *net.UDPConn -> retirement channel
	groups   map[string]drillGroup
}

type drillGroup struct {
	sockets [8]*net.UDPConn
	readers [8]int32
	done    chan struct{}
}

func newDrillQueue(t *testing.T, s lossSpec, r *media.Relay) *drillQueue {
	provider, ok := any(r).(drillSocketProvider)
	if !ok {
		t.Fatal("queued sockets require -tags hyperion_relay_lab")
	}
	q := &drillQueue{path: s.Role.SocketPath, pending: make(map[int]*net.UDPConn), wake: make(chan struct{}), groups: make(map[string]drillGroup)}
	if s.Name == "relay0" {
		ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: q.path, Net: "unixpacket"})
		lossCheck(t, err)
		t.Cleanup(func() { ln.Close() })
		q.listener = ln
	} else if os.Getenv("HYPERION_SPLIT_EVENTS") == "1" {
		q.events = newDrillEvents(t)
	}
	provider.LabSockets(q.take, q.wait)
	return q
}

func (q *drillQueue) take(at netip.AddrPort) (*net.UDPConn, bool, error) {
	if q.released {
		return nil, false, nil
	}
	p := int(at.Port())
	c, ok := q.pending[p]
	if !ok || c.LocalAddr().(*net.UDPAddr).AddrPort() != at {
		return nil, true, errors.New("missing or mismatched queued socket")
	}
	delete(q.pending, p)
	return c, true, nil
}

func (q *drillQueue) wait(c *net.UDPConn) {
	if v, ok := q.waiters.Load(c); ok {
		if q.events != nil {
			<-v.(chan struct{})
			return
		}
		select {
		case <-q.wake:
		case <-v.(chan struct{}):
		}
	}
}

func (q *drillQueue) release(t *testing.T) {
	t.Helper()
	if q == nil || q.listener != nil || q.released {
		t.Fatal("unexpected reader activation")
	}
	q.released = true
	if q.events != nil {
		q.events.start(t)
	} else {
		close(q.wake)
	}
}

func (q *drillQueue) clear() {
	for p, c := range q.pending {
		_ = c.Close()
		delete(q.pending, p)
	}
}

// The eight ports and the originating leg generation travel in the
// validated control records. The descriptor channel carries no SIP or RTP.
func (q *drillQueue) prepare(pair drillPair) error {
	if q.released {
		return nil
	}
	var ports [8]int
	for i, s := range pair {
		for j, p := range s.Streams[0].Ports {
			ports[4*i+2*j], ports[4*i+2*j+1] = p, p+1
		}
	}
	id := pair[0].Incarnation
	if q.listener != nil {
		if err := q.listener.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			return err
		}
		c, err := q.listener.AcceptUnix()
		if err != nil {
			return err
		}
		defer c.Close()
		sockets, err := recvDrillSockets(c, id, ports)
		if err != nil {
			return err
		}
		for i, port := range ports {
			q.pending[port] = sockets[i]
		}
		return nil
	}
	var sockets [8]*net.UDPConn
	for i, p := range ports {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(drillMediaIP), Port: p})
		if err != nil {
			return err
		}
		q.pending[p], sockets[i] = u, u
		if p%2 == 0 {
			if err := u.SetReadBuffer(1 << 20); err != nil {
				return err
			}
		}
	}
	c, err := net.DialTimeout("unixpacket", q.path, time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := sendDrillSockets(c.(*net.UnixConn), id, sockets); err != nil {
		return err
	}
	g := drillGroup{sockets: sockets, done: make(chan struct{})}
	for i, u := range sockets {
		gate := g.done
		if q.events != nil {
			reader, ready, err := q.events.add(u)
			if err != nil {
				// The failed installation path closes the sockets and retires
				// every gate we already registered.
				q.groups[id] = g
				return err
			}
			g.readers[i], gate = reader, ready
		}
		q.waiters.Store(u, gate)
	}
	q.groups[id] = g
	return nil
}

func (q *drillQueue) retire(id string) {
	if g, ok := q.groups[id]; ok {
		delete(q.groups, id)
		close(g.done)
		for i, c := range g.sockets {
			if q.events != nil {
				q.events.signal(g.readers[i], false)
			}
			q.waiters.Delete(c)
		}
	}
}
