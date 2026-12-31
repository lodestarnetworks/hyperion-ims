//go:build linux

package app

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

const (
	routedLink = "site0"         // the interface of a site's address, which leads nowhere
	routedVIP  = "198.51.100.10" // on no segment that the nodes or phones are on
)

// lossRoutes plays the routing software of the sites, and the network between
// them: the address is reachable by way of the node whose interface has it. A
// real one, BIRD or FRR, announces the interface's addresses to its routers.
type lossRoutes struct {
	mu    sync.Mutex
	sites []*lossSite
	moves int
}

type lossSite struct {
	n       *lossNode
	h       *netlink.Handle
	has     bool
	retired bool // protected by lossRoutes.mu, before closing its handle
	stop    chan struct{}
	done    chan struct{}
}

// follow starts it for nodes that are wired. The node's own ends with the node.
func (r *lossRoutes) follow(t *testing.T, nodes ...*lossNode) {
	t.Helper()
	for _, n := range nodes {
		ns, err := netns.GetFromPid(n.cmd.Process.Pid)
		lossCheck(t, err)
		h, err := netlink.NewHandleAt(ns)
		lossCheck(t, err)
		ns.Close()
		s := &lossSite{n: n, h: h, stop: make(chan struct{}), done: make(chan struct{})}
		r.mu.Lock()
		r.sites = append(r.sites, s)
		// A restarted site needs the current route, even when the
		// successor has no reason to announce it again.
		for _, owner := range r.sites {
			if owner.has && !owner.retired {
				owner.routeTo(s)
			}
		}
		r.mu.Unlock()
		// The handle would keep the interfaces of a node that is killed.
		end := sync.OnceFunc(func() { close(s.stop); <-s.done; h.Close() })
		n.dying = end
		t.Cleanup(end)
		go r.watch(s)
	}
}

func (r *lossRoutes) watch(s *lossSite) {
	defer close(s.done)
	// Each fresh namespace has one fixed dummy interface. Refresh
	// addresses every round, and look up the interface again on error.
	var link netlink.Link
	const interval = 2 * time.Millisecond
	poll := time.NewTimer(interval)
	defer poll.Stop()
	for ; ; poll.Reset(interval) {
		select {
		case <-s.stop:
			r.mu.Lock()
			s.has, s.retired = false, true
			r.mu.Unlock()
			return
		case <-poll.C:
		}
		if link == nil {
			var err error
			link, err = s.h.LinkByName(routedLink)
			if err != nil {
				link = nil
				continue
			}
		}
		addrs, err := s.h.AddrList(link, netlink.FAMILY_V4)
		if err != nil {
			link = nil
			continue
		}
		r.set(s, len(addrs) > 0)
	}
}

// set takes up what a site announces or withdraws. The last one to announce the
// address has the packets.
func (r *lossRoutes) set(s *lossSite, has bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s.has == has {
		return
	}
	if s.has = has; !has {
		return
	}
	r.moves++
	if link, err := netlink.LinkByName("hxlab"); err == nil {
		_ = netlink.RouteReplace(s.via(link))
	}
	for _, o := range r.sites {
		if o != s && !o.retired {
			s.routeTo(o)
		}
	}
}

func (s *lossSite) via(link netlink.Link) *netlink.Route {
	return &netlink.Route{LinkIndex: link.Attrs().Index, Gw: net.ParseIP(s.n.IP), Dst: &net.IPNet{IP: net.ParseIP(routedVIP).To4(), Mask: net.CIDRMask(32, 32)}}
}

// routeTo gives a live peer the route learned from s. Called under r.mu.
func (s *lossSite) routeTo(peer *lossSite) {
	if link, err := peer.h.LinkByName(peer.n.Name); err == nil {
		_ = peer.h.RouteReplace(s.via(link))
	}
}

// TestSiteLossRouted uses the isolated runner documented on
// TestSiteLossProtectedMedia. Three sites with a node each stand by for one
// address, and have no segment in common that it is on: routes lead to it. Two
// phones talk through the first site, and it is gone. The audio goes on through
// the next one, on the same address and ports, and phones register and call
// there.
func TestSiteLossRouted(t *testing.T) {
	requireLossNamespace(t)
	g := newLossGround(t)
	site := func(name string, priority int) *lossNode {
		return g.add(t, "site-"+name, priority, groundRole{Kind: "full", Site: name, Float: routedVIP, Routed: true, Phones: true})
	}
	sites := []*lossNode{site("a", 200), site("b", 100), site("c", 50)}
	var routes lossRoutes
	routes.follow(t, sites...)
	g.ready(t, sites[0])
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	alice, bob := g.phone(t, 1, routedVIP), g.phone(t, 2, routedVIP)
	lossCheck(t, alice.Register(ctx, 600))
	lossCheck(t, bob.Register(ctx, 600))
	id := alice.call(t, ctx, bob).CallID
	eventuallyApp(t, "the call's media at the other sites", func() bool { return sites[1].look(t).Copies > 0 && sites[2].look(t).Copies > 0 })
	now, see := groundLose(t, "killed", sites[0], sites[1], &alice.lossEnd, &bob.lossEnd, lossFindings{
		{"the audio goes on, on the same ports", "true", "true", ""},
		{"the site with the address", "true", "true", ""},
		{"the hang-up of the call", "200 OK", "200 OK", ""},
		{"its other phone hears of it", "true", "true", ""},
		{"copies of its media at the third site", "0", "0", ""},
		{"a new call through it", "200 OK", "200 OK", ""},
		{"the hang-up", "200 OK", "200 OK", ""},
		{"the other phone hears of it", "true", "true", ""},
	})
	see("the site with the address", func() any { return now.look(t).Holds })
	bye, told := groundHangUp(t, ctx, id, alice, &bob.lossEnd)
	see("the hang-up of the call", bye)
	see("its other phone hears of it", told)
	see("copies of its media at the third site", func() any { return sites[2].look(t).Copies })
	for _, p := range []*lossMobile{alice, bob} {
		lossCheck(t, p.Register(ctx, 600))
	}
	d, res, _ := alice.Call(ctx, "tel:+"+bob.number)
	see("a new call through it", statusOf(res))
	if d != nil {
		bye, told := groundHangUp(t, ctx, d.CallID, alice, &bob.lossEnd)
		see("the hang-up", bye)
		see("the other phone hears of it", told)
	}
	routes.mu.Lock()
	defer routes.mu.Unlock()
	if routes.moves != 2 {
		t.Errorf("the address was announced %d times, want once by each of two sites", routes.moves)
	}
}
