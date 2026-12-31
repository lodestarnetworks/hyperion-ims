package cluster

import (
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"
)

// A heartbeat can expire an authenticated link as soon as addLink publishes
// it. Hold the arrival callback open while the expiry runs, so savePeers
// cannot accidentally serialize the two through a second lock acquisition.
func TestMemberArrivalSnapshot(t *testing.T) {
	c := &Cluster{opt: Options{Dir: t.TempDir(), DeadAfter: time.Second}, log: slog.New(slog.DiscardHandler),
		members: map[string]*Member{}, links: map[string]*link{}}
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	l := &link{c: c, name: "peer", nc: near, quit: make(chan struct{})}
	release := make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	events := make(chan string, 2)
	c.OnMember = func(m Member, prev string) {
		if prev == "" {
			<-release
		}
		events <- prev + "->" + m.State
	}
	accepted := make(chan bool, 1)
	go func() {
		ok := c.addLink(l, &Member{Name: l.name}, time.Now())
		if ok {
			c.applying.Done()
		} // no applier in this test
		accepted <- ok
	}()
	eventually(t, "link publication", func() bool { return c.Alive(l.name) })
	c.checkDead(time.Now().Add(2*time.Second), time.Now())
	resume()
	if !<-accepted || c.Alive(l.name) {
		t.Fatal("link was not added and expired")
	}
	if len(events) != 2 {
		t.Fatalf("received %d membership events", len(events))
	}
	if first, second := <-events, <-events; first != "alive->dead" || second != "->alive" {
		t.Fatalf("wrong state snapshots %q, %q", first, second)
	}
}
