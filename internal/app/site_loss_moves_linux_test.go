package app

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestSiteLossCarrierMoves uses the isolated runner documented on
// TestSiteLossProtectedMedia. Phones call the carrier all the time. The core at the
// trunk's address is drained, the next one is stopped as planned, and so is the one
// after that. Another core serves the callers. Nothing has failed, and no call is
// refused.
func TestSiteLossCarrierMoves(t *testing.T) {
	requireLossNamespace(t)
	for try := range 4 {
		says := false
		t.Run(fmt.Sprint(try), func(t *testing.T) { says = runCarrierMoves(t) })
		if says || t.Failed() {
			return
		}
	}
	t.Error("no trial said anything about the cores")
}

// runCarrierMoves returns false if a call was refused while the host held up a node:
// then the address may have moved for that, which is no plan.
func runCarrierMoves(t *testing.T) (says bool) {
	g := newLossGround(t)
	edge := g.add(t, "edge", 0, groundRole{Kind: "edge", Site: "c", Hurry: true})
	core := func(name string, priority int) *lossNode {
		site, _, _ := strings.Cut(strings.TrimPrefix(name, "core-"), "-")
		return g.add(t, name, priority, groundRole{Kind: "core", Site: site, Float: groundTrunkVIP, Trunk: true, Patience: 300 * time.Millisecond})
	}
	serving, first, second := core("core-c", 100), core("core-a", 250), core("core-b", 200)
	g.ready(t, first)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	g.openCarrier(t)
	var mu sync.Mutex
	var took []time.Duration
	var wrong []string
	quit := make(chan struct{})
	var phones sync.WaitGroup
	for i := range 3 {
		p := g.phone(t, i+1, edge.IP)
		lossCheck(t, p.Register(ctx, 600))
		for range 2 {
			phones.Go(func() {
				for {
					select {
					case <-quit:
						return
					case <-time.After(30 * time.Millisecond):
					}
					one, done := context.WithTimeout(ctx, 10*time.Second)
					came := time.Now()
					d, res, err := p.Call(one, "tel:+"+groundPSTN)
					answered := time.Since(came)
					said := ""
					if err != nil {
						said = fmt.Sprintf("a call at %s got %s after %v", came.Format("05.000"), statusOf(res), answered.Round(time.Millisecond))
					} else if bye, err := p.bye(one, d.CallID); statusOf(bye) != "200 OK" {
						said = fmt.Sprintf("a hang-up at %s got %s (%v)", came.Format("05.000"), statusOf(bye), err)
					}
					done()
					mu.Lock()
					took = append(took, answered)
					if said != "" {
						wrong = append(wrong, said)
					}
					mu.Unlock()
				}
			})
		}
	}
	var moves []string
	moved := func(what string, to *lossNode) {
		t.Helper()
		eventuallyApp(t, "the address at the next core", func() bool { return to.look(t).Holds })
		moves = append(moves, what+" by "+time.Now().Format("05.000"))
		time.Sleep(500 * time.Millisecond)
	}
	stop := func(n *lossNode) {
		n.killed = true
		n.stop()
	}
	time.Sleep(500 * time.Millisecond)
	first.tell(t, groundAsk{Drain: true})
	moved("the first was drained", second)
	third := core("core-d", 200)
	eventuallyApp(t, "another core linked", func() bool { return len(third.look(t).Alive) == 5 && len(serving.look(t).Alive) == 5 })
	time.Sleep(lossDeadAfter()) // then it takes the address
	stop(second)
	moved("the second was stopped", third)
	stop(third)
	moved("the third was stopped", serving)
	close(quit)
	phones.Wait()
	slices.Sort(took)
	t.Logf("%d calls, answered after %v (median) and %v (longest), %d went wrong; %s", len(took),
		took[len(took)/2].Round(time.Millisecond), took[len(took)-1].Round(time.Millisecond), len(wrong), strings.Join(moves, ", "))
	if len(wrong) == 0 {
		return true
	}
	for _, w := range wrong[:min(len(wrong), 12)] {
		t.Log(w)
	}
	if stoodStill(t, g.nodes[:3]...) {
		return false
	}
	t.Errorf("%d of %d calls went wrong", len(wrong), len(took))
	return true
}

// openCarrier is a carrier that takes any number of calls, each at once, and asks
// nobody for credentials.
func (g *lossGround) openCarrier(t *testing.T) {
	t.Helper()
	c := g.carrier(t)
	c.tr.SetHandler(func(m *sip.Message) {
		var r *sip.Message
		switch {
		case m.Method == sip.MethodAck:
			return
		case m.Method == sip.MethodInvite:
			r = c.accept(m, "sendrecv")
			for _, v := range m.GetAll(sip.HdrRecordRoute) {
				r.Add(sip.HdrRecordRoute, v)
			}
		default:
			r = sip.NewResponse(m, 200, "OK", "carrier")
		}
		_ = c.tr.Send(r, m.Recv.Src)
	})
}
