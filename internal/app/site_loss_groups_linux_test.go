//go:build linux

package app

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// groupFindings is the table of TestSiteLossCarrierGroup. The core that serves the
// call has a leg of it, and one for each number that it rings. The core at the
// trunk's address has one for each number too.
var groupFindings = lossFindings{
	{"the audio goes on, on the same ports", "true", "true", ""},
	{"the phone's hold", "200 OK", "200 OK", ""},
	{"the phone's BYE", "200 OK", "200 OK", ""},
	{"the carrier hears of it", "true", "true", ""},
	{"requests that the carrier refused", "[]", "[]", ""},
	{"legs of the ended call at the cores", "0", "0", ""},
	{"the serving core's records of the call and of the number that answered", "2", "2", ""},
	{"the records of its way out", "1", "1", ""},
	{"answered serving legs in the cluster's records", "0", "0", ""},
	{"media sessions of the ended call at the core", "0", "0", ""},
}

// TestSiteLossCarrierGroup uses the isolated runner documented on
// TestSiteLossProtectedMedia. A phone calls a number that rings two others at a
// carrier, through a core that cannot send from the trunk's floating address. One
// of the two answers, and the other is given up. Then either of the two cores that
// have the call is killed. The call goes on in the legs of the number that
// answered, which another core finds by the ids on the call's route.
func TestSiteLossCarrierGroup(t *testing.T) {
	requireLossNamespace(t)
	for _, tc := range []struct {
		name, how string
		serving   bool
	}{{"nothing lost", "", false}, {"core at the trunk killed", "killed", false}, {"serving core killed", "killed", true}} {
		t.Run(tc.name, func(t *testing.T) {
			g := newLossGround(t)
			core := func(site string, priority int) *lossNode {
				return g.add(t, "core-"+site, priority, groundRole{Kind: "core", Site: site, Float: groundTrunkVIP, Trunk: true, Calls: 2, Tight: true,
					Rings: []string{"+" + legsOne, "+" + legsTwo}})
			}
			edge := g.add(t, "edge", 0, groundRole{Kind: "edge", Site: "c"})
			holder, spare, serving := core("a", 200), core("b", 100), core("c", 50)
			cores := []*lossNode{holder, spare, serving}
			g.ready(t, holder)
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			alice, bob := g.phone(t, 1, edge.IP), g.phone(t, 2, edge.IP)
			for _, p := range []*lossMobile{alice, bob} {
				lossCheck(t, p.Register(ctx, 600))
			}
			g.address(t, groundCarrier)
			far := newLossEnd(t, "carrier", groundCarrier, 0xca)
			carrier := newNumberCarrier(t, groundCarrier+":5060")
			carrier.over = func(id string) { groundNote(far.byes, id) }
			carrier.sdp = func(dir string) []byte {
				return fmt.Appendf(nil, "v=0\r\no=- 1 1 IN IP4 %[1]s\r\ns=-\r\nc=IN IP4 %[1]s\r\nt=0 0\r\nm=audio %[2]d RTP/AVP 8\r\na=ptime:20\r\na=%[3]s\r\n", groundCarrier, portOf(far.sock), dir)
			}
			type answered struct {
				d   *ua.Dialog
				sdp []byte
			}
			got := make(chan answered, 1)
			go func() {
				d, res, err := alice.Call(ctx, "tel:+"+bobPhone)
				if err != nil {
					t.Errorf("the call: %v %s", err, statusOf(res))
					got <- answered{}
					return
				}
				got <- answered{d, res.Body}
			}()
			eventuallyApp(t, "both numbers ringing", func() bool { return carrier.look(legsOne).inv != nil && carrier.look(legsTwo).inv != nil })
			carrier.say(t, legsTwo, 200)
			x := <-got
			if x.d == nil {
				return
			}
			offer := carrier.look(legsTwo).inv
			alice.through(t, x.sdp, alice.Cfg.PCSCF.Addr())
			far.through(t, offer.Body, offer.Recv.Src.Addr())
			eventuallyApp(t, "the other number given up, and the legs of the call copied to every core", func() bool {
				for _, n := range cores {
					if n.look(t).Shared != 3 {
						return false
					}
				}
				return carrier.look(legsOne).said == 487 && carrier.look(legsTwo).acked && holder.look(t).answered("scscf", x.d.CallID) == 1 &&
					serving.look(t).answered("scscf", x.d.CallID) == 2 && holder.look(t).Relays == 1 && spare.look(t).Copies == 1
			})
			lost, next := holder, spare
			if tc.serving {
				lost, next = serving, nil
			}
			now, see := groundLose(t, tc.how, lost, next, &alice.lossEnd, &far, groupFindings)
			if tc.serving {
				now = holder
			}
			see("the phone's hold", statusOf(alice.hold(t, ctx, x.d)))
			bye, told := groundHangUp(t, ctx, x.d.CallID, alice, &far)
			see("the phone's BYE", bye)
			see("the carrier hears of it", told)
			see("requests that the carrier refused", carrier.look(legsTwo).refused)
			count := func(of func(st groundStatus) []calls.Call, want func(c calls.Call) bool) func() any {
				return func() any {
					n := 0
					for _, c := range cores {
						if c.killed {
							continue
						}
						for _, leg := range of(c.look(t)) {
							if leg.Function == "scscf" && leg.CallID == x.d.CallID && want(leg) {
								n++
							}
						}
					}
					return n
				}
			}
			live, recent := func(st groundStatus) []calls.Call { return st.Live }, func(st groundStatus) []calls.Call { return st.Recent }
			ended := func(leg string) func(calls.Call) bool {
				return func(c calls.Call) bool { return c.Leg == leg && c.State == "ended" }
			}
			see("legs of the ended call at the cores", count(live, func(calls.Call) bool { return true }))
			see("the serving core's records of the call and of the number that answered", count(recent, ended("orig")))
			see("the records of its way out", count(recent, ended("exit")))
			see("answered serving legs in the cluster's records", func() any { return now.look(t).Shared })
			see("media sessions of the ended call at the core", func() any { return now.look(t).Relays })
			if slices.ContainsFunc(now.look(t).Live, func(c calls.Call) bool { return c.Function == "scscf" }) {
				t.Errorf("left: %+v", now.look(t).Live)
			}
		})
	}
}
