package scscf

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// TestLegsOfEntries: a route entry says of which leg it is. That of a call's first
// leg looks as it always has, and leads to the keys it always has. That of another
// one carries the id that its key ends in.
func TestLegsOfEntries(t *testing.T) {
	const id = "0123456789abcdef"
	for entry, want := range map[string]struct{ legs, keys string }{
		";orig":                                 {"orig", "orig"},
		";trunk=carrier":                        {"trunk", "orig inbound term"},
		";trunk=carrier;exit":                   {"exit", "exit"},
		";vm":                                   {"vm", "term orig"},
		";term;ingress=carrier":                 {"inbound term", "inbound term"},
		";orig;sleg=" + id:                      {"orig-" + id, "orig-" + id},
		";trunk=carrier;sleg=" + id:             {"trunk-" + id, "orig-" + id + " inbound-" + id + " term-" + id},
		";trunk=a;sleg=" + id + ";exit":         {"exit-" + id, "exit-" + id},
		";vm;sleg=" + id:                        {"vm-" + id, "term-" + id + " orig-" + id},
		";term;sleg=" + id + ";ingress=carrier": {"inbound term-" + id, "inbound term-" + id},
		";term;ingress=carrier;ileg=" + id:      {"inbound-" + id + " term", "inbound-" + id + " term"},
		";orig;sleg=no-id":                      {"orig", "orig"}, // nobody's
		";orig;sleg=" + strings.ToUpper(id):     {"orig", "orig"},
	} {
		a, err := sip.ParseAddr("<sip:scscf.test:6060;lr" + entry + ">")
		if err != nil {
			t.Fatal(err)
		}
		legs := legsOf([]sip.Addr{a})
		var keys []string
		for _, leg := range legs {
			for _, k := range legKeys("a|call-1", leg) {
				name, ok := strings.CutPrefix(k, "scscf|a|call-1|")
				if keys = append(keys, name); !ok || legName(k) != legKind(name) {
					t.Errorf("%s: key %s, of kind %s", entry, k, legName(k))
				}
			}
		}
		if !slices.Equal(legs, strings.Fields(want.legs)) || !slices.Equal(keys, strings.Fields(want.keys)) {
			t.Errorf("%s: legs %q with keys %q, want %q and %q", entry, legs, keys, want.legs, want.keys)
		}
		if kind := legKind(legs[0]); outward(legs[0]) != (kind == "trunk" || kind == legExit) {
			t.Errorf("%s: outward is %v", entry, outward(legs[0]))
		}
	}
	for key, want := range map[string]string{"scscf|a-b|orig": "", "scscf|a-b|orig-" + id: ";sleg=" + id} {
		if got := legParam(key, legIDParam); got != want {
			t.Errorf("the entry of %s says %q, want %q", key, got, want)
		}
	}
}

// refusals is a function of a node that refuses every request and hands it over.
type refusals chan *proxy.Request

func (refusals) Name() string     { return "refusals" }
func (refusals) OnAck(*proxy.Ack) {}
func (f refusals) OnRequest(r *proxy.Request) {
	r.Reply(404, "", nil)
	f <- r
}

// TestRefusedPartsLeaveFirst: an application server has sent a call on, and another
// one has sent that on once more, to a number that nobody knows. This core goes on
// with its routing rules as soon as it hears so. The requests that came to nothing
// may not have got to the end of their parts by then. They give back what they have
// in the leg before the call goes on in it, and take nothing from it later.
func TestRefusedPartsLeaveFirst(t *testing.T) {
	o := &ocs{answer: func(ccr) (uint32, uint32, bool) { return d.ResultSuccess, 600, false }}
	s := creditSCSCF(t, o)
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	refused := make(refusals, 1)
	n := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), nil).NewNode(refused, proxy.NodeConfig{})
	l, err := tm.Listen(transport.ListenerConfig{Name: "s", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0"), Workers: 1}, n.Handler())
	if err != nil {
		t.Fatal(err)
	}
	n.SetListeners([]*transport.Listener{l})
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	key := calls.Key("scscf", "call-1", "orig")
	call := func(callee string) calls.Call {
		return calls.Call{Key: key, CallID: "call-1", Function: "scscf", Leg: "orig", Callee: callee, Data: map[string]any{}}
	}
	leg := call("bob")
	first := &legUse{key: key, owner: &leg}
	first.r = &proxy.Request{Ctx: t.Context(), Data: []*legUse{first}}
	leg.Data[dataUse] = first
	s.Calls.Start(&leg)
	part := func(from *legUse, callee string) *legUse {
		msg := fmt.Sprintf("INVITE sip:%s@test SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=%s\r\nFrom: <sip:a@test>;tag=a\r\nTo: <sip:bob@test>\r\n"+
			"Call-ID: call-1\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n", callee, server.LocalAddr(), sip.NewBranch())
		if _, err := server.WriteToUDPAddrPort([]byte(msg), l.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		r := <-refused
		u := s.joinLeg(r, from, call(callee))
		if u == nil {
			t.Fatalf("the call to %s has no part in the leg", callee)
		}
		r.Data = []*legUse{u}
		return u
	}
	one := part(first, "one")
	two := part(one, "two")
	s.chargeStart(&proxy.Request{In: two.r.In, Ctx: t.Context(), Data: two.r.Data}, key, "sip:a@test", "two") // its own has ended
	through := func(trunk string) *trunkLeg {
		tl := &trunkLeg{Trunk: trunk, CSeqOffset: 1}
		s.Calls.Update(key, func(c *calls.Call) { c.Trunk, c.Data["trunk"] = trunk, tl })
		return tl
	}
	through("carrier")

	s.goOn(first.r, key)
	next := through("another")
	for _, u := range []*legUse{two, one} {
		s.endLeg(u.r, key, 404, "Not Found", "network")
	}
	if c, _ := s.Calls.Snapshot(key); c.Trunk != "another" || s.Calls.Value(key, "trunk") != any(next) || s.Calls.Value(key, dataUse) != any(first) {
		t.Errorf("the call has gone on, and the requests that were refused before have taken its trunk with them: %q, %v", c.Trunk, s.Calls.Value(key, "trunk"))
	}
	if gone := s.Calls.Recent(10, ""); len(gone) != 1 || gone[0].Callee != "one" || gone[0].Code != 404 || gone[0].Trunk != "carrier" {
		t.Errorf("the records of the calls that were refused: %+v", gone)
	}
	waitCredit(t, "their credit given back", func() bool { return slices.Equal(o.seen(), []string{"I0 used 0", "T1 used 0"}) })
}
