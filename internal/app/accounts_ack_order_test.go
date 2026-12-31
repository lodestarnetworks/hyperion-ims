package app

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/trace"
)

// TestAckOfACallHungUpAtOnce: a desk phone hangs up in the moment that its call is
// answered, as one does that has given the call up when the answer comes. Its ACK and
// its BYE go right behind each other through the accounts function, the S-CSCF and the
// application server to the carrier, which gets the ACK first and with the number of
// its INVITE, however busy this host is. Without that it repeats its answer for half a
// minute.
func TestAckOfACallHungUpAtOnce(t *testing.T) {
	carrier := newNumberCarrier(t, "127.0.0.2:0")
	a, _ := startTAS(t, func(c *config.Config) {
		c.Trace.Enabled, c.Trace.Buffer = true, 20000
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: relayEdge})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: "lodestar"}
		c.TAS.Attach = "all"
		c.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp",
			Username: "u", Password: "p", InboundIPs: []string{"127.0.0.2/32"}}}
		c.Routing.Rules = []config.Rule{{ID: "uk", Name: "UK", Enabled: true, Priority: 100, Action: "route", Trunks: []string{"carrier"},
			Match: config.Match{Direction: "originating", Prefixes: []string{"44"}}}}
	})
	if err := a.A.Users.Put(accounts.User{Username: relayA, Number: relayA, HA1: accounts.HA1(relayA, "lodestar", deskPass), Enabled: true, PSTN: true}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	phone := (&relayRig{t: t, app: a, edge: netip.MustParseAddrPort(relayEdge)}).phone(ctx, relayA, "127.0.0.83")
	stop := make(chan struct{})
	defer close(stop)
	for range runtime.GOMAXPROCS(0) {
		go func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
			}
		}()
	}
	const rounds = 40
	never, late := 0, 0
	for i := range rounds {
		number := fmt.Sprintf("4420794600%02d", i)
		go carrier.say(t, number, 200)
		d, res, err := phone.Call(ctx, "tel:+"+number)
		if err != nil {
			t.Fatalf("the call: %v %s", err, statusOf(res))
		}
		if bye, err := phone.Hangup(ctx, d); err != nil || bye.StatusCode != 200 {
			t.Fatalf("the hang-up: %v %s", err, statusOf(bye))
		}
		var k numberCall // this end of the carrier may read them in another order
		for until := time.Now().Add(time.Second); time.Now().Before(until); time.Sleep(time.Millisecond) {
			if k = carrier.look(number); k.acked && k.ended {
				break
			}
		}
		switch {
		case !k.ended || len(k.refused) > 0:
			t.Errorf("call %d: ended %v, refused %q", i, k.ended, k.refused)
		case !k.acked:
			never++
		default:
			var sent []string
			for _, e := range slices.Backward(a.Trace.Recent(trace.Filter{CallID: d.CallID})) {
				if method, _, _ := strings.Cut(e.Text, " "); e.Out && e.Remote == carrier.tr.Local().String() && (method == sip.MethodAck || method == sip.MethodBye) {
					sent = append(sent, method)
				}
			}
			if len(sent) < 2 || sent[len(sent)-1] != sip.MethodBye {
				late++
			}
		}
	}
	if never > 0 || late > 0 {
		t.Errorf("of %d calls the carrier got the ACK of %d not at all, and of %d after the BYE", rounds, never, late)
	}

	// The network can turn the two round as well. The accounts function has let the
	// call go when the ACK comes, and passes it on all the same, without what it says
	// of the phone's audio. It takes nothing else in that call, nor from anybody else.
	number := "442079460099"
	go carrier.say(t, number, 200)
	d, _, err := phone.Call(ctx, "tel:+"+number)
	if err != nil {
		t.Fatal(err)
	}
	if bye, err := phone.Hangup(ctx, d); err != nil || bye.StatusCode != 200 {
		t.Fatalf("the hang-up: %v %s", err, statusOf(bye))
	}
	key := calls.Key("accounts", d.CallID, "o")
	eventuallyApp(t, "the call over", func() bool { _, live := a.Calls.Get(key); return !live })
	before := a.TM.Stats.Loopback.Load()
	again := inDialogTo(d, sip.MethodAck)
	again.Set(sip.HdrCSeq, fmt.Sprintf("%d ACK", d.CSeq-2))
	again.SetBody("application/sdp", pcmaSDP(41700))
	rg := &relayRig{t: t, app: a, edge: netip.MustParseAddrPort(relayEdge)}
	rg.ack(phone.T, again.Clone())
	eventuallyApp(t, "the ACK passed on", func() bool { return a.TM.Stats.Loopback.Load() > before })
	rg.ack(listenOn(t, "127.0.0.84"), again.Clone())
	if res := rg.ask(phone.T, inDialogTo(d, sip.MethodInfo)); res == nil || res.StatusCode != 481 {
		t.Errorf("an INFO in a call that is over: %s, want 481", statusOf(res))
	}
	rg.refused(map[string]int{`kind="ack",reason="sender"`: 1, `kind="request",reason="no_dialog"`: 1})
}

// TestLateAckKeepsTheCallerHidden: a caller withholds the number, and the desk phone is
// shown nobody. That stays so in the ACK, also when it comes after the hang-up.
func TestLateAckKeepsTheCallerHidden(t *testing.T) {
	rg := startRelayRig(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	phone, carrier := rg.phone(ctx, relayB, "127.0.0.97"), listenOn(t, "127.0.0.2")
	acks := make(chan *sip.Message, 4)
	phone.SetOnAck(func(m *sip.Message) { acks <- m })
	in := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:" + relayB + "@" + relayEdge}
	for _, h := range []sip.Header{{Name: sip.HdrMaxForwards, Value: "70"}, {Name: sip.HdrFrom, Value: "\"Carol\" <sip:441632960000@carrier.example>;tag=carrier"},
		{Name: sip.HdrTo, Value: "<sip:" + relayB + "@" + voiceDomain + ">"}, {Name: sip.HdrCallID, Value: "hidden@carrier.example"}, {Name: sip.HdrCSeq, Value: "1 INVITE"},
		{Name: sip.HdrPrivacy, Value: "id"}, {Name: sip.HdrContact, Value: "<sip:" + carrier.Local().String() + ">"}} {
		in.Add(h.Name, h.Value)
	}
	in.SetBody("application/sdp", pcmaSDP(41500))
	answer, err := carrier.Do(ctx, in, rg.edge, nil)
	if err != nil || answer.StatusCode != 200 {
		t.Fatalf("the call: %v %s", err, statusOf(answer))
	}
	key := calls.Key("accounts", in.CallID(), "t")
	for _, over := range []bool{false, true} {
		if over {
			if bye := rg.ask(carrier, accountsByeRequest(sip.MethodBye, in, answer, 2)); bye == nil || bye.StatusCode != 200 {
				t.Fatalf("the hang-up: %s", statusOf(bye))
			}
			eventuallyApp(t, "the call over", func() bool { _, live := rg.app.Calls.Get(key); return !live })
		}
		rg.ack(carrier, accountsByeRequest(sip.MethodAck, in, answer, 1))
		select {
		case m := <-acks:
			if from := m.Get(sip.HdrFrom); !strings.Contains(from, "anonymous") || strings.Contains(string(m.Bytes()), "441632960000") || strings.Contains(from, "Carol") {
				t.Errorf("the ACK names the caller to the phone (after the hang-up: %v):\n%s", over, m.Bytes())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no ACK at the phone (after the hang-up: %v)", over)
		}
	}
}
