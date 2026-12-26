package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// tasLegsCarrier is a carrier trunk peer on 127.0.0.2. It answers every
// INVITE, a re-INVITE too, 200 with SDP and every other request 200, and
// keeps each request it gets. With rewrite set, its 2xx to a new call has
// the last Record-Route entry replaced by one for tasOwnOutside: the
// S-CSCF's entry nearest the caller, where the caller's route set begins
// (RFC 3261 §12.1.2). When the TAS made the call, its own requests in it
// would go there.
type tasLegsCarrier struct {
	tr      *ua.Transport
	got     *tasHVBox
	rewrite atomic.Bool
}

func newTASLegsCarrier(t *testing.T) *tasLegsCarrier {
	t.Helper()
	tr, err := ua.Listen("127.0.0.2:0")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2: %v", err)
	}
	t.Cleanup(tr.Close)
	c := &tasLegsCarrier{tr: tr, got: newTASHVBox()}
	tr.SetHandler(func(m *sip.Message) {
		if m.StatusCode != 0 {
			return
		}
		c.got.put(m)
		switch m.Method {
		case sip.MethodAck:
		case sip.MethodInvite:
			resp := sip.NewResponse(m, 200, "OK", "carrier")
			rr := m.Values(sip.HdrRecordRoute)
			for i, v := range rr {
				if i == len(rr)-1 && m.ToTag() == "" && c.rewrite.Load() {
					v = "<sip:" + tasOwnOutside + ";lr>"
				}
				resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: v})
			}
			resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrContact, Value: "<sip:carrier@" + tr.Local().String() + ">"})
			resp.SetBody("application/sdp", pcmaSDP(41500))
			_ = tr.Send(resp, m.Recv.Src)
		default:
			tr.Respond(m, 200, "OK", "")
		}
	})
	return c
}

// offer is the INVITE that offered the carrier a call to number (left
// with the requests it keeps).
func (c *tasLegsCarrier) offer(t *testing.T, number string) *sip.Message {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		c.got.mu.Lock()
		for _, m := range c.got.msgs {
			if m.Method == sip.MethodInvite && m.ToTag() == "" && strings.Contains(m.RequestURI, number) {
				c.got.mu.Unlock()
				return m
			}
		}
		c.got.mu.Unlock()
	}
	t.Fatalf("the carrier was not offered a call to %s", number)
	return nil
}

// hangup is the carrier's BYE in the call inv offered it, along the route
// set the INVITE gave (RFC 3261 §12.1.1), answered 200.
func (c *tasLegsCarrier) hangup(ctx context.Context, t *testing.T, inv *sip.Message) {
	t.Helper()
	rr := inv.Values(sip.HdrRecordRoute)
	contact, err := sip.ParseAddr(inv.Get(sip.HdrContact))
	if err != nil || len(rr) == 0 {
		t.Fatalf("the carrier's INVITE: Contact %q (%v), Record-Route %q", inv.Get(sip.HdrContact), err, rr)
	}
	bye := proxy.NewRequest(sip.MethodBye, contact.URI.String(), inv.Get(sip.HdrTo)+";tag=carrier", inv.Get(sip.HdrFrom), inv.CallID(), 1)
	for _, r := range rr {
		bye.Add(sip.HdrRoute, r)
	}
	first, err := sip.ParseAddr(rr[0])
	if err != nil {
		t.Fatal(err)
	}
	ip, _ := first.URI.IP()
	res, err := c.tr.Do(ctx, bye, netip.AddrPortFrom(ip.Unmap(), uint16(first.URI.PortOrDefault())), nil)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("the carrier's BYE: %v %s", err, statusOf(res))
	}
}

// tasLegsRated is the rating id of a call to number, once the rating
// program was asked about it.
func tasLegsRated(t *testing.T, ratingLog, number string) string {
	t.Helper()
	var id string
	eventuallyApp(t, "the rating program asked about "+number, func() bool {
		b, _ := os.ReadFile(ratingLog)
		for _, line := range strings.Split(string(b), "\n") {
			if f := strings.Fields(line); len(f) == 4 && f[0] == "authorize" && f[2] == number {
				id = f[3]
			}
		}
		return id != ""
	})
	return id
}

// tasLegsReleased waits for a call's end to be settled with the rating
// program, and the TAS's media and calls to be released.
func tasLegsReleased(t *testing.T, a *App, ratingLog, id string) {
	t.Helper()
	eventuallyApp(t, "the call settled with the rating program", func() bool {
		b, _ := os.ReadFile(ratingLog)
		return strings.Contains(string(b), "complete "+id+" ")
	})
	eventuallyApp(t, "media and calls released", func() bool { return a.T.Media().Active() == 0 && a.T.Status().Calls == 0 })
}

// TestTASOwnLegs (R10-TAS-OWN-LEGS): the ACK, BYE and re-INVITE of a call
// the TAS makes itself go only into the IMS core, as those of the calls it
// proxies do: the S-CSCF record-routes the call, so its route set begins
// in the core. With an honest carrier, the call to a transfer's target, a
// conference's dial-out and an application's call out are acknowledged
// through the S-CSCF and end cleanly, by the carrier's BYE or the TAS's,
// with the call settled and media and records released. A carrier that
// rewrites the S-CSCF's Record-Route entry in its 2xx to such a call gets
// nothing at the address it wrote, ACK or BYE, and each refusal is
// counted; the TAS's own side of the call still ends, its media and
// records released.
func TestTASOwnLegs(t *testing.T) {
	dir := t.TempDir()
	ratingLog, script := filepath.Join(dir, "rating.log"), filepath.Join(dir, "rating")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"$@\" >> "+ratingLog+"\ncase \"$1\" in\n"+
		"  authorize) printf 'ALLOW\\topen\\t0\\n' ;;\n  complete) echo OK ;;\nesac\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var dialTo atomic.Value
	dialTo.Store("")
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev tas.HookEvent
		_ = json.NewDecoder(r.Body).Decode(&ev)
		if ev.Event == "call" {
			fmt.Fprintf(w, `[{"dial":{"to":"+%s","timeout":10}}]`, dialTo.Load())
			return
		}
		fmt.Fprint(w, `[]`)
	}))
	defer hook.Close()
	carrier := newTASLegsCarrier(t)
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.Trace.Enabled = true
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp",
			DialFormat: "e164", CLIFormat: "e164", InboundIPs: []string{"127.0.0.2/32"}}}
		cfg.Routing.Rules = []config.Rule{{ID: "pstn", Name: "PSTN", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"},
			Action: "route", Trunks: []string{"carrier"}}}
		cfg.TAS.Rating = config.Rating{Command: []string{script}, For: "all"}
		cfg.TAS.Numbers = []config.ServiceNumber{{Number: "160", App: "webhook", URL: hook.URL}}
	})
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	atBob := tasHVAnswer(bob)
	fromAlice, fromBob := tasHVWatch(alice), tasHVWatch(bob)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()

	// transfer has Alice call Bob and transfer him to number off the
	// network; it returns their call, and the call to the target as the
	// carrier got it, once the transfer worked and Alice was released.
	transfer := func(t *testing.T, number string) (*ua.Dialog, *sip.Message) {
		t.Helper()
		d, res, err := alice.Call(ctx, "tel:+"+bobPhone)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("call to Bob: %v %+v", err, res)
		}
		atBob.take(t, d.CallID, "Bob's INVITE")
		res, err = alice.Send(ctx, d, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<tel:+" + number + ">"})
		if err != nil || res.StatusCode != 202 {
			t.Fatalf("REFER: %v %s", err, statusOf(res))
		}
		inv := carrier.offer(t, number)
		if got := tasHVResult(t, fromAlice.notes, d.CallID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome: %q", got)
		}
		fromBob.reinvites.take(t, d.CallID, "the re-INVITE moving Bob")
		fromAlice.byes.take(t, d.CallID, "BYE releasing Alice")
		return d, inv
	}
	// callOut has Alice call the application that dials number off the
	// network; it returns her call, and the call out as the carrier got it.
	callOut := func(t *testing.T, number string) (*ua.Dialog, *sip.Message) {
		t.Helper()
		dialTo.Store(number)
		d, res, err := alice.Call(ctx, "sip:160@"+testDomain+";user=phone")
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("call to the application: %v %+v", err, res)
		}
		return d, carrier.offer(t, number)
	}

	t.Run("transfer target", func(t *testing.T) {
		d, inv := transfer(t, "442079460021")
		carrier.got.takeMethod(t, inv.CallID(), sip.MethodAck, "the TAS's ACK of the call to the target")
		id := tasLegsRated(t, ratingLog, "442079460021")
		// The target hangs up: the TAS ends Bob's side.
		carrier.hangup(ctx, t, inv)
		fromBob.byes.take(t, d.CallID, "BYE to Bob after the target hung up")
		tasLegsReleased(t, a, ratingLog, id)
	})

	t.Run("conference dial-out", func(t *testing.T) {
		conf, res, err := alice.Call(ctx, "sip:mmtel@conf-factory."+testDomain)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("conference factory: %v %+v", err, res)
		}
		if res, err := alice.Send(ctx, conf, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<tel:+442079460022>"}); err != nil || res.StatusCode != 202 {
			t.Fatalf("REFER to the focus: %v %s", err, statusOf(res))
		}
		inv := carrier.offer(t, "442079460022")
		carrier.got.takeMethod(t, inv.CallID(), sip.MethodAck, "the TAS's ACK of the dial-out")
		if got := tasHVResult(t, fromAlice.notes, conf.CallID); got != "SIP/2.0 200 OK" {
			t.Fatalf("dial-out outcome: %q", got)
		}
		id := tasLegsRated(t, ratingLog, "442079460022")
		// The creator leaves: the conference ends, and with it the dial-out.
		if res, err := alice.Hangup(ctx, conf); err != nil || res.StatusCode != 200 {
			t.Fatalf("leaving the conference: %v %s", err, statusOf(res))
		}
		carrier.got.takeMethod(t, inv.CallID(), sip.MethodBye, "the TAS's BYE ending the dial-out")
		tasLegsReleased(t, a, ratingLog, id)
	})

	t.Run("application call out", func(t *testing.T) {
		d, inv := callOut(t, "442079460023")
		carrier.got.takeMethod(t, inv.CallID(), sip.MethodAck, "the TAS's ACK of the call out")
		id := tasLegsRated(t, ratingLog, "442079460023")
		if res, err := alice.Hangup(ctx, d); err != nil || res.StatusCode != 200 {
			t.Fatalf("Alice's BYE: %v %s", err, statusOf(res))
		}
		carrier.got.takeMethod(t, inv.CallID(), sip.MethodBye, "the TAS's BYE ending the call out")
		tasLegsReleased(t, a, ratingLog, id)
	})

	// Last, as the TAS's own requests in these calls reach neither the
	// S-CSCF nor the carrier: the call out stays up there.
	carrier.rewrite.Store(true)
	refused := tasOwnRefused(a)
	var rewritten []string
	t.Run("route rewritten, transfer target", func(t *testing.T) {
		d, inv := transfer(t, "442079460031")
		rewritten = append(rewritten, inv.CallID())
		eventuallyApp(t, "the ACK's refusal counted", func() bool { return tasOwnRefused(a) == refused+1 })
		id := tasLegsRated(t, ratingLog, "442079460031")
		carrier.hangup(ctx, t, inv)
		fromBob.byes.take(t, d.CallID, "BYE to Bob after the target hung up")
		tasLegsReleased(t, a, ratingLog, id)
	})

	t.Run("route rewritten, application call out", func(t *testing.T) {
		d, inv := callOut(t, "442079460032")
		rewritten = append(rewritten, inv.CallID())
		eventuallyApp(t, "the ACK's refusal counted", func() bool { return tasOwnRefused(a) == refused+2 })
		if res, err := alice.Hangup(ctx, d); err != nil || res.StatusCode != 200 {
			t.Fatalf("Alice's BYE: %v %s", err, statusOf(res))
		}
		eventuallyApp(t, "the BYE's refusal counted", func() bool { return tasOwnRefused(a) == refused+3 })
		// The TAS's own side of the call ends whether or not its BYE can
		// go. The call stays up at the carrier, and its rating open, until
		// the carrier, which never had the ACK, ends it (RFC 3261
		// §13.3.1.4).
		eventuallyApp(t, "the TAS's media and calls released", func() bool { return a.T.Media().Active() == 0 && a.T.Status().Calls == 0 })
	})

	time.Sleep(500 * time.Millisecond)
	if sent := tasOwnSentOutside(a); len(sent) > 0 {
		t.Fatalf("sent to the address the carrier's Record-Route gave: %q", sent)
	}
	if n := tasOwnRefused(a) - refused; n != 3 {
		t.Errorf("own requests refused: %v, want 3 (two ACKs and a BYE)", n)
	}
	for _, callID := range rewritten {
		if carrier.got.has(callID, sip.MethodAck) {
			t.Fatalf("an ACK reached the carrier through the route it rewrote (%s)", callID)
		}
	}
}
