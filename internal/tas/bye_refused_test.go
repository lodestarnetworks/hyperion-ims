package tas

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestRefusedByeEndsBusy (V12A-1): a call the TAS makes is counted busy
// at the TAS's own entry in it (watchAnswer) until a BYE passes there
// (OnRequest). When the TAS's side of such a call ends, the call is
// over, whatever becomes of its BYE: the count of the call ends then,
// for every route the answer can give. One ownHop refuses as it leads
// outside the IMS core; one the egress guard refuses (no SIP server at
// the address, loopback or this node's own address on a live node); a
// tel: URI; a host that does not resolve; a BYE whose send fails; and a
// route set past the TAS's entry, which the BYE never passes. So does a
// BYE from the far end, which the TAS's dialog takes (uaRequest) through
// the TAS's entry or straight. Before, only ownHop's refusal ended the
// count, and the others left it until the six-hour sweep. A BYE that passes the entry later finds nothing
// to end, and counts nothing twice. The BYE of a dialog of a call the
// TAS proxies (sideDialog) ends no count: the call it belongs to may go
// on.
func TestRefusedByeEndsBusy(t *testing.T) {
	s := newPlacedSCSCF(t, false)
	as := placedTAS(t, s, nil, "", nil)
	refused := func(as *TAS) uint64 { return as.M.Sessions.With("tas", "dialog", "own_route_not_core").Value() }
	ended := func(t *testing.T, as *TAS, callID, route string) {
		t.Helper()
		as.busy.start(callID, placedParty)
		placedLeg(as, callID, route, true).hangup("")
		if n := as.busy.active(placedParty); n != 0 {
			t.Fatalf("counted busy %d times after the TAS hung up, want 0", n)
		}
	}

	t.Run("outside the core", func(t *testing.T) {
		before := refused(as)
		ended(t, as, "outside-1", "<sip:192.0.2.20;lr>")
		if n := refused(as) - before; n != 1 {
			t.Fatalf("%d refusals counted, want 1", n)
		}
	})
	for _, c := range []struct{ what, route string }{
		{"no SIP server: unspecified", "<sip:0.0.0.0:5060;lr>"},
		{"no SIP server: multicast", "<sip:224.0.0.1:5060;lr>"},
		{"no SIP server: link-local", "<sip:169.254.1.1:5060;lr>"},
		{"a tel URI", "<tel:" + crossedNumber + ";lr>"},
		{"a host that does not resolve", "<sip:callee.invalid:5060;lr>"},
		{"a send that fails", "<" + s.uri() + ";transport=tcp;lr>"},
	} {
		t.Run(c.what, func(t *testing.T) {
			callID := "gone-" + sip.NewTag() + "@ims.example.test"
			ended(t, as, callID, c.route)
			if n := len(s.requests(callID, sip.MethodBye, "")); n != 0 {
				t.Fatalf("%d BYEs reached the S-CSCF", n)
			}
		})
	}

	t.Run("past the entry, and through it later", func(t *testing.T) {
		var mu sync.Mutex
		var changes []bool
		as.ShareBusy(func(_, _ string, started bool) {
			mu.Lock()
			changes = append(changes, started)
			mu.Unlock()
		})
		defer as.ShareBusy(nil)
		callID := "past-" + sip.NewTag() + "@ims.example.test"
		ended(t, as, callID, "<"+s.uri()+";lr>")
		if n := len(s.requests(callID, sip.MethodBye, "b1")); n != 1 {
			t.Fatalf("%d BYEs reached the S-CSCF, want 1", n)
		}
		// The BYE as the TAS's entry in the call would get it, after the
		// call ended: nothing is left to end, and nothing is counted again.
		at := placedAt(as)
		res := s.do(t, at, sip.MethodBye, crossedCallee, "<tel:+"+placedParty+">;tag=a1", "<tel:"+crossedNumber+">;tag=b1", callID, 102,
			"<sip:"+at.String()+";lr;tas=o>", "<"+s.uri()+";lr>")
		if res.StatusCode != 200 {
			t.Fatalf("the BYE through the entry: %d", res.StatusCode)
		}
		if n := as.busy.active(placedParty); n != 0 {
			t.Fatalf("counted busy %d times, want 0", n)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(changes) != 2 || !changes[0] || changes[1] {
			t.Fatalf("the busy record changed %v, want started then ended once", changes)
		}
	})

	// The far end's BYE comes to the TAS's dialog (uaRequest) through
	// the TAS's entry in the call, its last Route, or with none left.
	for _, c := range []struct {
		what   string
		routes []string
	}{
		{"the far end's BYE through the entry", []string{"<sip:" + placedAt(as).String() + ";lr;tas=o>"}},
		{"the far end's BYE straight to the TAS", nil},
	} {
		t.Run(c.what, func(t *testing.T) {
			callID := "remote-" + sip.NewTag() + "@ims.example.test"
			as.busy.start(callID, placedParty)
			d := placedLeg(as, callID, "<"+s.uri()+";lr>", true)
			at := placedAt(as)
			if res := s.do(t, at, sip.MethodBye, "sip:"+d.id+"@"+at.String(), "<tel:"+crossedNumber+">;tag=b1", "<tel:+"+placedParty+">;tag=a1",
				callID, 5, c.routes...); res.StatusCode != 200 {
				t.Fatalf("the far end's BYE: %d", res.StatusCode)
			}
			if !d.done() {
				t.Fatal("the far end's BYE did not end the dialog")
			}
			if n := as.busy.active(placedParty); n != 0 {
				t.Fatalf("counted busy %d times after the far end hung up, want 0", n)
			}
		})
	}

	t.Run("a call the TAS proxies", func(t *testing.T) {
		before := refused(as)
		as.busy.start("proxied-1", placedParty)
		placedLeg(as, "proxied-1", "<sip:192.0.2.20;lr>", false).hangup("")
		if n := refused(as) - before; n != 1 {
			t.Fatalf("%d refusals counted, want 1", n)
		}
		if n := as.busy.active(placedParty); n != 1 {
			t.Fatalf("a proxied call counted busy %d times after its callee's BYE was refused, want 1", n)
		}
		as.busy.end("proxied-1")
	})

	// On a live node, one whose listener advertises an address that is
	// not loopback, the egress guard refuses loopback and the node's own
	// address at another port as well.
	t.Run("a live node", func(t *testing.T) {
		live := placedTAS(t, s, nil, "192.0.2.219", nil)
		for _, c := range []struct{ what, route string }{
			{"loopback", "<sip:127.0.0.1:5999;lr>"},
			{"its own address", "<sip:192.0.2.219:5999;lr>"},
		} {
			t.Run(c.what, func(t *testing.T) {
				ended(t, live, "live-"+sip.NewTag()+"@ims.example.test", c.route)
			})
		}
		placedReleased(t, live)
	})
	placedReleased(t, as)
}

// TestPlacedEndSettlesEntry (VF13A-3): besides its parties' busy count,
// the TAS's own entry in a call the TAS makes keeps the reservation of a
// rated call (an off-net call the served user makes, authorize) and the
// call's record, until a BYE passes there. They end as the TAS's side of
// the call does, as the count does, whatever becomes of its BYE: the
// reservation is settled for the time the call lasted, once, so a BYE
// that passes the entry later settles nothing again; the record goes.
// Before, a reservation with no time limit was never settled, one with a
// limit only when it ran out, at its full allowance, and the record
// stayed twelve hours. A reservation the entry has not answered yet is
// left to its INVITE's outcome there. A reservation and a record of
// another dialog with the call's Call-ID, as a party the call reaches can
// make with it, are left alone, and so are a call's the TAS proxies when
// a dialog of the TAS's in it ends.
func TestPlacedEndSettlesEntry(t *testing.T) {
	dir := t.TempDir()
	s := newPlacedSCSCF(t, false)
	as := placedTAS(t, s, nil, "", func(cfg *config.Config) {
		cfg.TAS.Rating.Command = []string{"/bin/sh", "-c", `case "$1" in authorize) printf 'ALLOW\tfixture\t0\n';; complete) echo "$2 $3" >> "$0/result";; esac`, dir}
	})
	at := placedAt(as)
	const caller, callee = "<tel:+" + placedParty + ">", "<tel:" + crossedNumber + ">"
	// entry holds a call at the TAS's entry in it as an off-net call the
	// served user makes, with no time limit, its INVITE's From tag from:
	// authorized and, with an answer's To tag to, answered there, its
	// record made and its parties counted busy.
	entry := func(t *testing.T, callID, from, to string) (*proxy.Request, *ratedCall) {
		t.Helper()
		m := &sip.Message{Method: sip.MethodInvite}
		m.Add(sip.HdrCallID, callID)
		m.Add(sip.HdrFrom, caller+";tag="+from)
		r := &proxy.Request{Ctx: context.Background(), In: m}
		if !as.authorizeCall(r, served{key: placedParty}, "442079460000") {
			t.Fatal("the call was not authorized")
		}
		v, _ := as.rating.m.Load(callID)
		rc := v.(*ratedCall)
		if to != "" {
			resp := &sip.Message{StatusCode: 200}
			resp.Add(sip.HdrTo, callee+";tag="+to)
			r.OnReply(nil, resp)
			r.OnDone(resp)
			pd := &proxy.Dialog{CallID: callID, Caller: proxy.DialogSide{To: caller + ";tag=" + from}, Callee: proxy.DialogSide{To: callee + ";tag=" + to}}
			as.proxied.put(callID+"|o", &proxiedCall{pd: pd, s: served{uri: "tel:+" + placedParty, key: placedParty, orig: true}, caller: true, since: time.Now()})
			as.busy.start(callID, placedParty)
		}
		return r, rc
	}
	// completion waits for the reservation's settlement by the rating
	// program, and returns the seconds it was settled for, once.
	completion := func(t *testing.T, rc *ratedCall) int {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			b, _ := os.ReadFile(filepath.Join(dir, "result"))
			var got []string
			for _, line := range strings.Split(string(b), "\n") {
				if id, v, ok := strings.Cut(line, " "); ok && id == rc.id {
					got = append(got, v)
				}
			}
			switch {
			case len(got) > 1:
				t.Fatalf("settled %d times, for %q s", len(got), got)
			case len(got) == 1:
				secs, err := strconv.Atoi(got[0])
				if err != nil {
					t.Fatal(err)
				}
				return secs
			case time.Now().After(deadline):
				t.Fatal("not settled")
			}
		}
	}
	// over checks the entry's records of the call are gone, its
	// reservation settled for the time the call lasted.
	over := func(t *testing.T, callID string, rc *ratedCall) {
		t.Helper()
		if _, held := as.rating.m.Load(callID); held || !rc.done.Load() {
			t.Fatal("the reservation was not settled as the TAS's side of the call ended")
		}
		if secs := completion(t, rc); secs < 1 || secs > 10 {
			t.Fatalf("settled for %d s, want the time the call lasted", secs)
		}
		if as.proxied.get(callID+"|o") != nil {
			t.Fatal("the call's record outlived the call")
		}
		if n := as.busy.active(placedParty); n != 0 {
			t.Fatalf("counted busy %d times after the call ended, want 0", n)
		}
	}

	t.Run("outside the core", func(t *testing.T) {
		callID := "rated-" + sip.NewTag() + "@ims.example.test"
		_, rc := entry(t, callID, "a1", "b1")
		placedLeg(as, callID, "<sip:192.0.2.20;lr>", true).hangup("")
		over(t, callID, rc)
	})

	t.Run("past the entry, and through it later", func(t *testing.T) {
		callID := "rated-" + sip.NewTag() + "@ims.example.test"
		_, rc := entry(t, callID, "a1", "b1")
		placedLeg(as, callID, "<"+s.uri()+";lr>", true).hangup("")
		over(t, callID, rc)
		res := s.do(t, at, sip.MethodBye, crossedCallee, caller+";tag=a1", callee+";tag=b1", callID, 102, "<sip:"+at.String()+";lr;tas=o>", "<"+s.uri()+";lr>")
		if res.StatusCode != 200 {
			t.Fatalf("the BYE through the entry: %d", res.StatusCode)
		}
		time.Sleep(300 * time.Millisecond) // any second settlement
		completion(t, rc)
	})

	t.Run("the far end's BYE straight to the TAS", func(t *testing.T) {
		callID := "rated-" + sip.NewTag() + "@ims.example.test"
		_, rc := entry(t, callID, "a1", "b1")
		d := placedLeg(as, callID, "<"+s.uri()+";lr>", true)
		if res := s.do(t, at, sip.MethodBye, "sip:"+d.id+"@"+at.String(), callee+";tag=b1", caller+";tag=a1", callID, 5); res.StatusCode != 200 {
			t.Fatalf("the far end's BYE: %d", res.StatusCode)
		}
		over(t, callID, rc)
	})

	t.Run("not answered at the entry", func(t *testing.T) {
		callID := "rated-" + sip.NewTag() + "@ims.example.test"
		r, rc := entry(t, callID, "a1", "")
		// Nor at the TAS: its dialog has no To tag.
		placedLeg(as, callID, "<"+s.uri()+";lr>", true, func(d *dialog) { d.remote = callee }).hangup("")
		if _, held := as.rating.m.Load(callID); !held || rc.done.Load() {
			t.Fatal("a reservation not answered at the entry was settled as the TAS's side ended")
		}
		r.OnDone(&sip.Message{StatusCode: 487})
		if secs := completion(t, rc); secs != 0 {
			t.Fatalf("settled for %d s on its INVITE's outcome, want 0", secs)
		}
	})

	// Left alone: another dialog's, with the Call-ID (a party's own call
	// with its own From tag), and a call's the TAS proxies.
	for _, c := range []struct {
		what   string
		from   string
		placed bool
	}{
		{"another dialog with the Call-ID", "c3", true},
		{"a call the TAS proxies", "a1", false},
	} {
		t.Run(c.what, func(t *testing.T) {
			callID := "rated-" + sip.NewTag() + "@ims.example.test"
			_, rc := entry(t, callID, c.from, "b1")
			placedLeg(as, callID, "<"+s.uri()+";lr>", c.placed).hangup("")
			if _, held := as.rating.m.Load(callID); !held || rc.done.Load() {
				t.Error("the reservation was settled")
			}
			if as.proxied.get(callID+"|o") == nil {
				t.Error("the call's record went")
			}
			as.finishRatedCall(rc) // once, whatever happened above
			completion(t, rc)
			as.proxied.drop(callID)
			as.busy.end(callID)
		})
	}
	placedReleased(t, as)
}
