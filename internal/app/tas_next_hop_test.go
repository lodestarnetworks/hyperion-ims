package app

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/trace"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// otherCoreNode stands for another cluster node at 127.0.0.66 (in the IMS
// core, as a cluster peer's addresses are); its S-CSCF listens at the
// port this node's S-CSCF has, as the nodes of a cluster share one layout.
const otherCoreNode = "127.0.0.66:26060"

// coreWithOtherNode puts the other node's address in the IMS core beside
// this rig's own (127.0.0.1).
func coreWithOtherNode(a *App) {
	a.Engine.SetCore([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("127.0.0.66/32")})
}

// tasDialogRequest is a request of a dialog, as an S-CSCF hands it to the
// TAS, with the route given.
func tasDialogRequest(core *ua.Transport, method string, cseq int, routes ...string) *sip.Message {
	m := proxy.NewRequest(method, "sip:bob@192.0.2.7:5060", "<sip:+"+alicePhone+"@"+testDomain+">;tag=a1",
		"<sip:+"+bobPhone+"@"+testDomain+">;tag=b1", "next-hop-"+method+"-"+strconv.Itoa(cseq), cseq)
	for _, r := range routes {
		m.Add(sip.HdrRoute, r)
	}
	if method == sip.MethodAck {
		m.Prepend(sip.HdrVia, sip.FormatVia("UDP", "127.0.0.1", int(core.Local().Port()), sip.NewBranch(), true))
	}
	return m
}

// tasAcksOn counts the ACKs of a call the TAS sent on, by the sender's tag
// and CSeq, as the trace of the TAS's listener shows them.
func tasAcksOn(a *App, callID, fromTag string, cseq int) int {
	n := 0
	for _, e := range a.Trace.Recent(trace.Filter{CallID: callID, Limit: 4000}) {
		if !e.Out || e.Local != tasAddr.String() || !strings.HasPrefix(e.Summary, "ACK ") {
			continue
		}
		m, err := sip.Parse([]byte(e.Text))
		if err != nil {
			continue
		}
		if c, _, ok := m.CSeq(); ok && int(c) == cseq && m.FromTag() == fromTag {
			n++
		}
	}
	return n
}

// TestTASInDialogThroughCore (R8-TAS-NEXT): the TAS relays a request in a
// dialog only to the IMS core after its own Route entry. Every route set
// it is in has an S-CSCF entry there, so nothing a call does changes:
// re-INVITE with its ACK, UPDATE and INFO go both ways through the TAS's
// originating and terminating entries, and either side's BYE ends the
// call. Nothing is counted refused.
func TestTASInDialogThroughCore(t *testing.T) {
	a, newUE := startTAS(t, func(cfg *config.Config) { cfg.Trace.Enabled = true })
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	type seen struct{ infos, reinvites, byes chan *sip.Message }
	hooks := func(u *ua.UA) seen {
		s := seen{make(chan *sip.Message, 8), make(chan *sip.Message, 8), make(chan *sip.Message, 8)}
		u.SetHooks(func(m *sip.Message) { s.infos <- m }, func(m *sip.Message) { s.byes <- m })
		u.SetOnReinvite(func(m *sip.Message) { s.reinvites <- m })
		return s
	}
	atAlice, atBob := hooks(alice), hooks(bob)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	acksThroughTAS := func(callID, fromTag string, cseq int, what string) {
		t.Helper()
		// Once by the originating entry, once by the terminating one.
		eventuallyApp(t, what, func() bool { return tasAcksOn(a, callID, fromTag, cseq) == 2 })
	}

	for _, ender := range []string{"caller", "callee"} {
		dlg, res, err := alice.Call(ctx, "tel:+"+bobPhone)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("call: %v %+v", err, res)
		}
		if n := strings.Count(strings.Join(dlg.RouteSet, ","), ";tas="); n != 2 {
			t.Fatalf("route set %v: want the TAS's two entries", dlg.RouteSet)
		}
		bd := bob.Dialog(dlg.CallID)
		if bd == nil {
			t.Fatal("the callee has no dialog")
		}
		acksThroughTAS(dlg.CallID, dlg.LocalTag, dlg.CSeq, "the call's ACK through the TAS")
		for _, side := range []struct {
			name string
			from *ua.UA
			d    *ua.Dialog
			to   seen
		}{{"the caller", alice, dlg, atBob}, {"the callee", bob, bd, atAlice}} {
			re, err := side.from.Send(ctx, side.d, sip.MethodInvite, "application/sdp", pcmaSDP(41400))
			if err != nil || re.StatusCode != 200 {
				t.Fatalf("re-INVITE from %s: %v %+v", side.name, err, re)
			}
			next(t, side.to.reinvites, "re-INVITE from "+side.name)
			ackDialog(t, side.from, side.d)
			acksThroughTAS(dlg.CallID, side.d.LocalTag, side.d.CSeq, "the ACK of the re-INVITE from "+side.name)
			if up, err := side.from.Send(ctx, side.d, sip.MethodUpdate, "", nil); err != nil || up.StatusCode != 200 {
				t.Fatalf("UPDATE from %s: %v %+v", side.name, err, up)
			}
			if info, err := side.from.Send(ctx, side.d, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=7\r\nDuration=160\r\n")); err != nil || info.StatusCode != 200 {
				t.Fatalf("INFO from %s: %v %+v", side.name, err, info)
			}
			if m := next(t, side.to.infos, "INFO from "+side.name); !strings.Contains(string(m.Body), "Signal=7") {
				t.Fatalf("INFO from %s arrived as %q", side.name, m.Body)
			}
		}
		from, d, other := alice, dlg, atBob
		if ender == "callee" {
			from, d, other = bob, bd, atAlice
		}
		if bye, err := from.Hangup(ctx, d); err != nil || bye.StatusCode != 200 {
			t.Fatalf("BYE from the %s: %v %+v", ender, err, bye)
		}
		next(t, other.byes, "BYE from the "+ender)
	}
	for _, result := range []string{"route_not_core", "ack_route_not_core"} {
		if got := promCounter(a, "ims_sessions_total", `function="tas"`, `result="`+result+`"`); got != 0 {
			t.Errorf("TAS dialog requests counted %s: %v", result, got)
		}
	}
}

// TestTASInDialogOtherCoreNode (R8-TAS-NEXT): a call through this node's
// TAS whose other S-CSCF entry is another cluster node's, as when that
// node's S-CSCF sends its subscriber's call here: that node's address is
// in the IMS core, at its S-CSCF's port, so each request of the dialog
// goes on to it as before, by address or by name, by a loose or a strict
// route, the ACK too.
func TestTASInDialogOtherCoreNode(t *testing.T) {
	a, _ := startTAS(t, func(cfg *config.Config) {
		cfg.Hosts = append(cfg.Hosts, config.HostEntry{Host: "core2.example.test", Addresses: []string{"127.0.0.66"}})
	})
	coreWithOtherNode(a)
	_, atPeer := dialogPeer(t, otherCoreNode, "core2")
	core := trustSender(t) // 127.0.0.1: a core address in this rig
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cseq := 10
	for _, leg := range []string{"o", "t"} {
		tasEntry := "<sip:" + tasAddr.String() + ";lr;tas=" + leg + ">"
		for _, peer := range []string{"<sip:" + otherCoreNode + ";lr>", "<sip:core2.example.test:26060;lr>"} {
			for _, method := range []string{sip.MethodInvite, sip.MethodUpdate, sip.MethodInfo, sip.MethodBye} {
				cseq++
				res, err := core.Do(ctx, tasDialogRequest(core, method, cseq, tasEntry, peer), tasAddr, nil)
				if err != nil || res.StatusCode != 200 {
					t.Fatalf("%s by the ;tas=%s entry to %s: %v %+v", method, leg, peer, err, res)
				}
				if nextRequest(atPeer, method, 2*time.Second) == nil {
					t.Fatalf("%s by the ;tas=%s entry never reached %s", method, leg, peer)
				}
				if method != sip.MethodInvite {
					continue
				}
				if err := core.Send(tasDialogRequest(core, sip.MethodAck, cseq, tasEntry, peer), tasAddr); err != nil {
					t.Fatal(err)
				}
				if nextRequest(atPeer, sip.MethodAck, 2*time.Second) == nil {
					t.Fatalf("the ACK by the ;tas=%s entry never reached %s", leg, peer)
				}
			}
		}
	}

	// A strict router (RFC 3261 §16.6 step 6): its URI becomes the
	// Request-URI, and the Request-URI the last Route.
	cseq++
	m := tasDialogRequest(core, sip.MethodInfo, cseq, "<sip:"+tasAddr.String()+";lr;tas=o>", "<sip:"+otherCoreNode+">")
	if res, err := core.Do(ctx, m, tasAddr, nil); err != nil || res.StatusCode != 200 {
		t.Fatalf("INFO to a strict router: %v %+v", err, res)
	}
	got := nextRequest(atPeer, sip.MethodInfo, 2*time.Second)
	if got == nil {
		t.Fatal("the INFO never reached the strict router")
	}
	if routes := got.Values(sip.HdrRoute); got.RequestURI != "sip:"+otherCoreNode || len(routes) == 0 || routes[len(routes)-1] != "<sip:bob@192.0.2.7:5060>" {
		t.Fatalf("at the strict router: Request-URI %q, Route %q", got.RequestURI, routes)
	}
	for _, result := range []string{"route_not_core", "ack_route_not_core"} {
		if got := promCounter(a, "ims_sessions_total", `function="tas"`, `result="`+result+`"`); got != 0 {
			t.Errorf("TAS dialog requests counted %s: %v", result, got)
		}
	}
}

// TestTASInDialogNotCore (R8-TAS-NEXT): behind a P-CSCF that does not
// check the route set a handset writes (an older node's), the handset can
// put any entry after the TAS's. The TAS relays nothing out of the IMS
// core by one: to an address outside it, to another core node's address
// at a port where no SIP is taken, or to a name of an address outside it.
// The request is refused 403 and such an ACK dropped, each counted. A BYE
// of a call refused so ends nothing: the call goes on, and its own BYE
// ends it.
func TestTASInDialogNotCore(t *testing.T) {
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.Hosts = append(cfg.Hosts, config.HostEntry{Host: "carrier.example.test", Addresses: []string{"127.0.0.65"}})
	})
	coreWithOtherNode(a)
	_, atOutside := dialogPeer(t, "127.0.0.65:26060", "outside")
	service, atService := dialogPeer(t, "127.0.0.66:0", "service")
	core := trustSender(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	counted := func(result string) float64 {
		return promCounter(a, "ims_sessions_total", `function="tas"`, `leg="dialog"`, `result="`+result+`"`)
	}
	nexts := []string{
		"<sip:127.0.0.65:26060;lr>",                     // outside the core, at a SIP port
		"<sip:" + service.Local().String() + ";lr>",     // the other core node, at another service's port
		"<sip:carrier.example.test:26060;lr>",           // a name of an address outside the core
		"<sip:127.0.0.65:26060;transport=tcp;lr>",       // over another transport
		"<sip:" + service.Local().String() + ";lr;x=y>", // with parameters
		"<sip:outside@127.0.0.65:26060;lr;tas=o;odi=1>", // dressed as a core entry
	}
	cseq := 10
	for _, hop := range nexts {
		for _, leg := range []string{"o", "t"} {
			tasEntry := "<sip:" + tasAddr.String() + ";lr;tas=" + leg + ">"
			cseq++
			res, err := core.Do(ctx, tasDialogRequest(core, sip.MethodInfo, cseq, tasEntry, hop), tasAddr, nil)
			if err != nil || res.StatusCode != 403 {
				t.Fatalf("INFO by the ;tas=%s entry to %s: %v %+v, want 403", leg, hop, err, res)
			}
			if err := core.Send(tasDialogRequest(core, sip.MethodAck, cseq, tasEntry, hop), tasAddr); err != nil {
				t.Fatal(err)
			}
		}
	}
	noneAt(t, 1500*time.Millisecond, atOutside, atService)
	want := float64(2 * len(nexts))
	for _, result := range []string{"route_not_core", "ack_route_not_core"} {
		if got := counted(result); got != want {
			t.Errorf("TAS dialog requests counted %s: %v, want %v", result, got, want)
		}
	}

	// A call: a BYE with such an entry after the TAS's is refused, and the
	// call is still the TAS's: its INFO and its own BYE go through.
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	infos := make(chan *sip.Message, 4)
	bob.SetHooks(func(m *sip.Message) { infos <- m }, nil)
	dlg, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("call: %v %+v", err, res)
	}
	busy := a.T.Status().BusyUsers
	if busy == 0 {
		t.Fatal("the answered call is not counted")
	}
	remote := dlg.Remote
	if !strings.Contains(remote, "tag=") {
		remote += ";tag=" + dlg.RemoteTag
	}
	bye := proxy.NewRequest(sip.MethodBye, dlg.Target, dlg.Local, remote, dlg.CallID, dlg.CSeq+5)
	bye.Add(sip.HdrRoute, "<sip:"+tasAddr.String()+";lr;tas=o>")
	bye.Add(sip.HdrRoute, nexts[0])
	if res, err := core.Do(ctx, bye, tasAddr, nil); err != nil || res.StatusCode != 403 {
		t.Fatalf("BYE out of the core: %v %+v, want 403", err, res)
	}
	noneAt(t, time.Second, atOutside)
	if n := a.T.Status().BusyUsers; n != busy {
		t.Fatalf("subscribers counted in a call after the refused BYE: %d, want %d", n, busy)
	}
	if info, err := alice.Send(ctx, dlg, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=3\r\nDuration=160\r\n")); err != nil || info.StatusCode != 200 {
		t.Fatalf("INFO after the refused BYE: %v %+v", err, info)
	}
	next(t, infos, "the INFO after the refused BYE")
	if res, err := alice.Hangup(ctx, dlg); err != nil || res.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, res)
	}
	eventuallyApp(t, "the call's end to be counted", func() bool { return a.T.Status().BusyUsers == 0 })
}
