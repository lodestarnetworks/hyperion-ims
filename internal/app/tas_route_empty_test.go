package app

import (
	"bufio"
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// unspecifiedSink is a SIP endpoint standing for a service on this host
// that the address 0.0.0.0 reaches: Linux delivers what is sent there to
// the sender's own address, loopback in these rigs. The URI it returns is
// 0.0.0.0 at the sink's port, an address no SIP server has.
func unspecifiedSink(t *testing.T, user string) (string, chan *sip.Message) {
	t.Helper()
	tr, got := dialogPeer(t, "127.0.0.1:0", user)
	return "sip:" + user + "@0.0.0.0:" + strings.TrimPrefix(tr.Local().String(), "127.0.0.1:"), got
}

// promCounter adds up the series of a counter whose labels include all of
// labels (written as in the exposition, function="tas").
func promCounter(a *App, name string, labels ...string) float64 {
	var b strings.Builder
	a.Env.M.Reg.WriteProm(&b)
	total := 0.0
	sc := bufio.NewScanner(strings.NewReader(b.String()))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, name+"{") && !strings.HasPrefix(line, name+" ") {
			continue
		}
		matches := true
		for _, l := range labels {
			matches = matches && strings.Contains(line, l)
		}
		if i := strings.LastIndexByte(line, ' '); matches && i > 0 {
			v, _ := strconv.ParseFloat(line[i+1:], 64)
			total += v
		}
	}
	return total
}

// noneAt fails the test for every request that reached a sink while it
// waits: the user part of its Request-URI says which probe it was.
func noneAt(t *testing.T, wait time.Duration, sinks ...chan *sip.Message) {
	t.Helper()
	deadline := time.After(wait)
	for {
		for _, s := range sinks {
			select {
			case m := <-s:
				t.Errorf("%s %s reached the address the handset wrote", m.Method, m.RequestURI)
				continue
			default:
			}
		}
		select {
		case <-deadline:
			return
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// TestTASEmptyRouteAfterEntry (R7-EMPTY-ROUTE): an empty Route field, or
// an empty value leading a field, right after one of the TAS's entries in
// a dialog's route set leaves the P-CSCF's signature valid (it covers the
// values, which skip empty ones). Every node drops such empties when a
// request arrives, so the next hop after the TAS's entry is the S-CSCF's
// that follows it and the request goes on along the dialog; and a TAS
// with no Route left would end it (TestTASInDialogNoRouteLeft). Neither
// an INFO nor an ACK reaches the Request-URI the handset wrote: a sink on
// its own loopback address, or 0.0.0.0, which no relayed request may go
// to in any node. The dialog's own requests still pass.
func TestTASEmptyRouteAfterEntry(t *testing.T) {
	a, newUE := startTAS(t, nil)
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	sink, atSink := dialogPeer(t, "127.0.0.65:0", "sink")
	unspecified, atUnspecified := unspecifiedSink(t, "unspecified")
	dlg, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("call: %v %+v", err, res)
	}
	rs := dlg.RouteSet
	var entries []int
	for i, v := range rs {
		if strings.Contains(v, ";tas=") {
			entries = append(entries, i)
		}
	}
	if len(entries) != 2 || !strings.Contains(rs[entries[0]], ";tas=o") || !strings.Contains(rs[entries[1]], ";tas=t") || entries[1]+1 >= len(rs) {
		t.Fatalf("route set %v: want the TAS's ;tas=o and ;tas=t entries, each with an entry after it", rs)
	}
	normalised := func() float64 { return promCounter(a, "ims_sip_route_normalised_total") }
	before := normalised()
	cseq := dlg.CSeq
	probe := func(target string, routes []string) *ua.Dialog {
		cseq += 10
		return &ua.Dialog{CallID: dlg.CallID, LocalTag: dlg.LocalTag, RemoteTag: dlg.RemoteTag, Local: dlg.Local, Remote: dlg.Remote,
			Target: target, RouteSet: routes, CSeq: cseq, Caller: true}
	}
	sent := 0
	for _, at := range entries {
		leg := rs[at][strings.Index(rs[at], ";tas=")+5:][:1]
		for _, form := range []struct {
			name   string
			routes []string
		}{
			{"field", append(append(append([]string{}, rs[:at+1]...), ""), rs[at+1:]...)},
			{"value", append(append(append([]string{}, rs[:at+1]...), ", "+rs[at+1]), rs[at+2:]...)},
		} {
			for _, target := range []string{
				"sip:" + leg + "-" + form.name + "@" + sink.Local().String(),
				strings.Replace(unspecified, "unspecified@", leg+"-"+form.name+"@", 1),
			} {
				if _, err := alice.Send(ctx, probe(target, form.routes), sip.MethodInfo, "", nil); err != nil {
					t.Fatalf("INFO with an empty Route %s after the ;tas=%s entry: %v", form.name, leg, err)
				}
				ackDialog(t, alice, probe(target, form.routes))
				sent += 2
			}
		}
	}
	noneAt(t, 1500*time.Millisecond, atSink, atUnspecified)
	// The first node a probe reaches drops its empties; nodes after it
	// have none to drop.
	if got := normalised() - before; got != float64(sent) {
		t.Errorf("route normalisations counted: %v, want %d", got, sent)
	}

	// The dialog's own requests still pass.
	infos := make(chan *sip.Message, 4)
	bob.SetHooks(func(m *sip.Message) { infos <- m }, nil)
	if res, err := alice.Send(ctx, dlg, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=5\r\nDuration=160\r\n")); err != nil || res.StatusCode != 200 {
		t.Fatalf("INFO in the dialog: %v %+v", err, res)
	}
	select {
	case m := <-infos:
		if !strings.Contains(string(m.Body), "Signal=5") {
			t.Fatalf("the callee got %q", m.Body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the INFO never reached the callee")
	}
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
}

// TestTASInDialogNoRouteLeft (R7-EMPTY-ROUTE): a request in a dialog the
// TAS proxies always has a Route after the TAS's own entry (the S-CSCF
// record-routes before and after an application server). One from the
// core with none left is refused 481, and such an ACK dropped, rather
// than sent to the Request-URI. A Route left that names an address no SIP
// server has is not followed either (the egress guard): the request fails
// as an unreachable one does.
func TestTASInDialogNoRouteLeft(t *testing.T) {
	a, _ := startTAS(t, nil)
	core := trustSender(t) // 127.0.0.1: a core address in this rig
	sink, atSink := dialogPeer(t, "127.0.0.65:0", "sink")
	unspecified, atUnspecified := unspecifiedSink(t, "unspecified")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	refused := func(reason string) float64 {
		return promCounter(a, "ims_sip_egress_refused_total", `function="tas"`, `reason="`+reason+`"`)
	}
	tasEntry := "<sip:" + tasAddr.String() + ";lr;tas=o>"
	inDialog := func(method, ruri string, cseq int, routes ...string) *sip.Message {
		m := proxy.NewRequest(method, ruri, "<sip:+"+alicePhone+"@"+testDomain+">;tag=a1", "<sip:+"+bobPhone+"@"+testDomain+">;tag=b1",
			sip.NewCallID(""), cseq)
		for _, r := range routes {
			m.Add(sip.HdrRoute, r)
		}
		return m
	}
	for _, target := range []string{"sip:nothing-left@" + sink.Local().String(), unspecified} {
		res, err := core.Do(ctx, inDialog(sip.MethodInfo, target, 2, tasEntry), tasAddr, nil)
		if err != nil || res.StatusCode != 481 {
			t.Fatalf("INFO to %s with no Route after the TAS's entry: %v %+v, want 481", target, err, res)
		}
		ack := inDialog(sip.MethodAck, target, 1, tasEntry)
		ack.Prepend(sip.HdrVia, sip.FormatVia("UDP", "127.0.0.1", int(core.Local().Port()), sip.NewBranch(), true))
		if err := core.Send(ack, tasAddr); err != nil {
			t.Fatal(err)
		}
	}
	noneAt(t, 1500*time.Millisecond, atSink, atUnspecified)
	for result, want := range map[string]float64{"no_route": 2, "ack_no_route": 2} {
		if got := promCounter(a, "ims_sessions_total", `function="tas"`, `leg="dialog"`, `result="`+result+`"`); got != want {
			t.Errorf("TAS dialog requests counted as %s: %v, want %v", result, got, want)
		}
	}

	before := refused("no_server")
	next := "<" + strings.Replace(unspecified, "unspecified@", "", 1) + ";lr>"
	res, err := core.Do(ctx, inDialog(sip.MethodInfo, "sip:bob@"+testDomain, 3, tasEntry, next), tasAddr, nil)
	if err != nil || res.StatusCode != 503 {
		t.Fatalf("INFO with a Route to 0.0.0.0 after the TAS's entry: %v %+v, want 503", err, res)
	}
	ack := inDialog(sip.MethodAck, "sip:bob@"+testDomain, 1, tasEntry, next)
	ack.Prepend(sip.HdrVia, sip.FormatVia("UDP", "127.0.0.1", int(core.Local().Port()), sip.NewBranch(), true))
	if err := core.Send(ack, tasAddr); err != nil {
		t.Fatal(err)
	}
	noneAt(t, 1500*time.Millisecond, atUnspecified)
	if got := refused("no_server") - before; got != 2 {
		t.Errorf("refusals counted: %v, want 2 (the INFO and the ACK)", got)
	}
}

// TestTASInitialNoRoute (R7-SWEEP): the S-CSCF hands an application server
// a request with the route back to it (its odi entry). One from the core
// without a Route, which the TAS would send on by its Request-URI, is
// refused 404, as the TAS's relay refuses a request it does not serve.
func TestTASInitialNoRoute(t *testing.T) {
	a, _ := startTAS(t, nil)
	setServices(t, a, carolPhone, func(s *tas.Services) { s.Forwarding = tas.Forwarding{} })
	core := trustSender(t) // 127.0.0.1: a core address in this rig
	sink, atSink := dialogPeer(t, "127.0.0.65:0", "sink")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	inv := tasTrustRequest(core, sip.MethodInvite, "sip:+"+carolPhone+"@"+sink.Local().String()+";user=phone",
		sip.Header{Name: sip.HdrPServedUser, Value: "<sip:+" + carolPhone + "@" + testDomain + ">;sescase=term;regstate=unreg"})
	if res, err := core.Do(ctx, inv, tasAddr, nil); err != nil || res.StatusCode != 404 {
		t.Fatalf("INVITE without a route back to the S-CSCF: %v %+v, want 404", err, res)
	}
	noneAt(t, time.Second, atSink)
}
