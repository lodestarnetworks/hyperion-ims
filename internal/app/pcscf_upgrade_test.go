package app

// The first start with dialog route signing, from what an earlier version
// left behind: no route key, registrations saved without the P-CSCF's own
// reg event dialog, and handsets' dialogs whose route sets carry no
// signature (PCSCF-R1, LIVE-5, TEST-R1).

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/pcscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// ownRegSubscription has a handset subscribe to its own registration
// state (TS 24.229 §5.1.1.3) and returns the subscription's dialog.
func ownRegSubscription(ctx context.Context, t *testing.T, u *ua.UA) *ua.Dialog {
	t.Helper()
	tag, callID := sip.NewTag(), sip.NewCallID("")
	from := "<" + u.IMPU + ">;tag=" + tag
	m := trustRequest(sip.MethodSubscribe, u.IMPU, sip.Header{Name: sip.HdrRoute, Value: "<sip:" + u.Cfg.PCSCF.String() + ";lr>"})
	for _, r := range u.ServiceRoute {
		m.Headers = append(m.Headers, sip.Header{Name: sip.HdrRoute, Value: r})
	}
	m.Headers = append(m.Headers,
		sip.Header{Name: sip.HdrFrom, Value: from},
		sip.Header{Name: sip.HdrTo, Value: "<" + u.IMPU + ">"},
		sip.Header{Name: sip.HdrCallID, Value: callID},
		sip.Header{Name: sip.HdrCSeq, Value: "1 SUBSCRIBE"},
		sip.Header{Name: sip.HdrContact, Value: "<" + u.Contact + ">"},
		sip.Header{Name: sip.HdrEvent, Value: "reg"},
		sip.Header{Name: sip.HdrExpires, Value: "600000"},
		sip.Header{Name: sip.HdrAccept, Value: "application/reginfo+xml"})
	res, err := u.T.Do(ctx, m, u.Cfg.PCSCF, nil)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("SUBSCRIBE to the handset's own registration: %v %+v", err, res)
	}
	rr := res.Values(sip.HdrRecordRoute)
	d := &ua.Dialog{CallID: callID, LocalTag: tag, RemoteTag: res.ToTag(), Local: from, Remote: res.Get(sip.HdrTo), CSeq: 1,
		Ended: make(chan struct{})}
	for i := len(rr) - 1; i >= 0; i-- {
		d.RouteSet = append(d.RouteSet, rr[i])
	}
	if c, err := sip.ParseAddr(res.First(sip.HdrContact)); err == nil {
		d.Target = c.URI.String()
	}
	if len(d.RouteSet) == 0 || !strings.Contains(d.RouteSet[0], ";rs=") {
		t.Fatalf("the handset's route set is not signed: %q", d.RouteSet)
	}
	return d
}

// regEventHeld returns the P-CSCF's reg event subscription for a
// subscriber's registration (identified by impi), once the S-CSCF holds
// it too (registered under impu) and the P-CSCF has its answer: without
// that it takes the subscription for failed when the core goes.
func regEventHeld(p, s *App, impi, impu string) (callID, tag string) {
	for _, u := range p.P.UEs("") {
		if u.IMPI != impi || u.RegDialog == nil || !u.Subscribed {
			continue
		}
		rec, ok := s.S.Reg.Get(impu)
		if !ok {
			return "", ""
		}
		for _, x := range rec.Subscribers {
			if x.CallID == u.RegDialog.CallID {
				return u.RegDialog.CallID, u.RegDialog.Tag
			}
		}
	}
	return "", ""
}

// asEarlier is a dialog as a handset holds it when an earlier version
// set it up: no entry of its route set is signed.
func asEarlier(d *ua.Dialog) *ua.Dialog {
	cp := &ua.Dialog{CallID: d.CallID, LocalTag: d.LocalTag, RemoteTag: d.RemoteTag, Local: d.Local, Remote: d.Remote,
		Target: d.Target, CSeq: d.CSeq + 10, Caller: d.Caller, Ended: make(chan struct{})}
	for _, r := range d.RouteSet {
		a, err := sip.ParseAddr(r)
		if err != nil {
			cp.RouteSet = append(cp.RouteSet, r)
			continue
		}
		a.URI.Params = sip.DelParam(a.URI.Params, "rs")
		cp.RouteSet = append(cp.RouteSet, "<"+a.URI.String()+">")
	}
	return cp
}

// asEarlierSnapshot rewrites the P-CSCF's snapshot as the earlier version
// wrote it: the same, without the P-CSCF's reg event dialogs.
func asEarlierSnapshot(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var list []map[string]any
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatal(err)
	}
	for _, u := range list {
		delete(u, "reg_dialog")
	}
	if b, err = json.Marshal(list); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// PCSCF-R1, LIVE-5, TEST-R1: after the upgrade, a handset's calls and
// subscriptions set up before it carry on: a BYE ends the call at the far
// end, and a refresh of the handset's reg event subscription passes,
// counted apart. Nothing else passes with an unsigned route: no other
// method, no host that is not a registration restored at the start, and
// at the next start (the key is there now) nothing at all. The P-CSCF
// also subscribes anew to the registration state of what it restored.
func TestPCSCFUpgradeUnsignedDialogs(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	dir := t.TempDir()
	setup := func(c *config.Config) {
		trustIPsec(c)
		c.Data.Dir = dir
	}
	noKernel := func(a *App) { a.IPsec.Disabled = true }
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	before := startTrustIMS(t, hss, setup, noKernel)
	alice := trustUE(t, "001010000000001", "127.0.0.64:0", true)
	bob := trustUE(t, "001010000000002", "127.0.0.62:0", true)
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register %s: %v", u.IMPU, err)
		}
	}
	sub := ownRegSubscription(ctx, t, alice)
	call, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	answered := bob.Dialog(call.CallID)
	if answered == nil {
		t.Fatal("bob holds no dialog for the call")
	}
	eventuallyApp(t, "the P-CSCF's own reg event subscriptions", func() bool {
		a, _ := regEventHeld(before, before, alice.IMPI, "tel:+"+alicePhone)
		b, _ := regEventHeld(before, before, bob.IMPI, "tel:+"+bobPhone)
		return a != "" && b != ""
	})
	before.Close()

	// What the earlier version left behind.
	if err := os.Remove(filepath.Join(dir, "pcscf-route.key")); err != nil {
		t.Fatal(err)
	}
	asEarlierSnapshot(t, filepath.Join(dir, "pcscf-ues.json"))
	oldSub, oldCall := asEarlier(sub), asEarlier(call)

	upgraded := startTrustIMS(t, hss, setup, noKernel)
	refresh := func(u *ua.UA, d *ua.Dialog) int {
		t.Helper()
		res, err := u.Send(ctx, d, sip.MethodSubscribe, "", nil, sip.Header{Name: sip.HdrEvent, Value: "reg"},
			sip.Header{Name: sip.HdrExpires, Value: "600000"}, sip.Header{Name: sip.HdrContact, Value: "<" + u.Contact + ">"})
		if err != nil {
			t.Fatalf("refresh: %v", err)
		}
		return res.StatusCode
	}
	if code := refresh(alice, oldSub); code != 200 {
		t.Fatalf("a refresh of a subscription from before the upgrade answered %d", code)
	}
	if res, err := alice.Send(ctx, oldSub, sip.MethodInfo, "", nil); err != nil || res.StatusCode != 481 {
		t.Fatalf("INFO with an unsigned route: %v %+v, want 481", err, res)
	}
	// A host that is no registration restored at the start: one on the
	// access network, and a handset registered since.
	outsider := trustRaw(t, "127.0.0.66:0")
	forged := asEarlier(oldSub)
	m := trustRequest(sip.MethodSubscribe, forged.Target,
		sip.Header{Name: sip.HdrFrom, Value: forged.Local}, sip.Header{Name: sip.HdrTo, Value: forged.Remote},
		sip.Header{Name: sip.HdrCallID, Value: forged.CallID}, sip.Header{Name: sip.HdrCSeq, Value: "90 SUBSCRIBE"},
		sip.Header{Name: sip.HdrEvent, Value: "reg"}, sip.Header{Name: sip.HdrExpires, Value: "600000"})
	for _, r := range forged.RouteSet {
		m.Headers = append(m.Headers, sip.Header{Name: sip.HdrRoute, Value: r})
	}
	if res, err := outsider.Do(ctx, m, trustPCSCF, nil); err != nil || res.StatusCode != 481 {
		t.Fatalf("an unsigned route from the access network: %v %+v, want 481", err, res)
	}
	carol := trustUE(t, "001010000000003", "127.0.0.63:0", true)
	if err := carol.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	if code := refresh(carol, asEarlier(oldSub)); code != 481 {
		t.Fatalf("an unsigned route from a handset registered since the start answered %d, want 481", code)
	}
	// The call set up before the upgrade ends at the far end.
	bye, err := alice.Hangup(ctx, oldCall)
	if err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE of a call from before the upgrade: %v %+v", err, bye)
	}
	select {
	case <-answered.Ended:
	case <-ctx.Done():
		t.Fatal("the far end never got the BYE")
	}
	var scrape bytes.Buffer
	upgraded.Env.M.Reg.WriteProm(&scrape)
	for _, want := range []string{`ims_pcscf_unsigned_routes_accepted_total{method="SUBSCRIBE"} 1`, `ims_pcscf_unsigned_routes_accepted_total{method="BYE"} 1`} {
		if !strings.Contains(scrape.String(), want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	// A subscription set up now is signed, with the key kept from now on.
	fresh := ownRegSubscription(ctx, t, alice)
	eventuallyApp(t, "the P-CSCF subscribed anew to what it restored", func() bool {
		a, _ := regEventHeld(upgraded, upgraded, alice.IMPI, "tel:+"+alicePhone)
		b, _ := regEventHeld(upgraded, upgraded, bob.IMPI, "tel:+"+bobPhone)
		return a != "" && b != ""
	})
	upgraded.Close()

	// The next start finds the key: no window.
	startTrustIMS(t, hss, setup, noKernel)
	if code := refresh(alice, oldSub); code != 481 {
		t.Fatalf("an unsigned route at a later start answered %d, want 481", code)
	}
	if code := refresh(alice, fresh); code != 200 {
		t.Fatalf("a route signed before a restart answered %d, want 200", code)
	}
}

// CORE-R1: when a NOTIFY in the P-CSCF's own reg event subscription is
// refused (481) because it came from outside the core, which ends the
// subscription at the S-CSCF, the P-CSCF subscribes again later instead
// of never.
func TestPCSCFRegEventSubscribedAgain(t *testing.T) {
	first, most := pcscf.RegRetryMin, pcscf.RegRetryMax
	pcscf.RegRetryMin, pcscf.RegRetryMax = 100*time.Millisecond, time.Second
	t.Cleanup(func() { pcscf.RegRetryMin, pcscf.RegRetryMax = first, most })
	hss := &fakeHSS{}
	hss.start(t)
	a := startTrustIMS(t, hss, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	alice := trustUE(t, "001010000000001", "127.0.0.64:0", false)
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	dialog := func() (callID, tag string) { return regEventHeld(a, a, alice.IMPI, "tel:+"+alicePhone) }
	eventuallyApp(t, "the P-CSCF's reg event subscription", func() bool { id, _ := dialog(); return id != "" })
	callID, tag := dialog()
	outsider := trustRaw(t, "127.0.0.66:0")
	m := trustRequest(sip.MethodNotify, "sip:"+trustPCSCF.String(),
		sip.Header{Name: sip.HdrFrom, Value: "<" + alice.IMPU + ">;tag=notifier"},
		sip.Header{Name: sip.HdrTo, Value: "<sip:" + trustPCSCF.String() + ">;tag=" + tag},
		sip.Header{Name: sip.HdrCallID, Value: callID}, sip.Header{Name: sip.HdrCSeq, Value: "7 NOTIFY"},
		sip.Header{Name: sip.HdrEvent, Value: "reg"}, sip.Header{Name: sip.HdrSubscriptionState, Value: "active;expires=600"})
	if res, err := outsider.Do(ctx, m, trustPCSCF, nil); err != nil || res.StatusCode != 481 {
		t.Fatalf("NOTIFY from outside the core: %v %+v, want 481", err, res)
	}
	eventuallyApp(t, "a new reg event subscription", func() bool { id, _ := dialog(); return id != "" && id != callID })
}

// EDGE-V2, R4-P1, R5-STRICT: in the window, a request in a dialog begun
// before route signing goes on only to a node of the core, where every
// such dialog continues (the S-CSCF's Record-Route entry, or its Contact in
// a reg event subscription). A restored handset that sends one elsewhere,
// with a Route of its own behind the unsigned entries or the S-CSCF's, with
// a strict router of the core that would move its Request-URI into the
// route, or with no Route and a Request-URI of its own, gets 481, nothing
// reaches that host, and the refusal is counted apart. Its real dialogs
// carry on.
func TestPCSCFUpgradeUnsignedDialogsStayInCore(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	dir := t.TempDir()
	setup := func(c *config.Config) {
		trustIPsec(c)
		c.Data.Dir = dir
	}
	noKernel := func(a *App) { a.IPsec.Disabled = true }
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	before := startTrustIMS(t, hss, setup, noKernel)
	alice := trustUE(t, "001010000000001", "127.0.0.64:0", true)
	bob := trustUE(t, "001010000000002", "127.0.0.62:0", true)
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register %s: %v", u.IMPU, err)
		}
	}
	sub := ownRegSubscription(ctx, t, alice)
	call, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	answered := bob.Dialog(call.CallID)
	if answered == nil {
		t.Fatal("bob holds no dialog for the call")
	}
	eventuallyApp(t, "the P-CSCF's own reg event subscriptions", func() bool {
		a, _ := regEventHeld(before, before, alice.IMPI, "tel:+"+alicePhone)
		b, _ := regEventHeld(before, before, bob.IMPI, "tel:+"+bobPhone)
		return a != "" && b != ""
	})
	before.Close()
	if err := os.Remove(filepath.Join(dir, "pcscf-route.key")); err != nil {
		t.Fatal(err)
	}
	asEarlierSnapshot(t, filepath.Join(dir, "pcscf-ues.json"))
	upgraded := startTrustIMS(t, hss, setup, noKernel)

	sink := trustRaw(t, "127.0.0.67:0")
	reached := make(chan *sip.Message, 8)
	sink.SetHandler(func(m *sip.Message) {
		reached <- m
		sink.Respond(m, 200, "OK", "")
	})
	elsewhere := "sip:" + sink.Local().String()
	regEvent := []sip.Header{{Name: sip.HdrEvent, Value: "reg"}, {Name: sip.HdrExpires, Value: "600000"},
		{Name: sip.HdrContact, Value: "<" + alice.Contact + ">"}}
	// No Route behind the P-CSCF's entries, and a Request-URI elsewhere.
	away := asEarlier(sub)
	away.Target = elsewhere
	if res, err := alice.Send(ctx, away, sip.MethodSubscribe, "", nil, regEvent...); err != nil || res.StatusCode != 481 {
		t.Fatalf("SUBSCRIBE with an unsigned route to a host outside the core: %v %+v, want 481", err, res)
	}
	// A Route of its own behind the P-CSCF's entries.
	detour := asEarlier(call)
	if len(detour.RouteSet) < 3 || !strings.Contains(detour.RouteSet[1], trustPCSCF.String()) {
		t.Fatalf("the call's route set does not start with the P-CSCF's two entries: %q", detour.RouteSet)
	}
	detour.RouteSet = append([]string{detour.RouteSet[0], detour.RouteSet[1], "<" + elsewhere + ";lr>"}, detour.RouteSet[2:]...)
	if res, err := alice.Send(ctx, detour, sip.MethodBye, "", nil); err != nil || res.StatusCode != 481 {
		t.Fatalf("BYE with an unsigned route through a host outside the core: %v %+v, want 481", err, res)
	}
	// R4-P1: a Route of its own behind the S-CSCF's entry, which the
	// S-CSCF would follow: the call's route set cut after that entry, and
	// a NOTIFY in the reg event subscription through the S-CSCF's address,
	// with the Request-URI at that host too (at the S-CSCF's own Contact,
	// the S-CSCF would take the last Route entry for the Request-URI, RFC
	// 3261 §16.4, and check it itself).
	scscf := "sip:" + trustIP + ":26060"
	behind := asEarlier(call)
	if len(behind.RouteSet) < 3 || !strings.HasPrefix(sip.StripAngle(behind.RouteSet[2]), scscf+";") {
		t.Fatalf("the call's route set does not go on to the S-CSCF after the P-CSCF's entries: %q", behind.RouteSet)
	}
	behind.RouteSet = append(behind.RouteSet[:3:3], "<"+elsewhere+";lr>")
	if res, err := alice.Send(ctx, behind, sip.MethodBye, "", nil); err != nil || res.StatusCode != 481 {
		t.Fatalf("BYE with an unsigned route through the S-CSCF to a host outside the core: %v %+v, want 481", err, res)
	}
	notify := asEarlier(sub)
	if len(notify.RouteSet) < 2 || !strings.Contains(notify.RouteSet[1], trustPCSCF.String()) {
		t.Fatalf("the subscription's route set does not start with the P-CSCF's two entries: %q", notify.RouteSet)
	}
	notify.RouteSet = append(notify.RouteSet[:2:2], "<"+scscf+";lr>", "<"+elsewhere+";lr>")
	notify.Target = elsewhere
	if res, err := alice.Send(ctx, notify, sip.MethodNotify, "", nil, sip.Header{Name: sip.HdrEvent, Value: "reg"},
		sip.Header{Name: sip.HdrSubscriptionState, Value: "active;expires=600"}); err != nil || res.StatusCode != 481 {
		t.Fatalf("NOTIFY with an unsigned route through the S-CSCF to a host outside the core: %v %+v, want 481", err, res)
	}
	// R5-STRICT: an entry of the core without lr is a strict router's. The
	// P-CSCF would put it in the Request-URI and move the Request-URI, at
	// that host, into the route (RFC 3261 §16.6 step 6). The S-CSCF takes
	// a Request-URI for its own Record-Route entry (§16.4) only without a
	// user part and at an address of its own as written, so it would follow
	// the route there: ahead of its own entry in the call, and as the one
	// entry left, an IPv4-mapped spelling of its address, in the reg event
	// subscription.
	strict := asEarlier(call)
	strict.RouteSet = append(strict.RouteSet[:2:2], "<sip:x@"+trustIP+":26060>", strict.RouteSet[2])
	strict.Target = elsewhere + ";lr"
	if res, err := alice.Send(ctx, strict, sip.MethodBye, "", nil); err != nil || res.StatusCode != 481 {
		t.Fatalf("BYE with an unsigned route through a strict router in the core to a host outside the core: %v %+v, want 481", err, res)
	}
	mapped := asEarlier(sub)
	mapped.RouteSet = append(mapped.RouteSet[:2:2], "<sip:[::ffff:"+trustIP+"]:26060>")
	mapped.Target = elsewhere + ";lr"
	if res, err := alice.Send(ctx, mapped, sip.MethodNotify, "", nil, sip.Header{Name: sip.HdrEvent, Value: "reg"},
		sip.Header{Name: sip.HdrSubscriptionState, Value: "active;expires=600"}); err != nil || res.StatusCode != 481 {
		t.Fatalf("NOTIFY with an unsigned route through a strict router in the core to a host outside the core: %v %+v, want 481", err, res)
	}
	select {
	case m := <-reached:
		t.Fatalf("%s reached the host outside the core", m.Method)
	case <-time.After(300 * time.Millisecond):
	}

	// The dialogs as they were set up carry on.
	if res, err := alice.Send(ctx, asEarlier(sub), sip.MethodSubscribe, "", nil, regEvent...); err != nil || res.StatusCode != 200 {
		t.Fatalf("a refresh of a subscription from before the upgrade: %v %+v, want 200", err, res)
	}
	// The callee clears it: its BYE crosses the route set the other way
	// (terminating entries first), each later entry of which must still be
	// a core node's loose route (TestPCSCFUpgradeUnsignedDialogs clears one
	// from the caller's side).
	if bye, err := bob.Hangup(ctx, asEarlier(answered)); err != nil || bye.StatusCode != 200 {
		t.Fatalf("the callee's BYE of a call from before the upgrade: %v %+v", err, bye)
	}
	select {
	case <-call.Ended:
	case <-ctx.Done():
		t.Fatal("the caller never got the BYE")
	}
	var scrape bytes.Buffer
	upgraded.Env.M.Reg.WriteProm(&scrape)
	for _, want := range []string{
		`ims_sessions_total{function="pcscf",leg="dialog",result="legacy_refused_hop"} 6`,
		`ims_pcscf_unsigned_routes_accepted_total{method="SUBSCRIBE"} 1`,
		`ims_pcscf_unsigned_routes_accepted_total{method="BYE"} 1`,
	} {
		if !strings.Contains(scrape.String(), want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	if notCounted := `ims_pcscf_unsigned_routes_accepted_total{method="NOTIFY"}`; strings.Contains(scrape.String(), notCounted) {
		t.Errorf("metrics count a refused NOTIFY as accepted: %s", notCounted)
	}
}

// recordingCarrier is a carrier on its own address that answers calls
// with a Record-Route entry of its own, as a carrier's proxy may, and
// hands on every BYE it gets.
func recordingCarrier(t *testing.T, bind string) (*ua.Transport, chan *sip.Message) {
	t.Helper()
	tr := trustRaw(t, bind)
	byes := make(chan *sip.Message, 8)
	tr.SetHandler(func(m *sip.Message) {
		switch m.Method {
		case sip.MethodInvite:
			resp := sip.NewResponse(m, 200, "OK", "carrier")
			resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: "<sip:" + tr.Local().String() + ";lr>"})
			for _, v := range m.GetAll(sip.HdrRecordRoute) {
				resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: v})
			}
			resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrContact, Value: "<sip:carrier@" + tr.Local().String() + ">"})
			resp.SetBody("application/sdp", pcmaSDP(41500))
			_ = tr.Send(resp, m.Recv.Src)
		case sip.MethodAck:
		case sip.MethodBye:
			byes <- m
			tr.Respond(m, 200, "OK", "")
		default:
			tr.Respond(m, 200, "OK", "")
		}
	})
	return tr, byes
}

// R4-P1: a call through a trunk set up before the upgrade ends in the
// window although the carrier record-routes: its entry, last in the
// handset's route set behind the S-CSCF's, is the trunk's carrier. The
// same route with another host in the carrier's place gets 481, and
// nothing reaches that host from the trunk's side of the S-CSCF.
func TestPCSCFUpgradeUnsignedDialogsThroughTrunk(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	carrier, carrierByes := recordingCarrier(t, "127.0.0.2:0")
	dir := t.TempDir()
	setup := func(c *config.Config) {
		trustIPsec(c)
		c.Data.Dir = dir
		c.Routing.Trunks = []config.Trunk{{ID: "a", Name: "Carrier", Enabled: true, Address: carrier.Local().String(),
			Transport: "udp", DialFormat: "e164", CLIFormat: "e164"}}
		c.Routing.Rules = []config.Rule{{ID: "uk", Name: "UK", Priority: 100, Enabled: true,
			Match: config.Match{Direction: "originating", Prefixes: []string{"44"}}, Action: "route", Trunks: []string{"a"}}}
	}
	noKernel := func(a *App) { a.IPsec.Disabled = true }
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	before := startTrustIMS(t, hss, setup, noKernel)
	alice := trustUE(t, "001010000000001", "127.0.0.64:0", true)
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatalf("register: %v", err)
	}
	call, res, err := alice.Call(ctx, "tel:+442079460000")
	if err != nil {
		t.Fatalf("call through the trunk: %v %+v", err, res)
	}
	carrierEntry := "<sip:" + carrier.Local().String() + ";lr>"
	if n := len(call.RouteSet); n < 4 || call.RouteSet[n-1] != carrierEntry || !strings.Contains(call.RouteSet[n-2], ";trunk=a") {
		t.Fatalf("the call's route set does not end with the S-CSCF's trunk entry and the carrier's: %q", call.RouteSet)
	}
	before.Close()
	if err := os.Remove(filepath.Join(dir, "pcscf-route.key")); err != nil {
		t.Fatal(err)
	}
	asEarlierSnapshot(t, filepath.Join(dir, "pcscf-ues.json"))
	upgraded := startTrustIMS(t, hss, setup, noKernel)

	sink := trustRaw(t, "127.0.0.67:0")
	reached := make(chan *sip.Message, 8)
	sink.SetHandler(func(m *sip.Message) {
		reached <- m
		sink.Respond(m, 200, "OK", "")
	})
	elsewhere := asEarlier(call)
	elsewhere.RouteSet[len(elsewhere.RouteSet)-1] = "<sip:" + sink.Local().String() + ";lr>"
	if res, err := alice.Send(ctx, elsewhere, sip.MethodBye, "", nil); err != nil || res.StatusCode != 481 {
		t.Fatalf("BYE with an unsigned route through the trunk's side of the S-CSCF to a host outside the core: %v %+v, want 481", err, res)
	}
	select {
	case m := <-reached:
		t.Fatalf("%s reached the host outside the core", m.Method)
	case <-time.After(300 * time.Millisecond):
	}
	if bye, err := alice.Hangup(ctx, asEarlier(call)); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE of a call through the trunk from before the upgrade: %v %+v", err, bye)
	}
	select {
	case m := <-carrierByes:
		if m.CallID() != call.CallID {
			t.Fatalf("the carrier got the BYE of another call: %s", m.CallID())
		}
	case <-ctx.Done():
		t.Fatal("the carrier never got the BYE")
	}
	var scrape bytes.Buffer
	upgraded.Env.M.Reg.WriteProm(&scrape)
	for _, want := range []string{
		`ims_sessions_total{function="pcscf",leg="dialog",result="legacy_refused_hop"} 1`,
		`ims_pcscf_unsigned_routes_accepted_total{method="BYE"} 1`,
	} {
		if !strings.Contains(scrape.String(), want) {
			t.Errorf("metrics lack %s", want)
		}
	}
}
