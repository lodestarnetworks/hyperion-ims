package pcscf

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// routeTestPCSCF is a P-CSCF whose own addresses are p.test:5060 (core
// side) and 10.0.0.1:5060 (handset side).
func routeTestPCSCF(t *testing.T) *PCSCF {
	t.Helper()
	p := &PCSCF{Env: core.NewEnv(config.Default(), slog.Default(), nil, nil, nil), ues: newTable()}
	e := &proxy.Engine{Log: slog.Default()}
	p.Node = e.NewNode(p, proxy.NodeConfig{Aliases: []string{"p.test:5060", "10.0.0.1:5060"}})
	return p
}

// dialogRequest is a request as the P-CSCF sees it after removing its own
// Route entries: the popped ones and the message with the rest.
func dialogRequest(t *testing.T, p *PCSCF, callID, ruri string, routes []string) ([]sip.Addr, *sip.Message) {
	t.Helper()
	m := &sip.Message{Method: sip.MethodBye, RequestURI: ruri}
	m.Add(sip.HdrCallID, callID)
	var popped []sip.Addr
	for i, r := range routes {
		a, err := sip.ParseAddr(r)
		if err != nil {
			t.Fatal(err)
		}
		if len(popped) == i && p.Node.IsLocal(&a.URI) {
			popped = append(popped, a)
			continue
		}
		m.Add(sip.HdrRoute, r)
	}
	return popped, m
}

// The callee's side: its entry is signed in the request with the route
// set the network recorded, and a handset may respell but not change it.
func TestHandsetRouteTerminating(t *testing.T) {
	p := routeTestPCSCF(t)
	recorded := []string{"<sip:s.test:6060;lr;term>", "<sip:s.test:6060;lr;orig>", "<sip:p2.test:5060;lr;orig>", "<sip:10.0.0.7:5060;lr;ue;orig>"}
	entry := p.signedEntry("sip:10.0.0.1:5060;lr;ue;term", "call-1", recorded, "sip:caller@10.0.0.7:5070")
	if !strings.Contains(entry, ";rs=") {
		t.Fatalf("entry not signed: %s", entry)
	}
	routeSet := append([]string{"<" + entry + ">", "<sip:p.test:5060;lr;term>"}, recorded...)
	check := func(what, callID, ruri string, routes []string, want int) {
		t.Helper()
		popped, m := dialogRequest(t, p, callID, ruri, routes)
		if _, code := p.handsetRoute(popped, m); code != want {
			t.Errorf("%s: %d, want %d", what, code, want)
		}
	}
	check("as recorded", "call-1", "sip:caller@10.0.0.7:5070", routeSet, 0)
	check("another Request-URI", "call-1", "sip:anyone@192.0.2.9", routeSet, 0)
	respelt := append([]string{}, routeSet...)
	respelt[0] = strings.Replace(strings.Replace(respelt[0], ";lr;ue;term", ";term;UE;lr", 1), "sip:10.0.0.1:5060", "sip:10.0.0.1", 1)
	respelt[2] = "<sip:S.TEST:6060;term;lr>"
	check("respelt", "call-1", "sip:caller@10.0.0.7:5070", respelt, 0)
	check("another dialog", "call-2", "sip:caller@10.0.0.7:5070", routeSet, 403)
	slipped := append([]string{routeSet[0], routeSet[1], "<sip:evil.test;lr>"}, routeSet[2:]...)
	check("a hop slipped in", "call-1", "sip:caller@10.0.0.7:5070", slipped, 403)
	check("a hop left out", "call-1", "sip:caller@10.0.0.7:5070", routeSet[:len(routeSet)-1], 403)
	changed := append([]string{}, routeSet...)
	changed[3] = "<sip:s.test:6060;lr;orig;maddr=192.0.2.66>"
	check("a hop changed", "call-1", "sip:caller@10.0.0.7:5070", changed, 403)
	unsigned := append([]string{"<sip:10.0.0.1:5060;lr;ue;term>"}, routeSet[1:]...)
	check("unsigned", "call-1", "sip:caller@10.0.0.7:5070", unsigned, 481)
	check("no route of ours", "call-1", "sip:caller@10.0.0.7:5070", recorded, 481)
	forged := append([]string{"<sip:10.0.0.1:5060;lr;ue;term;rs=00112233445566778899aabbccddeeff>"}, routeSet[1:]...)
	check("forged signature", "call-1", "sip:caller@10.0.0.7:5070", forged, 403)
	other := routeTestPCSCF(t)
	popped, m := dialogRequest(t, other, "call-1", "sip:caller@10.0.0.7:5070", routeSet)
	if _, code := other.handsetRoute(popped, m); code != 403 {
		t.Errorf("another P-CSCF's key: %d, want 403", code)
	}
}

// With no route set behind the P-CSCF (a subscription the S-CSCF serves
// itself) the remote target is what the request may go to.
func TestHandsetRouteNoRouteSet(t *testing.T) {
	p := routeTestPCSCF(t)
	entry := p.signedEntry("sip:10.0.0.1:5060;lr;ue;orig", "sub-1", []string{"<sip:p.test:5060;lr;orig>"}, "sip:scscf.test:6060")
	routeSet := []string{"<" + entry + ">", "<sip:p.test:5060;lr;orig>"}
	for _, tc := range []struct {
		ruri string
		want int
	}{
		{"sip:scscf.test:6060", 0},
		{"sip:sub@SCSCF.test:6060", 0},
		{"sip:scscf.test:6061", 403},
		{"sip:evil.test:6060", 403},
		{"sip:scscf.test:6060;maddr=192.0.2.66", 403},
	} {
		popped, m := dialogRequest(t, p, "sub-1", tc.ruri, routeSet)
		if _, code := p.handsetRoute(popped, m); code != tc.want {
			t.Errorf("Request-URI %s: %d, want %d", tc.ruri, code, tc.want)
		}
	}
}

// The caller's side: the P-CSCF signs its entry in every response that
// sets up a dialog, with the route set the handset takes from it.
func TestSignReplies(t *testing.T) {
	p := routeTestPCSCF(t)
	up := "sip:10.0.0.1:5060;lr;ue;orig"
	in := &sip.Message{Method: sip.MethodInvite, RequestURI: "tel:+447700900102"}
	in.Add(sip.HdrCallID, "call-9")
	r := &proxy.Request{In: in}
	p.signReplies(r, up)
	sent := &sip.Message{Method: sip.MethodInvite}
	sent.Add(sip.HdrRecordRoute, "<sip:p.test:5060;lr;orig>")
	sent.Add(sip.HdrRecordRoute, "<"+up+">")
	b := &proxy.Branch{Req: sent}
	reply := func(code int, tag string) *sip.Message {
		resp := &sip.Message{StatusCode: code}
		resp.Add(sip.HdrCallID, "call-9")
		resp.Add(sip.HdrTo, "<tel:+447700900102>"+tag)
		resp.Add(sip.HdrRecordRoute, "<sip:10.0.0.9:5060;lr;ue;term;rs=abc>, <sip:p2.test:5060;lr;term>")
		resp.Add(sip.HdrRecordRoute, "<sip:s.test:6060;lr;term>")
		resp.Add(sip.HdrRecordRoute, "<sip:s.test:6060;lr;orig>")
		resp.Add(sip.HdrRecordRoute, "<sip:p.test:5060;lr;orig>")
		resp.Add(sip.HdrRecordRoute, "<"+up+">")
		resp.Add(sip.HdrContact, "<sip:callee@10.0.0.9:5070>")
		return resp
	}
	for _, code := range []int{183, 200} {
		resp := reply(code, ";tag=callee")
		if !r.OnReply(b, resp) {
			t.Fatal("response swallowed")
		}
		rr := resp.Values(sip.HdrRecordRoute)
		if len(rr) != 6 || !strings.HasPrefix(rr[5], "<"+up+";rs=") || rr[0] != "<sip:10.0.0.9:5060;lr;ue;term;rs=abc>" ||
			strings.Join(rr[1:5], ",") != "<sip:p2.test:5060;lr;term>,<sip:s.test:6060;lr;term>,<sip:s.test:6060;lr;orig>,<sip:p.test:5060;lr;orig>" {
			t.Fatalf("%d: Record-Route %v", code, rr)
		}
		var routes []string
		for i := len(rr) - 1; i >= 0; i-- {
			routes = append(routes, rr[i])
		}
		popped, m := dialogRequest(t, p, "call-9", "sip:callee@10.0.0.9:5070", routes)
		if _, code := p.handsetRoute(popped, m); code != 0 {
			t.Fatalf("the caller's route set from the signed response refused: %d", code)
		}
	}
	for _, resp := range []*sip.Message{reply(180, ""), reply(486, ";tag=callee")} {
		r.OnReply(b, resp)
		if rr := resp.Values(sip.HdrRecordRoute); strings.Contains(rr[len(rr)-1], ";rs=") {
			t.Fatalf("%d without a dialog signed: %v", resp.StatusCode, rr)
		}
	}
}

// The key outlives a restart: a later run reads it back.
func TestRouteKeyKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), routeKeyFile)
	first, second := routeTestPCSCF(t), routeTestPCSCF(t)
	first.loadRouteKey(path)
	entry := first.signedEntry("sip:10.0.0.1:5060;lr;ue;term", "call-1", []string{"<sip:s.test:6060;lr;term>"}, "")
	second.loadRouteKey(path)
	popped, m := dialogRequest(t, second, "call-1", "sip:caller@10.0.0.7", []string{"<" + entry + ">", "<sip:s.test:6060;lr;term>"})
	if _, code := second.handsetRoute(popped, m); code != 0 {
		t.Fatalf("a dialog signed before the restart refused: %d", code)
	}
}

// TestSharedRouteKey: the edges of a cluster sign with one key, so that the one
// that takes the address over knows a handset's dialogs. Those begun before go
// on at the edge that signed them, and at the others once they have its key. An
// earlier version, or the option turned off again, knows the dialogs since.
func TestSharedRouteKey(t *testing.T) {
	recorded := []string{"<sip:s.test:6060;lr;orig>", "<sip:10.0.0.7:5060;lr;ue;orig>"}
	routes := func(p *PCSCF) []string {
		return append([]string{"<" + p.signedEntry("sip:10.0.0.1:5060;lr;ue;term", "call-1", recorded, "") + ">", "<sip:p.test:5060;lr;term>"}, recorded...)
	}
	knows := func(p *PCSCF, routes []string) bool {
		popped, m := dialogRequest(t, p, "call-1", "sip:caller@10.0.0.7:5070", routes)
		_, code := p.handsetRoute(popped, m)
		return code == 0
	}
	shared := [32]byte{7: 7}
	edge := func(dir string, with *[32]byte) (*PCSCF, bool) {
		p := routeTestPCSCF(t)
		if with != nil {
			return p, p.shareRouteKey(filepath.Join(dir, routeKeyFile), *with)
		}
		return p, p.loadRouteKey(filepath.Join(dir, routeKeyFile))
	}
	dirA, dirB := t.TempDir(), t.TempDir()
	a, _ := edge(dirA, nil)
	edge(dirB, nil)
	before := routes(a)
	a, first := edge(dirA, &shared)
	b, _ := edge(dirB, &shared)
	since := routes(a)
	if first || !knows(a, before) || !knows(a, since) || !knows(b, since) || !knows(a, routes(b)) {
		t.Errorf("the first start %v; begun before: %v, since: %v, at the other edge: %v", first, knows(a, before), knows(a, since), knows(b, since))
	}
	if knows(b, before) {
		t.Error("the other edge knows a key it has not been given")
	}
	k, until, ok := a.EarlierRouteKey()
	if b.AcceptRouteKey("edge-a", k, until); !ok || !knows(b, before) {
		t.Errorf("begun before, at the other edge with the key (%v): refused", ok)
	}
	a, _ = edge(dirA, &shared)
	if !knows(a, before) || !knows(a, since) {
		t.Error("refused after a restart")
	}
	if off, first := edge(dirA, nil); first || !knows(off, before) || !knows(off, since) {
		t.Error("refused with the option turned off again")
	}
	// Nothing that was signed with the earlier key can be up any more: it counts for
	// nothing then, whoever has it.
	b.AcceptRouteKey("edge-a", k, time.Now().Add(-time.Second))
	kept := filepath.Join(dirA, earlierKeyFile)
	for _, tc := range []struct {
		over  bool
		since time.Duration
	}{{false, time.Until(a.RouteKeyEnd(time.Now())) - time.Hour}, {true, time.Until(a.RouteKeyEnd(time.Now())) + time.Hour}} {
		at := time.Now().Add(-tc.since)
		if err := os.Chtimes(kept, at, at); err != nil {
			t.Fatal(err)
		}
		for name, with := range map[string]*[32]byte{"on": &shared, "off": nil} {
			p, _ := edge(dirA, with)
			_, until, ok := p.EarlierRouteKey()
			if knows(p, before) == tc.over || ok == tc.over || !knows(p, since) || until.Sub(p.RouteKeyEnd(at)).Abs() > time.Second {
				t.Errorf("with a key that has signed nothing for %v, the option %s: it counts: %v, others get it: %v, until %v", tc.since, name, knows(p, before), ok, until)
			}
		}
	}
	if knows(b, before) {
		t.Error("another edge goes by a key that is over")
	}
	earlier := routeTestPCSCF(t) // it reads the one file
	if kept, err := readRouteKey(filepath.Join(dirA, routeKeyFile)); err != nil || *kept != shared {
		t.Fatalf("%x %v", kept, err)
	}
	earlier.routeKey.Store(&shared)
	if !knows(earlier, since) || knows(earlier, before) {
		t.Error("an earlier version does not know the dialogs signed since, or knows more")
	}
	fresh := t.TempDir()
	if _, first := edge(fresh, &shared); !first {
		t.Error("a first start with route signing is not taken for one")
	}
	if p, first := edge(fresh, &shared); first || len(p.earlier.keys) != 0 {
		t.Error("the second start is taken for the first, or the shared key for an earlier one")
	}
	if err := os.WriteFile(filepath.Join(fresh, routeKeyFile), []byte("no key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, first := edge(fresh, &shared); first || !knows(p, since) {
		t.Error("with a damaged file the shared key is not used, or it is taken for a first start")
	}
	if kept, err := readRouteKey(filepath.Join(fresh, routeKeyFile)); err != nil || *kept != shared {
		t.Errorf("the damaged file holds %x now (%v)", kept, err)
	}
}
