package scscf

import (
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

type forkTestEdge struct{ proxy.Function }

func (forkTestEdge) Name() string { return "pcscf" }

func TestContactForkMarker(t *testing.T) {
	e := &proxy.Engine{Log: slog.Default()}
	edge := e.NewNode(forkTestEdge{}, proxy.NodeConfig{})
	l := &transport.Listener{Cfg: transport.ListenerConfig{Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:25060")}}
	edge.SetListeners([]*transport.Listener{l})
	local := "<" + l.URI("term", true) + ">"
	const peer = "<sip:term@other.test:25060;lr>"
	p := &contactPlan{multiple: true}
	path := []string{local, peer}
	marked := p.routes(e, path)
	if got := marked[0]; got != "<sip:term@127.0.0.1:25060;lr;pfork>" || path[0] != local || marked[1] != peer {
		t.Fatalf("unexpected Path change: stored=%q branch=%q", path, marked)
	}
	for _, other := range [][]string{nil, {peer}, {peer, local}, {"<sip:proxy@127.0.0.1:25060;lr>"}} {
		if got := p.routes(e, other); !slices.Equal(got, other) {
			t.Fatalf("changed nonlocal path: %q", got)
		}
	}
	p.multiple = false
	if !slices.Equal(p.routes(e, path), path) {
		t.Fatal("ordinary call gained a fork marker")
	}
	rec := &registrar.Record{Contacts: []*registrar.Contact{{Path: path, Expires: time.Now().Add(time.Hour)}}}
	b := &proxy.Branch{Req: &sip.Message{}, Local: true, Final: &sip.Message{StatusCode: 408}, CT: &txn.ClientTx{}}
	b.Req.Add(sip.HdrRoute, marked[0])
	if got := failedRegistrationPath(rec, []*proxy.Branch{b}); got != local {
		t.Fatalf("restoration lost the original registration path: %q", got)
	}
	b.Req.Set(sip.HdrRoute, forkRoute(peer))
	if got := failedRegistrationPath(rec, []*proxy.Branch{b}); got != "" {
		t.Fatal("unrelated failed edge credited to local registration")
	}
}

func TestContactBreadth(t *testing.T) {
	if sip.CanonicalName("mAx-BreadTh") != sip.HdrMaxBreadth || sip.ReasonPhrase(440) != "Max-Breadth Exceeded" {
		t.Fatal("missing canonical header or failure reason")
	}
	for _, tc := range []struct {
		values []string
		want   int
	}{
		{nil, 60}, {[]string{"1"}, 1}, {[]string{"005"}, 5}, {[]string{"99"}, 60},
		{[]string{strings.Repeat("9", 200)}, 60}, {[]string{"0"}, 0}, {[]string{""}, 0},
		{[]string{"5", "8"}, 0}, {[]string{"1,2"}, 0}, {[]string{"+5"}, 0}, {[]string{"12x"}, 0},
	} {
		m := &sip.Message{}
		for _, v := range tc.values {
			m.Add(sip.HdrMaxBreadth, v)
		}
		n, ok := incomingBreadth(m)
		if n != tc.want || ok != (tc.want != 0) {
			t.Errorf("%q: got %d valid=%v", tc.values, n, ok)
		}
	}
}

func TestContactPlan(t *testing.T) {
	contacts := []registrar.Contact{{URI: "a"}, {URI: "b", Q: "1"}, {URI: "c", Q: "0.4"}, {URI: "d", Q: "0.400"}, {URI: "e", Q: "0"}}
	m := &sip.Message{Method: sip.MethodInvite}
	m.Add(sip.HdrMaxBreadth, "2")
	p, ok := planContacts(m, contacts)
	if !ok {
		t.Fatal("unexpected invalid plan")
	}
	for _, want := range []string{"ab", "cd", "e", ""} {
		g, valid := p.nextGroup()
		got := ""
		for _, c := range g {
			got += c.URI
		}
		if !valid || got != want {
			t.Fatalf("got group %q valid=%v, want %q", got, valid, want)
		}
	}
	m.Set(sip.HdrMaxBreadth, "1")
	p, _ = planContacts(m, contacts)
	if _, valid := p.nextGroup(); valid {
		t.Fatal("partial parallel group despite insufficient breadth")
	}
	m.Add(sip.HdrRequestDisposition, "proxy")
	m.Add(sip.HdrRequestDisposition, "no-Recurse, No-FORK")
	p, _ = planContacts(m, contacts)
	if g, valid := p.nextGroup(); !valid || len(g) != 1 || g[0].URI != "a" || len(p.remaining) != 0 {
		t.Fatalf("no-fork left extra contacts: %+v %+v", g, p.remaining)
	}
	m.Method = sip.MethodMessage
	p, _ = planContacts(m, contacts)
	if g, valid := p.nextGroup(); !valid || len(g) != len(contacts) {
		t.Fatal("changed delivery for a non-INVITE")
	}
}

func TestContactFallback(t *testing.T) {
	for _, code := range []int{408, 480, 486, 500, 502, 503, 504} {
		if !retryContact(code) {
			t.Errorf("no fallback for %d", code)
		}
	}
	for _, code := range []int{180, 200, 302, 401, 403, 407, 440, 487, 600, 603, 604} {
		if retryContact(code) {
			t.Errorf("unexpected fallback for %d", code)
		}
	}
	now := time.Now()
	original := registrar.Contact{URI: "sip:phone@example.invalid", Since: now, Expires: now.Add(time.Minute), Path: []string{"<sip:term@edge.test;lr>"}}
	for _, tc := range []struct {
		change func(*registrar.Contact)
		keep   bool
	}{
		{func(c *registrar.Contact) { c.Expires = now.Add(time.Hour) }, true},
		{func(c *registrar.Contact) { c.Expires = now.Add(-time.Minute) }, false},
		{func(c *registrar.Contact) { c.Since = now.Add(time.Second) }, false},
		{func(c *registrar.Contact) { c.Path = []string{"<sip:term@new.test;lr>"} }, false},
		{func(c *registrar.Contact) { c.Params = ";video" }, false},
		{func(c *registrar.Contact) { c.Instance = "replacement" }, false},
	} {
		c := original
		tc.change(&c)
		p := &contactPlan{remaining: []registrar.Contact{original}}
		p.retainCurrent(&registrar.Record{Contacts: []*registrar.Contact{&c}})
		if (len(p.remaining) == 1) != tc.keep {
			t.Errorf("delayed binding %+v kept=%v", c, !tc.keep)
		}
	}
}
