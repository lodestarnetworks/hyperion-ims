package api

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// A call that left by another core, each part with its own node. A lookup on one
// of them shows it whole. When the other has failed, it says what is missing and
// that the failure came at the time of the call.
func TestLookupAcrossNodes(t *testing.T) {
	first, ts := clusterServer(t, "edge-a", "west", 26410, nil)
	second, _ := clusterServer(t, "core-b", "east", 26420, first)
	waitFor(t, "both nodes", func() bool {
		return first.App.Cluster.Alive("core-b") && second.App.Cluster.Alive("edge-a")
	})
	admin := &client{t: t, base: ts.URL}
	if code, _ := admin.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	_, made := admin.do("POST", "/api/v1/apikeys", map[string]any{"name": "reader", "scopes": []string{scopeRead}})
	reader, _ := made["key"].(string)
	start := time.Now().UTC()
	leg := func(s *Server, function, name string, change func(c *calls.Call)) {
		c := &calls.Call{Function: function, Leg: name, CallID: "private-call", Key: calls.Key(function, "private-call", name), Caller: "tel:" + lookupTestNumber,
			Callee: "tel:+442079460000", FromTag: "private-tag", Created: start}
		change(c)
		s.App.Calls.Start(c)
		s.App.Calls.Answer(c.Key, "private-other")
	}
	leg(first, "pcscf", "orig", func(c *calls.Call) { c.RxInitial, c.Rx = "2001", true })
	leg(second, "scscf", "orig", func(c *calls.Call) { c.Charged, c.Adopted = true, true })
	leg(second, "scscf", "exit", func(c *calls.Call) {
		c.MediaStats = &media.Stats{FromCaller: media.DirStats{Packets: 700}, FromCallee: media.DirStats{Packets: 650}, Recording: "private.wav"}
	})
	leg(second, "scscf", "term", func(c *calls.Call) { c.Guest = "edge-a" }) // not its own
	lookup := func() (out lookupReport) {
		t.Helper()
		raw := lookupRequest(t, ts, reader, `{"number":"07700 900123"}`, lookupPath, 200)
		if s := string(raw); strings.Contains(s, "private") || strings.Contains(s, "7700900123") || strings.Contains(s, "2079460000") {
			t.Fatalf("more than the report may say: %s", s)
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	parts := func(r lookupReport) (out []string) {
		if r.LastCall != nil {
			for _, p := range r.LastCall.Path {
				out = append(out, fmt.Sprintf("%s %s %s %s %s %v", p.Node, p.Site, p.Function, p.Leg, p.State, p.TakenOver))
			}
		}
		return out
	}
	out := lookup()
	if want := []string{"edge-a west pcscf orig answered false", "core-b east scscf orig answered true", "core-b east scscf exit answered false"}; !slices.Equal(parts(out), want) {
		t.Fatalf("path %q, want %q", parts(out), want)
	}
	if out.Servers == nil || out.Servers.Asked != 2 || out.Servers.Answered != 2 || out.LastCall.Policy != "authorised" || out.LastCall.Charging != "initial_grant" ||
		out.LastCall.Media.State != "two_way" || *out.LastCall.Path[2].Media.FromCaller != 700 {
		t.Errorf("evidence of both nodes: %+v, %+v", out.Servers, out.LastCall)
	}
	// Asked the other way round, by the node that has the rest.
	ans, err := second.legsHandler()(t.Context(), "edge-a", json.RawMessage(`{"number":"`+lookupTestNumber+`"}`))
	if r, ok := ans.(legsReply); err != nil || !ok || len(r.Legs) != 2 || len(r.TakenOver) != 1 || r.Legs[r.TakenOver[0]].Leg != "orig" {
		t.Errorf("legs of the other node: %+v, %v", ans, err)
	}
	for _, bad := range []string{`{}`, `{"number":"private"}`, `{"number":"07700900123"}`, `x`} {
		if _, err := second.legsHandler()(t.Context(), "edge-a", json.RawMessage(bad)); err == nil {
			t.Errorf("answered %s", bad)
		}
	}

	// The final answer is observed only by the charging leg. Verify
	// transport through the node RPC and the read-only HTTP projection.
	key := calls.Key("scscf", "private-call", "orig")
	if !second.App.Calls.OnCleanup(key, func(c *calls.Call) { c.RoFinal = "acknowledged"; c.RoOutstanding = true }) {
		t.Fatal("missing remote leg")
	}
	second.App.Calls.End(key, 200, "private detail", "caller")
	closed := lookup()
	if closed.LastCall == nil || len(closed.LastCall.Path) != 3 {
		t.Fatal("missing remote history")
	}
	seen := closed.LastCall.Path[1]
	if seen.State != "ended" || seen.CreditInitial != "granted" || seen.UsageFinal != "acknowledged" || !seen.UsageOutstanding ||
		closed.LastCall.Path[2].UsageFinal != "" || closed.LastCall.Path[0].PolicyInitial != "authorised" {
		t.Fatalf("remote report %+v", closed.LastCall)
	}

	second.App.Cluster.Stop()
	waitFor(t, "the loss of the other node", func() bool { return !first.App.Cluster.Alive("core-b") })
	out = lookup()
	if !slices.Equal(parts(out), []string{"edge-a west pcscf orig answered false"}) || out.Servers.Answered != 1 || !slices.Equal(out.Servers.Missing, []string{"core-b"}) ||
		!slices.ContainsFunc(out.Limits, func(l string) bool { return strings.HasPrefix(l, "No answer from core-b.") }) {
		t.Errorf("without the other node: %q, %+v, %q", parts(out), out.Servers, out.Limits)
	}
}

// A subscriber's number rings two outside numbers through a carrier at another
// core. The lookup shows one call, for the caller and for the subscriber: the one
// that was answered, not the number that rang in vain.
func TestLookupOfACallToSeveralNumbers(t *testing.T) {
	first, ts := clusterServer(t, "core-a", "west", 26430, nil)
	second, _ := clusterServer(t, "core-b", "east", 26440, first)
	waitFor(t, "both nodes", func() bool {
		return first.App.Cluster.Alive("core-b") && second.App.Cluster.Alive("core-a")
	})
	admin := &client{t: t, base: ts.URL}
	if code, _ := admin.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	_, made := admin.do("POST", "/api/v1/apikeys", map[string]any{"name": "reader", "scopes": []string{scopeRead}})
	reader, _ := made["key"].(string)
	const caller, called, member, one, two = "tel:" + lookupTestNumber, "tel:+447700900124", "tel:+447700900125", "tel:+442079460001", "tel:+442079460002"
	call, start := "call", time.Now().UTC().Add(-time.Minute)
	leg := func(s *Server, name, id, within, from, to string, code int) {
		start = start.Add(time.Millisecond)
		c := &calls.Call{Function: "scscf", Leg: name, CallID: call, Key: calls.Key("scscf", call, name+id), Caller: from, Callee: to, FromTag: "a", Created: start}
		if within != "" {
			c.Within = calls.Key("scscf", call, within)
		}
		s.App.Calls.Start(c)
		if code != 200 {
			s.App.Calls.End(c.Key, code, "", "network")
			return
		}
		s.App.Calls.Answer(c.Key, "b")
	}
	shows := func(numbers map[string][]string) {
		t.Helper()
		for number, want := range numbers {
			var out lookupReport
			if err := json.Unmarshal(lookupRequest(t, ts, reader, `{"number":"`+number+`"}`, lookupPath, 200), &out); err != nil {
				t.Fatal(err)
			}
			var got []string
			if out.LastCall != nil {
				for _, p := range out.LastCall.Path {
					got = append(got, p.Node+" "+p.Leg+" "+p.State)
				}
			}
			if out.LastCall == nil || out.LastCall.State != "answered" || out.LastFailure != nil || !slices.Equal(got, want) {
				t.Errorf("%s: the last call %+v, the last failure %+v, path %q; want %q", number, out.LastCall, out.LastFailure, got, want)
			}
		}
	}
	leg(first, "orig", "", "", caller, called, 200)
	leg(first, "orig", "-2", "orig", called, two, 200)
	leg(first, "orig", "-1", "orig", called, one, 487)
	leg(second, "exit", "-2", "", called, two, 200)
	leg(second, "exit", "-1", "", called, one, 487)
	shows(map[string][]string{
		lookupTestNumber: {"core-a orig answered", "core-a orig answered"},
		"+447700900124":  {"core-a orig answered", "core-a orig answered", "core-b exit answered"},
	})
	// One of the numbers is a subscriber's who has several of his own. Those come to
	// nothing, and another number answers.
	call = "call-2"
	leg(first, "orig", "", "", caller, called, 200)
	leg(first, "orig", "-1", "orig", called, two, 200)
	leg(first, "orig", "-2", "orig", called, member, 487)
	leg(first, "orig", "-3", "orig-2", member, one, 487)
	shows(map[string][]string{lookupTestNumber: {"core-a orig answered", "core-a orig answered"}, "+447700900124": {"core-a orig answered", "core-a orig answered"}})
}

// A node lost at the time of a call is named beside it, once, and one lost at
// another time is not.
func TestLookupNamesLostNodes(t *testing.T) {
	s, _, _ := testServerWith(t, func(*config.Config) {})
	start := time.Now().UTC().Add(-time.Minute)
	event := func(node, state string, at time.Time) {
		s.App.Env.Emit("cluster.member", "cluster", node, "x", map[string]any{"state": state, "was": "alive"})
	}
	event("edge-b", "dead", start)
	event("edge-b", "dead", start)
	event("core-c", "left", start)
	out := lookupReport{}
	out.lostNodes(s.App, time.Now().Add(-time.Second), time.Now(), []lookupPart{{TakenOver: true}})
	if len(out.Faults) != 1 || out.Faults[0].Step != "cluster" || !strings.Contains(out.Faults[0].Summary, " edge-b ") || !strings.Contains(out.Faults[0].Action, "took a part") {
		t.Errorf("faults %+v", out.Faults)
	}
	out = lookupReport{}
	if out.lostNodes(s.App, start.Add(-time.Hour), start.Add(-50*time.Minute), nil); len(out.Faults) != 0 {
		t.Errorf("a loss long after the call: %+v", out.Faults)
	}
}
