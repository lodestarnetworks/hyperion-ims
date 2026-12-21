package routing

import (
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

func TestNumbers(t *testing.T) {
	n := Numbers{CountryCode: "44", NationalPrefix: "0", InternationalPrefix: "00"}
	for in, want := range map[string]string{
		"+44 7700 900123": "447700900123", "07700900123": "447700900123", "0044 20 7946 0567": "442079460567",
		"(020) 7946-0567": "442079460567", "999": "999", "112": "112", "+1 212 555 0100": "12125550100",
	} {
		if got := n.E164(in); got != want {
			t.Errorf("E164(%q) = %q, want %q", in, got, want)
		}
	}
	for _, c := range []struct{ e164, format, want string }{
		{"447700900123", "e164", "447700900123"}, {"447700900123", "plus", "+447700900123"},
		{"447700900123", "national", "07700900123"}, {"12125550100", "national", "0012125550100"},
		{"999", "plus", "999"}, {"999", "national", "999"},
	} {
		if got := n.Format(c.e164, c.format); got != c.want {
			t.Errorf("Format(%s, %s) = %s, want %s", c.e164, c.format, got, c.want)
		}
	}
}

func TestRules(t *testing.T) {
	tr := true
	c := config.Default()
	c.Routing.Trunks = []config.Trunk{{ID: "carrier-a", Enabled: true, Address: "a.example"}, {ID: "carrier-b", Enabled: true, Address: "b.example"}}
	c.Routing.OnNet = []string{"4477009"}
	c.Routing.Rules = []config.Rule{
		{ID: "block-premium", Enabled: true, Priority: 5, Match: config.Match{Prefixes: []string{"449"}}, Action: "reject", Code: 403, Reason: "Premium rate barred"},
		{ID: "emergency", Enabled: true, Priority: 1, Match: config.Match{Emergency: &tr}, Action: "route", Trunks: []string{"carrier-b"}},
		{ID: "intl", Enabled: true, Priority: 20, Match: config.Match{Direction: "originating", Number: `^(?:[2-9]|1)`}, Action: "route", Trunks: []string{"carrier-b", "carrier-a"}},
		{ID: "uk", Enabled: true, Priority: 10, Match: config.Match{Direction: "originating", Prefixes: []string{"44"}}, Action: "route", Trunks: []string{"carrier-a", "carrier-b"},
			Rewrite: &config.Rewrite{Pattern: `^44(\d+)$`, Replacement: "0$1"}},
		{ID: "office-hours", Enabled: true, Priority: 30, Match: config.Match{Direction: "inbound", Hours: "08:00-18:00", Days: []string{"mon", "tue", "wed", "thu", "fri"}}, Action: "voicemail"},
		{ID: "from-pbx", Enabled: true, Priority: 3, Match: config.Match{Source: []string{"192.0.2.0/24"}}, Action: "route", Trunks: []string{"carrier-a"}},
		{ID: "disabled", Enabled: false, Priority: 0, Action: "reject", Code: 500},
	}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	e := New(c, nil)
	check := func(q Request, wantRule, wantAction, wantNumber string) {
		t.Helper()
		d := e.Decide(&q)
		got := ""
		if d.Rule != nil {
			got = d.Rule.ID
		}
		if got != wantRule || d.Action != wantAction || (wantNumber != "" && d.Number != wantNumber) {
			t.Errorf("%+v: got rule %q action %s number %s; want %q %s %s", q, got, d.Action, d.Number, wantRule, wantAction, wantNumber)
		}
	}
	check(Request{Direction: "originating", Number: "442079460567"}, "uk", "route", "02079460567")
	check(Request{Direction: "originating", Number: "449098790000"}, "block-premium", "reject", "")
	check(Request{Direction: "originating", Number: "999", Emergency: true}, "emergency", "route", "")
	check(Request{Direction: "originating", Number: "12125550100"}, "intl", "route", "")
	check(Request{Direction: "originating", Number: "442079460567", Source: netip.MustParseAddr("192.0.2.7")}, "from-pbx", "route", "")
	monday10 := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	sunday10 := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	check(Request{Direction: "inbound", Number: "442079460567", When: monday10}, "office-hours", "voicemail", "")
	check(Request{Direction: "inbound", Number: "442079460567", When: sunday10}, "", "none", "")
	if !e.IsOnNet("447700900003") || e.IsOnNet("442079460567") {
		t.Fatal("on-net detection")
	}
	// Trunk state survives a reload.
	e.Trunk("carrier-a").Active.Add(3)
	if New(c, e).Trunk("carrier-a").Active.Load() != 3 {
		t.Fatal("trunk counters lost on reload")
	}
}

func TestValidationCatchesMistakes(t *testing.T) {
	c := config.Default()
	c.Routing.Rules = []config.Rule{{ID: "r1", Enabled: true, Action: "route", Trunks: []string{"nope"}, Match: config.Match{Number: "(["}}}
	c.Timers.NoResponse = config.D(time.Second)
	c.ApplyDefaults()
	err := c.Validate()
	p, ok := err.(config.Problems)
	if !ok || len(p) < 3 {
		t.Fatalf("expected several problems, got %v", err)
	}
}
