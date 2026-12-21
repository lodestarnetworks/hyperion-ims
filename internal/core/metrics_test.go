package core

import (
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
)

// TestCallMetrics: every leg is counted by function, leg and step, and the
// post-dial delay is taken once a leg, when it first rings.
func TestCallMetrics(t *testing.T) {
	m := NewMetrics()
	tb := calls.NewTable(10, "")
	m.ObserveCalls(tb)

	rang := calls.Key("pcscf", "a", "orig")
	tb.Start(&calls.Call{Key: rang, CallID: "a", Function: "pcscf", Leg: "orig", Created: time.Now().Add(-7 * time.Second)})
	tb.Early(rang)
	tb.Early(rang) // a 183 after the 180
	tb.Answer(rang, "x")
	tb.End(rang, 200, "", "caller")

	direct := calls.Key("pcscf", "b", "orig") // an announcement: answered at once
	tb.Start(&calls.Call{Key: direct, CallID: "b", Function: "pcscf", Leg: "orig"})
	tb.Answer(direct, "y")

	refused := calls.Key("accounts", "c", "orig")
	tb.Start(&calls.Call{Key: refused, CallID: "c", Function: "accounts", Leg: "orig"})
	tb.End(refused, 403, "Forbidden", "network")

	var b strings.Builder
	m.Reg.WriteProm(&b)
	text := b.String()
	for _, want := range []string{
		`ims_call_legs_total{function="pcscf",leg="orig",event="started"} 2`,
		`ims_call_legs_total{function="pcscf",leg="orig",event="ringing"} 1`,
		`ims_call_legs_total{function="pcscf",leg="orig",event="answered"} 2`,
		`ims_call_legs_total{function="pcscf",leg="orig",event="ended"} 1`,
		`ims_call_legs_total{function="accounts",leg="orig",event="started"} 1`,
		`ims_call_legs_total{function="accounts",leg="orig",event="failed"} 1`,
		`ims_call_post_dial_delay_seconds_count{function="pcscf",leg="orig"} 1`,
		// Seven seconds: past the six-second mark, within the eight.
		`ims_call_post_dial_delay_seconds_bucket{function="pcscf",leg="orig",le="6"} 0`,
		`ims_call_post_dial_delay_seconds_bucket{function="pcscf",leg="orig",le="8"} 1`,
		`ims_call_post_dial_delay_seconds_bucket{function="pcscf",leg="orig",le="+Inf"} 1`,
	} {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(text, `ims_call_post_dial_delay_seconds_count{function="accounts"`) {
		t.Error("a call refused before it rang has a post-dial delay")
	}
	if t.Failed() {
		t.Logf("\n%s", text)
	}
}

func TestResponseClass(t *testing.T) {
	for code, want := range map[int]string{100: "1xx", 183: "1xx", 200: "2xx", 302: "3xx", 404: "4xx", 503: "5xx", 603: "6xx", 0: "other", 700: "other"} {
		if got := ResponseClass(code); got != want {
			t.Errorf("%d is %q, want %q", code, got, want)
		}
	}
}
