package app

import (
	"context"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// metric reads one sample from the registry's exposition: its value, and
// whether the line is there at all.
func metric(t *testing.T, a *App, line string) (int, bool) {
	t.Helper()
	var b strings.Builder
	a.Env.M.Reg.WriteProm(&b)
	m := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(line) + ` ([0-9]+)$`).FindStringSubmatch(b.String())
	if m == nil {
		return 0, false
	}
	n, _ := strconv.Atoi(m[1])
	return n, true
}

// TestFunctionCounters: a monitoring system can follow each function on
// its own. A call between two handsets is counted leg by leg at the
// P-CSCF and the S-CSCF, with the responses each heard and gave and the
// caller's wait for ringing; a monitoring OPTIONS from an address with no
// registration is a request, not a call that failed.
func TestFunctionCounters(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
	}

	// The probe: OPTIONS to the P-CSCF and to the I-CSCF, once each.
	// From an address of its own: the handsets here share 127.0.0.1.
	probe, err := ua.Listen("127.0.0.9:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(probe.Close)
	ping := func(dst string, want int) {
		t.Helper()
		// As the monitoring service sends it: a name that is no one's.
		m := proxy.NewRequest(sip.MethodOptions, "sip:ping@lodestar", "<sip:monitor@noc.test>;tag=p"+sip.NewTag(), "<sip:ping@lodestar>", sip.NewCallID("noc.test"), 1)
		res, err := probe.Do(ctx, m, netip.MustParseAddrPort(dst), nil)
		if err != nil || res.StatusCode != want {
			t.Fatalf("OPTIONS to %s: %v (%v), want %d", dst, res, err, want)
		}
	}
	ping("127.0.0.1:25060", 403)
	ping("127.0.0.1:24060", 404)
	for _, line := range []string{
		`ims_sessions_total{function="pcscf",leg="orig",result="not_registered"}`,
		`ims_sessions_total{function="icscf",leg="term",result="unknown"}`,
	} {
		if n, ok := metric(t, a, line); ok {
			t.Errorf("the monitoring OPTIONS was counted as a failed call: %s %d", line, n)
		}
	}
	for _, line := range []string{
		`ims_sip_requests_total{function="pcscf",method="OPTIONS"}`,
		`ims_sip_requests_total{function="icscf",method="OPTIONS"}`,
		`ims_sip_final_replies_total{function="pcscf",method="OPTIONS",class="4xx"}`,
		`ims_sip_final_replies_total{function="icscf",method="OPTIONS",class="4xx"}`,
	} {
		if n, _ := metric(t, a, line); n != 1 {
			t.Errorf("%s is %d, want 1", line, n)
		}
	}
	// An INVITE from there is a call that failed.
	inv := proxy.NewRequest(sip.MethodInvite, "tel:+447700900102", "<sip:monitor@noc.test>;tag=i"+sip.NewTag(), "<tel:+447700900102>", sip.NewCallID("noc.test"), 1)
	inv.Set(sip.HdrContact, "<sip:monitor@"+probe.Local().String()+">")
	if res, err := probe.Do(ctx, inv, netip.MustParseAddrPort("127.0.0.1:25060"), nil); err != nil || res.StatusCode != 403 {
		t.Fatalf("INVITE from an unregistered address: %v (%v)", res, err)
	}
	if n, _ := metric(t, a, `ims_sessions_total{function="pcscf",leg="orig",result="not_registered"}`); n != 1 {
		t.Errorf("an INVITE from an unregistered address counted %d times, want 1", n)
	}

	// Alice calls Bob, who rings and answers.
	dlg, res, err := alice.Call(ctx, "tel:+447700900102")
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	// With HX_METRICS_FIXTURE set, the metrics as they stand during the
	// call are written there, for the tests of programs that read them.
	if path := os.Getenv("HX_METRICS_FIXTURE"); path != "" {
		var b strings.Builder
		a.WriteMetrics(&b)
		if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var page strings.Builder
	a.FunctionMetrics(&page)
	for _, want := range []string{
		`ims_function_up{function="pcscf"} 1`, `ims_function_up{function="icscf"} 1`, `ims_function_up{function="scscf"} 1`,
		`ims_call_legs{function="pcscf",leg="orig",state="answered"} 1`,
		`ims_call_legs{function="scscf",leg="term",state="answered"} 1`,
		// Two handsets, each with its SIP and its telephone identity; no
		// policy sessions, as the test network has no PCRF.
		"ims_pcscf_identities 4", "ims_pcscf_rx_sessions 0",
	} {
		if !strings.Contains(page.String(), want+"\n") {
			t.Errorf("during the call the metrics page lacks %q", want)
		}
	}
	legs, _ := a.Calls.Legs()
	for _, k := range [][3]string{{"pcscf", "orig", "answered"}, {"pcscf", "term", "answered"}, {"scscf", "orig", "answered"}, {"scscf", "term", "answered"}} {
		if legs[k] != 1 {
			t.Errorf("legs in progress %v: %d, want 1 (all: %v)", k, legs[k], legs)
		}
	}
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if legs, _ := a.Calls.Legs(); len(legs) == 0 {
			break
		}
		if time.Now().After(deadline) {
			legs, _ := a.Calls.Legs()
			t.Fatalf("legs left after the call: %v", legs)
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, fl := range [][2]string{{"pcscf", "orig"}, {"pcscf", "term"}, {"scscf", "orig"}, {"scscf", "term"}} {
		for _, event := range []string{"started", "ringing", "answered", "ended"} {
			line := `ims_call_legs_total{function="` + fl[0] + `",leg="` + fl[1] + `",event="` + event + `"}`
			if n, _ := metric(t, a, line); n != 1 {
				t.Errorf("%s is %d, want 1", line, n)
			}
		}
		if n, _ := metric(t, a, `ims_call_legs_total{function="`+fl[0]+`",leg="`+fl[1]+`",event="failed"}`); n != 0 {
			t.Errorf("%s %s: %d failed legs", fl[0], fl[1], n)
		}
		if n, _ := metric(t, a, `ims_call_post_dial_delay_seconds_count{function="`+fl[0]+`",leg="`+fl[1]+`"}`); n != 1 {
			t.Errorf("%s %s: %d post-dial delays, want 1", fl[0], fl[1], n)
		}
	}
	// The P-CSCF heard a 180 and a 200 for each of its two INVITEs, and
	// answered both with a 200; the BYE passed it twice as well.
	for line, want := range map[string]int{
		`ims_sip_responses_total{function="pcscf",method="INVITE",class="2xx"}`:     2,
		`ims_sip_final_replies_total{function="pcscf",method="INVITE",class="2xx"}`: 2,
		`ims_sip_final_replies_total{function="pcscf",method="BYE",class="2xx"}`:    2,
		`ims_sip_final_replies_total{function="scscf",method="INVITE",class="2xx"}`: 2,
	} {
		if n, _ := metric(t, a, line); n != want {
			t.Errorf("%s is %d, want %d", line, n, want)
		}
	}
	if n, _ := metric(t, a, `ims_sip_responses_total{function="pcscf",method="INVITE",class="1xx"}`); n < 2 {
		t.Errorf("the P-CSCF heard %d provisional responses to INVITE, want the ringing of both legs", n)
	}
	// The unregistered INVITE above is the one call that failed at the
	// P-CSCF, and it never became a leg.
	if n, _ := metric(t, a, `ims_sessions_total{function="pcscf",leg="orig",result="not_registered"}`); n != 1 {
		t.Errorf("not_registered is %d after the call, want 1", n)
	}
	if t.Failed() {
		var b strings.Builder
		a.Env.M.Reg.WriteProm(&b)
		for _, l := range strings.Split(b.String(), "\n") {
			if strings.HasPrefix(l, "ims_sip_") || strings.HasPrefix(l, "ims_call_legs") || strings.HasPrefix(l, "ims_sessions") || strings.Contains(l, "post_dial_delay_seconds_count") {
				t.Log(l)
			}
		}
	}
}

// TestMonitoringPing: an OPTIONS addressed to the P-CSCF or the I-CSCF by
// one of its names (here an alias, as a monitoring system might use) is
// answered 200 by the function itself. The I-CSCF does not ask the HSS
// about it.
func TestMonitoringPing(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, _ := startIMS(t, hss, func(cfg *config.Config) {
		cfg.PCSCF.Aliases = append(cfg.PCSCF.Aliases, "noc-probe")
		cfg.ICSCF.Aliases = append(cfg.ICSCF.Aliases, "noc-probe")
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	probe, err := ua.Listen("127.0.0.9:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(probe.Close)
	ping := func(dst, ruri string) int {
		t.Helper()
		m := proxy.NewRequest(sip.MethodOptions, ruri, "<sip:monitor@noc.test>;tag=p"+sip.NewTag(), "<"+ruri+">", sip.NewCallID("noc.test"), 1)
		res, err := probe.Do(ctx, m, netip.MustParseAddrPort(dst), nil)
		if err != nil {
			t.Fatalf("OPTIONS %s to %s: %v", ruri, dst, err)
		}
		return res.StatusCode
	}
	for _, dst := range []string{"127.0.0.1:25060", "127.0.0.1:24060"} {
		if code := ping(dst, "sip:ping@noc-probe"); code != 200 {
			t.Errorf("OPTIONS for the node's alias at %s answered %d, want 200", dst, code)
		}
		if code := ping(dst, "sip:"+dst); code != 200 {
			t.Errorf("OPTIONS for the node's address at %s answered %d, want 200", dst, code)
		}
	}
	var b strings.Builder
	a.Env.M.Reg.WriteProm(&b)
	for _, l := range strings.Split(b.String(), "\n") {
		if strings.HasPrefix(l, "ims_diameter_requests_total") && strings.Contains(l, `command="LIR"`) {
			t.Errorf("the HSS was asked about a ping: %s", l)
		}
	}
	// A name that is not the node's goes on as before: the I-CSCF asks the HSS.
	if code := ping("127.0.0.1:24060", "sip:ping@elsewhere"); code != 404 {
		t.Errorf("OPTIONS for an unknown user at the I-CSCF answered %d, want 404", code)
	}
	if n, _ := metric(t, a, `ims_diameter_requests_total{app="Cx",command="LIR",result="experimental 5001"}`); n != 1 {
		var b strings.Builder
		a.Env.M.Reg.WriteProm(&b)
		for _, l := range strings.Split(b.String(), "\n") {
			if strings.HasPrefix(l, "ims_diameter_requests_total") {
				t.Log(l)
			}
		}
		t.Errorf("an OPTIONS for an unknown user made %d location queries, want 1", n)
	}
}
