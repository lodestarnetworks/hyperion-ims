package tas

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
)

func TestSessionStats(t *testing.T) {
	var s sessionStats
	t0 := time.Unix(1_800_000_000, 0)
	s.began(t0)
	s.began(t0)
	s.began(t0.Add(time.Second))
	if f := s.figures(t0.Add(2 * time.Second)); f.Total != 3 || f.Now != 3 || f.Peak != 3 || f.Peak5 != 3 || f.Rate != 1 || f.PeakRate != 2 || f.Rate5 != 2 {
		t.Fatalf("after three began: %+v", f)
	}
	s.ended(t0.Add(10 * time.Second))
	s.ended(t0.Add(10 * time.Second))
	s.ended(t0.Add(200 * time.Second))
	// Four minutes on: nothing in progress, but the last five minutes saw
	// three at once, and one was still up at 200 s.
	if f := s.figures(t0.Add(240 * time.Second)); f.Now != 0 || f.Peak != 3 || f.Peak5 != 3 || f.Rate != 0 || f.Rate5 != 2 {
		t.Fatalf("four minutes on: %+v", f)
	}
	// Six minutes on the start has left the window; the long call's end has not.
	if f := s.figures(t0.Add(360 * time.Second)); f.Peak5 != 1 || f.Rate5 != 0 || f.Peak != 3 || f.PeakRate != 2 || f.Total != 3 {
		t.Fatalf("six minutes on: %+v", f)
	}
	if f := s.figures(t0.Add(600 * time.Second)); f.Peak5 != 0 || f.Rate5 != 0 {
		t.Fatalf("ten minutes on: %+v", f)
	}
	s.ended(t0.Add(601 * time.Second)) // one end too many
	if f := s.figures(t0.Add(602 * time.Second)); f.Now != 0 {
		t.Fatalf("the count went below zero: %+v", f)
	}
}

// TestFreeSWITCHStatus: "status" and "show" answer in the layout
// monitoring written for FreeSWITCH reads. The expressions are the ones
// Lodestar's telemetry exporter and NOC collector use.
func TestFreeSWITCHStatus(t *testing.T) {
	ta := &TAS{Env: &core.Env{Started: time.Now().Add(-(26*time.Hour + 3*time.Minute + 4*time.Second))}}
	call, leg, mwi := ta.newDialog("call"), ta.newDialog("leg"), ta.newDialog("mwi")
	ta.track(call)
	ta.track(call) // tracked again: still one session
	ta.track(leg)
	ta.track(mwi)
	never := ta.newDialog("call") // set up and dropped without being reachable
	never.end("tas")

	status := ta.freeswitchStatus(time.Now())
	up := 0.0
	units := map[string]float64{"years": 365 * 86400, "days": 86400, "hours": 3600, "minutes": 60, "seconds": 1, "milliseconds": 0.001, "microseconds": 0.000001}
	line := ""
	for _, l := range strings.Split(status, "\n") {
		if strings.HasPrefix(l, "UP ") {
			line = l
		}
	}
	for _, m := range regexp.MustCompile(`([0-9]+) (years|days|hours|minutes|seconds|milliseconds|microseconds)`).FindAllStringSubmatch(line, -1) {
		n, _ := strconv.Atoi(m[1])
		up += float64(n) * units[m[2]]
	}
	if up < 93784 || up > 93790 {
		t.Errorf("uptime read back as %.0f s from %q, want 93784", up, line)
	}
	if !strings.Contains(line, " 1 days, 2 hours, 3 minutes, 4 seconds,") {
		t.Errorf("uptime line %q", line)
	}
	for name, re := range map[string]string{
		"since startup": `(?m)^2 session\(s\) since startup$`,
		"current":       `(?m)^2 session\(s\) - peak 2, last 5min 2\s*$`,
		"rate":          `(?m)^[0-9.]+ session\(s\) per Sec out of max 0, peak 2, last 5min 2\s*$`,
		"capacity":      `(?m)^0 session\(s\) max$`,
		"noc current":   `(\d+)\s+session\(s\)\s+-\s*peak\s+(\d+)`,
		"noc rate":      `(\d+)\s+session\(s\)\s+per\s+Sec`,
		"noc uptime":    `(?m)UP\s+(.+?)\s*$`,
	} {
		if !regexp.MustCompile(re).MatchString(status) {
			t.Errorf("%s: no match for %s in\n%s", name, re, status)
		}
	}

	for cmd, want := range map[string]string{
		"calls count":         "\n1 total.\n",
		"channels count":      "\n2 total.\n",
		"registrations count": "\n0 total.\n",
		"calls":               "\n1 total.\n",
	} {
		if got, ok := ta.freeswitchShow(cmd); !ok || got != want {
			t.Errorf("show %s: %q, %v", cmd, got, ok)
		}
	}
	if _, ok := ta.freeswitchShow("codec"); ok {
		t.Error("show codec was answered")
	}
	text, _ := ta.freeswitchShow("channels as json")
	var doc struct {
		RowCount int                 `json:"row_count"`
		Rows     []map[string]string `json:"rows"`
	}
	if err := json.Unmarshal([]byte(text), &doc); err != nil || doc.RowCount != 2 || len(doc.Rows) != 2 {
		t.Fatalf("show channels as json: %q (%v)", text, err)
	}
	for _, r := range doc.Rows {
		for k := range r {
			switch k {
			case "uuid", "direction", "created", "created_epoch", "state", "callstate":
			default:
				t.Errorf("a channel row carries %q: rows name no one", k)
			}
		}
	}
	if text, _ := ta.freeswitchShow("registrations as json"); text != `{"row_count":0}` {
		t.Errorf("show registrations as json: %q", text)
	}

	call.end("remote")
	call.end("remote")
	leg.end("tas")
	mwi.end("remote")
	if f := ta.Sessions(); f.Now != 0 || f.Total != 2 || f.Peak != 2 {
		t.Fatalf("after they ended: %+v", f)
	}
	if got, _ := ta.freeswitchShow("channels count"); got != "\n0 total.\n" {
		t.Errorf("channels after they ended: %q", got)
	}
}
