package api

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/app"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
)

const lookupPath = "/api/v1/operations/lookup"
const lookupTestNumber = "+447700900123"

func TestLookupNumbers(t *testing.T) {
	for _, v := range []string{"07700900123", "(07700) 900-123", "447700900123", "0044 7700 900123", "+44 (0)7700-900123", " +44 7700 900123 "} {
		if got := lookupNumber(v); got != lookupTestNumber {
			t.Errorf("%q gave %q", v, got)
		}
	}
	for _, v := range []string{"tel:+447700900123", "sip:+447700900123@ims.test", "sip:447700900123@ims.test;user=phone", "tel:07700900123"} {
		if lookupIdentity(v) != lookupTestNumber {
			t.Errorf("unmatched identity %q", v)
		}
	}
	for _, v := range []string{"sip:447700900123@ims.test", "sip:x@447700900123", "tel:07700900123;phone-context=other", "sip:+447700900123:pass@ims.test", "tel:4477009001230"} {
		if lookupIdentity(v) == lookupTestNumber {
			t.Errorf("matched outside identity %q", v)
		}
	}
	for _, v := range []string{"", "*123#", "++447700900123", "+4407700900123", "0", "0770090012x", "00440071234567", "447700", "012345678901234567", "+00000000", "(07700900123", "07700900123\n", "tel:+447700900123"} {
		if lookupNumber(v) != "" {
			t.Errorf("accepted invalid %q", v)
		}
	}
	if lookupNumber("+1 202 555 0138") != "+12025550138" {
		t.Error("international number rejected")
	}
}

func lookupRequest(t *testing.T, ts *httptest.Server, key, body, path string, status int) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	res, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 16<<10))
	if err != nil || len(b) >= 16<<10 || res.StatusCode != status || !strings.Contains(res.Header.Get("Cache-Control"), "no-store") {
		t.Fatalf("status=%d wanted=%d length=%d err=%v", res.StatusCode, status, len(b), err)
	}
	return b
}

func TestOperationsLookup(t *testing.T) {
	const read, admin, trace = "hims_reader", "hims_operator", "hims_trace"
	s, ts, _ := testServerWith(t, func(c *config.Config) {
		c.Node.Name, c.Node.Site = "serving-1", "north"
		c.Security.APIKeys = []config.APIKey{
			{Name: "reader", Hash: hashKey(read), Scopes: []string{scopeRead}},
			{Name: "operator", Hash: hashKey(admin), Scopes: []string{scopeAdmin}},
			{Name: "trace", Hash: hashKey(trace), Scopes: []string{scopeTrace, scopeContent}},
		}
	})
	const body = `{"number":"07700 900123"}`
	lookupRequest(t, ts, "", body, lookupPath, 401)
	lookupRequest(t, ts, trace, body, lookupPath, 403)
	lookupRequest(t, ts, read, body, lookupPath+"?number=123", 400)
	for _, bad := range []string{"", "{}", body + body, body + strings.Repeat(" ", 1024),
		`{"number":"07700900123","number":"07700900124"}`, `{"number":"07700900123","raw":true}`,
		`{"number":447700900123}`, `{"Number":"+447700900123"}`, `{"number":"sip:private@ims.test"}`} {
		if bytes.Contains(lookupRequest(t, ts, read, bad, lookupPath, 400), []byte("private")) {
			t.Error("echoed sensitive input")
		}
	}
	var empty lookupReport
	if err := json.Unmarshal(lookupRequest(t, ts, read, body, lookupPath, 200), &empty); err != nil {
		t.Fatal(err)
	}
	if empty.LastCall != nil || empty.LastFailure != nil || empty.Registration.State != "not_registered" || empty.Change.State != "restricted" || len(empty.Faults) != 0 {
		t.Fatal("invented evidence on empty node")
	}
	a := s.App
	a.S.Reg.Save(registrar.Registration{IMPU: "tel:" + lookupTestNumber, IMPI: "private-login", Contacts: []*registrar.Contact{
		{URI: "sip:private-device@192.0.2.1", Expires: time.Now().Add(time.Hour)},
		{URI: "sip:private-gone@192.0.2.2", Expires: time.Now().Add(-time.Hour)},
	}})
	cfg := a.Env.Cfg().Clone()
	if _, err := a.Versions.Save(cfg, "private-admin", "private-baseline"); err != nil {
		t.Fatal(err)
	}
	cfg.Timers.Linger = config.D(52 * time.Second)
	cfg.Routing.Trunks = []config.Trunk{{ID: "private-trunk", Address: "192.0.2.21", Password: "private-password"}}
	version, err := a.Versions.Save(cfg, "private-operator", "private-change")
	if err != nil {
		t.Fatal(err)
	}
	a.Events.Emit(events.Event{Type: "reg.reject", Subject: "tel:" + lookupTestNumber, Text: "private failure"})
	a.Events.Emit(events.Event{Type: "rx.reject", Subject: "tel:+447700900124", Text: "private unrelated"})
	a.Events.Emit(events.Event{Type: "rx.reject", Subject: "tel:" + lookupTestNumber, Time: version.Time.Add(-3 * time.Minute)})
	a.Events.Emit(events.Event{Type: "rx.reject", Subject: "tel:" + lookupTestNumber, Time: version.Time.Add(time.Hour)})
	makeLeg := func(id, fn string) *calls.Call {
		return &calls.Call{Function: fn, Leg: "orig", CallID: id, Key: calls.Key(fn, id, "orig"), Caller: "sip:" + lookupTestNumber + "@ims.test", Callee: "tel:+447700900124", FromTag: "private-tag", Created: time.Now().UTC()}
	}
	failed := makeLeg("private-failure", "scscf")
	a.Calls.Start(failed)
	a.Calls.EndOwned(failed.Key, failed, 402, "private-reason", "ocs")
	var out lookupReport
	check := func(key string) []byte {
		t.Helper()
		raw := lookupRequest(t, ts, key, body, lookupPath, 200)
		for _, bad := range []string{"private", "7700900123", "7700900124", "192.0.2", "hims_", "ims.test", "recording", "media_stats", version.Hash} {
			if strings.Contains(string(raw), bad) {
				t.Fatalf("sensitive marker leaked: %q", bad)
			}
		}
		out = lookupReport{}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	check(admin)
	if r := out.Registration; r.State != "registered" || r.Contacts == nil || *r.Contacts != 1 || r.Node != "serving-1" || r.Site != "north" || r.Source != "local" {
		t.Fatalf("registration %+v", r)
	}
	if out.LastFailure == nil || !out.LastFailure.Latest || out.LastFailure.Step != "charging" || out.LastFailure.Code != 402 ||
		out.LastCall == nil || out.LastCall.Charging != "refused" || out.LastCall.Policy != "unknown" || out.LastCall.Media.State != "unknown" || out.LastCall.Media.FromCaller != nil {
		t.Fatal("incorrect refusal or missing-evidence treatment")
	}
	if out.Change.State != "near_failure" || out.Change.ID != version.ID || !out.Change.At.Equal(version.Time) ||
		out.Change.PreviousID != version.ID-1 || !slices.Equal(out.Change.Sections, []string{"routing", "timers"}) || out.Change.DuringAttempt ||
		len(out.Faults) != 2 || out.Faults[0].Step != "registration" || out.Faults[1].Step != "configuration" {
		t.Fatal("configuration or nearby number event not correlated")
	}
	raw := check(read)
	if out.Change.State != "restricted" || out.Change.ID != 0 || !out.Change.At.IsZero() || len(out.Faults) != 1 ||
		out.Change.PreviousID != 0 || out.Change.Sections != nil || bytes.Contains(raw, []byte("sections")) ||
		bytes.Contains(raw, []byte(version.Time.Format(time.RFC3339Nano))) || bytes.Contains(raw, []byte("configuration")) {
		t.Fatal("restricted configuration evidence was disclosed")
	}
	call, err := json.Marshal(apiCall{Path: lookupPath, Method: "POST", Body: []byte(body), Type: "application/json",
		User: "key:reader", Scopes: []string{scopeRead}, Version: apiCallVersion})
	if err != nil {
		t.Fatal(err)
	}
	forwarded, err := s.serveForwarded(t.Context(), "peer", call)
	if err != nil {
		t.Fatal(err)
	}
	reply := forwarded.(apiReply)
	var view lookupReport
	if reply.Status != 200 || json.Unmarshal(reply.Body, &view) != nil || view.Change.State != "restricted" ||
		view.Change.ID != 0 || !view.Change.At.IsZero() || view.Change.PreviousID != 0 || view.Change.Sections != nil ||
		bytes.Contains(reply.Body, []byte("sections")) || bytes.Contains(reply.Body, []byte("configuration")) {
		t.Fatal("forwarding disclosed a configuration change")
	}
	for _, offset := range []time.Duration{-time.Second, 16 * time.Minute} {
		view = lookupReport{LastCall: &lookupCall{At: version.Time.Add(offset)}}
		view.correlate(a, lookupTestNumber, true)
		if view.Change.State != "none" || view.Change.ID != 0 || !view.Change.At.IsZero() {
			t.Fatal("credited a future or stale change")
		}
	}
	start := time.Now().UTC()
	for _, fn := range []string{"pcscf", "scscf"} {
		c := makeLeg("private-live", fn)
		c.Created = start
		if fn == "pcscf" {
			c.RxInitial, c.Rx = "2001", true
			c.MediaStats = &media.Stats{FromCaller: media.DirStats{Packets: 55, Lost: 3, MaxGapMs: 81.25},
				FromCallee: media.DirStats{Packets: 18, MaxGapMs: 20.5}, Recording: "private.wav"}
		} else {
			c.Charged = true
		}
		a.Calls.Start(c)
		a.Calls.Answer(c.Key, "private-other")
		a.Calls.EndOwned(c.Key, c, 200, "private-phrase", "party")
	}
	// Neither a longer number nor a Call-ID containing the number is a match.
	other := makeLeg(lookupTestNumber, "pcscf")
	other.Caller, other.Callee = "177009001234", "tel:+447700900125"
	a.Calls.Start(other)
	a.Calls.EndOwned(other.Key, other, 503, "private-reason", "network")
	check(read)
	if out.LastFailure == nil || out.LastFailure.Latest || out.LastFailure.Code != 402 || out.LastCall == nil ||
		out.LastCall.State != "ended" || out.LastCall.Policy != "authorised" || out.LastCall.Charging != "initial_grant" ||
		out.LastCall.Media.State != "two_way" || *out.LastCall.Media.FromCaller != 55 || *out.LastCall.Media.FromCallee != 18 {
		t.Fatal("failed to separate earlier failure and latest call")
	}
	checkLookupMedia(t, out.LastCall.Media, map[string]any{
		"state": "two_way", "from_caller": 55., "from_callee": 18.,
		"lost_from_caller": 3., "lost_from_callee": 0., "max_gap_from_caller_ms": 81.25, "max_gap_from_callee_ms": 20.5,
	})
	var otherSide lookupReport
	if err := json.Unmarshal(lookupRequest(t, ts, read, `{"number":"07700900124"}`, lookupPath, 200), &otherSide); err != nil {
		t.Fatal(err)
	}
	if otherSide.LastCall == nil || otherSide.LastCall.Policy != "unknown" || otherSide.LastCall.Charging != "unknown" {
		t.Fatal("attributed the caller's policy or credit to the other phone")
	}
	// A later attempt reusing a Call-ID and caller tag cannot inherit
	// the previous answer, charging grant or relay evidence.
	reused := makeLeg("private-live", "pcscf")
	a.Calls.Start(reused)
	a.Calls.EndOwned(reused.Key, reused, 488, "private-reason", "network")
	check(read)
	if out.LastFailure == nil || !out.LastFailure.Latest || out.LastFailure.Step != "media negotiation" ||
		out.LastCall == nil || out.LastCall.Code != 488 || out.LastCall.Charging != "unknown" || out.LastCall.Policy != "unknown" || out.LastCall.Media.State != "unknown" {
		t.Fatal("reused call inherited evidence")
	}
	checkLookupMedia(t, out.LastCall.Media, map[string]any{"state": "unknown"})
}

// Compare the entire media object on the wire, including number types
// and the difference between a measured zero and an omitted field.
func checkLookupMedia(t *testing.T, m lookupMedia, want map[string]any) {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(got, want) {
		t.Fatalf("media %s, want %v", raw, want)
	}
}

func TestLookupMediaDirections(t *testing.T) {
	checkLookupMedia(t, packetEvidence(media.Stats{}), map[string]any{"state": "no_packets", "from_caller": 0., "from_callee": 0.})
	checkLookupMedia(t, packetEvidence(media.Stats{
		FromCaller: media.DirStats{Lost: 12, MaxGapMs: 600},
		FromCallee: media.DirStats{Packets: 1, MaxGapMs: 20},
	}), map[string]any{"state": "one_way", "from_caller": 0., "from_callee": 1.})
	for _, gap := range []float64{0, -1, 1e-7, 1e13, math.NaN(), math.Inf(1), math.Inf(-1)} {
		checkLookupMedia(t, packetEvidence(media.Stats{
			FromCaller: media.DirStats{Packets: 2, Lost: 1, MaxGapMs: gap},
			FromCallee: media.DirStats{Packets: 2, MaxGapMs: 0.000001},
		}), map[string]any{
			"state": "two_way", "from_caller": 2., "from_callee": 2.,
			"lost_from_caller": 1., "lost_from_callee": 0., "max_gap_from_callee_ms": 0.000001,
		})
	}
}

func TestLookupMediaMixedVersions(t *testing.T) {
	s, _, _ := testServer(t)
	now := time.Now().UTC()
	// An older edge reports loss but has no gap fields. The opposite
	// edge of the same answered call already reports both.
	var old media.Stats
	if err := json.Unmarshal([]byte(`{"from_caller":{"packets":100,"lost":0},"from_callee":{"packets":80,"lost":4}}`), &old); err != nil {
		t.Fatal(err)
	}
	newer := media.Stats{FromCaller: media.DirStats{Packets: 99, Lost: 1, MaxGapMs: 41.5}, FromCallee: media.DirStats{Packets: 84, MaxGapMs: 21}}
	const called = "+447700900124"
	leg := func(side string, stats *media.Stats) lookupLeg {
		return lookupLeg{node: "edge-" + side, Call: calls.Call{
			Function: "pcscf", Leg: side, Key: calls.Key("pcscf", "private", side), CallID: "private",
			Caller: "tel:" + lookupTestNumber, Callee: "tel:" + called, FromTag: "a", ToTag: "b",
			Created: now.Add(-time.Minute), State: "answered", MediaStats: stats,
		}}
	}
	orig, term := leg("orig", &old), leg("term", &newer)
	other := leg("orig", &newer)
	other.ToTag = "other-branch"
	oldWant := map[string]any{"state": "two_way", "from_caller": 100., "from_callee": 80., "lost_from_callee": 4.}
	newWant := map[string]any{"state": "two_way", "from_caller": 99., "from_callee": 84., "lost_from_caller": 1., "lost_from_callee": 0.,
		"max_gap_from_caller_ms": 41.5, "max_gap_from_callee_ms": 21.}
	for number, want := range map[string]map[string]any{lookupTestNumber: oldWant, called: newWant} {
		out := lookupReport{At: now}
		out.calls(s.App, number, []lookupLeg{term, orig, other})
		c := out.LastCall
		if c == nil || len(c.Path) != 2 || c.Path[0].Media == nil || c.Path[1].Media == nil {
			t.Fatal("incorrect selected call path")
		}
		checkLookupMedia(t, c.Media, want)
		checkLookupMedia(t, *c.Path[0].Media, oldWant)
		checkLookupMedia(t, *c.Path[1].Media, newWant)
	}
}

func TestLookupEvidenceStates(t *testing.T) {
	for input, want := range map[string]string{"": "unknown", "2001": "authorised", "experimental 5003": "rejected", "released": "released", "pending": "pending", "error": "error", "secret": "unknown"} {
		if got := lookupPolicy(&calls.Call{RxInitial: input}); got != want {
			t.Errorf("policy %s gave %s", input, got)
		}
	}
	if got := lookupPolicy(&calls.Call{RxInitial: "2001", RxUpdate: "released"}); got != "released" {
		t.Error("stale policy result")
	}
	for _, x := range []struct {
		up, down uint64
		state    string
	}{{1, 0, "one_way"}, {0, 3, "one_way"}, {2, 3, "two_way"}, {0, 0, "no_packets"}} {
		got := packetEvidence(media.Stats{FromCaller: media.DirStats{Packets: x.up}, FromCallee: media.DirStats{Packets: x.down}})
		if got.State != x.state || *got.FromCaller != x.up || *got.FromCallee != x.down {
			t.Fatal(x.state)
		}
	}
}

// The existing cluster fixture uses a pair of consecutive UDP ports.
func lookupPorts(t *testing.T) int {
	t.Helper()
	for range 12 {
		a, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		port := a.LocalAddr().(*net.UDPAddr).Port
		b, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port + 1})
		a.Close()
		if err == nil {
			b.Close()
			return port
		}
	}
	t.Fatal("no consecutive ephemeral UDP pair")
	return 0
}

func TestOperationsLookupReplica(t *testing.T) {
	first, ts := clusterServer(t, "ops-a", "north", lookupPorts(t), nil)
	second, _ := clusterServer(t, "ops-b", "south", lookupPorts(t), first)
	waitFor(t, "cluster link", func() bool { return first.App.Cluster.Alive("ops-b") && second.App.Cluster.Alive("ops-a") })
	second.App.S.Reg.Save(registrar.Registration{IMPU: "sip:" + lookupTestNumber + "@ims.test", IMPI: "private", Contacts: []*registrar.Contact{{URI: "sip:user@192.0.2.22", Expires: time.Now().Add(time.Hour)}}})
	waitFor(t, "replicated registration", func() bool { _, ok := first.App.S.Reg.Get("sip:" + lookupTestNumber + "@ims.test"); return ok })
	client := &client{t: t, base: ts.URL}
	if code, _ := client.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}); code != 200 {
		t.Fatal(code)
	}
	for _, target := range []string{"", "ops-b"} {
		req, _ := http.NewRequestWithContext(t.Context(), "POST", ts.URL+lookupPath, strings.NewReader(`{"number":"07700900123"}`))
		req.Header.Set("Cookie", client.cookie)
		req.Header.Set("X-Hyperion-CSRF", "1")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(hdrNode, target)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out lookupReport
		err = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") {
			t.Fatalf("status %d, error %v", resp.StatusCode, err)
		}
		expected, node := "replica", "ops-a"
		if target != "" {
			expected, node = "local", "ops-b"
		}
		if out.Node != node || out.Registration.Node != "ops-b" || out.Registration.Site != "south" || out.Registration.State != "registered" || out.Registration.Source != expected {
			t.Fatalf("wrong provenance from %s: %+v", out.Node, out.Registration)
		}
	}
}

func TestOperationsSavedPair(t *testing.T) {
	s, _, _ := testServer(t)
	a := s.App
	cfg := a.Env.Cfg().Clone()
	save := func() app.VersionInfo {
		t.Helper()
		v, err := a.Versions.Save(cfg, "private-author", "private-comment")
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	first := save()
	cfg.PCSCF.Unprotected = "allow"
	cfg.Timers.Linger = config.D(37 * time.Second)
	edited := save()
	// A later comment alone must not obscure the edit. A subsequent save
	// after the failed call must never provide its changed settings.
	same := save()
	cfg.Node.Site = "private-site"
	onlyOther := save()
	cfg.IMS.CountryCode = "49"
	latest := save()
	reportAt := func(at time.Time) lookupChange {
		out := lookupReport{At: latest.Time, LastCall: &lookupCall{At: at}}
		out.correlate(a, lookupTestNumber, true)
		return out.Change
	}
	if c := reportAt(first.Time); c.ID != first.ID || c.PreviousID != 0 || c.Sections != nil {
		t.Fatalf("invented predecessor: %+v", c)
	}
	if c := reportAt(same.Time); c.ID != edited.ID || c.PreviousID != first.ID || !slices.Equal(c.Sections, []string{"pcscf", "timers"}) {
		t.Fatalf("wrong comparison: %+v", c)
	}
	if c := reportAt(onlyOther.Time); c.ID != onlyOther.ID || c.PreviousID != same.ID || c.Sections == nil || len(c.Sections) != 0 {
		t.Fatalf("unlisted setting exposed: %+v", c)
	} else if raw, err := json.Marshal(c); err != nil || !bytes.Contains(raw, []byte(`"sections":[]`)) {
		t.Fatal("empty comparison must differ from unavailable")
	}
	// The last failure is earlier than the most recent call. Compare against
	// the failed attempt's own start/end even across an intervening save.
	leg := func(id, state string, start, end time.Time) lookupLeg {
		return lookupLeg{Call: calls.Call{Key: id, CallID: id, Function: "scscf", Leg: "orig", FromTag: "tag", Caller: lookupTestNumber, Callee: "+447700900456", Created: start, Ended: end, State: state}}
	}
	out := lookupReport{At: latest.Time}
	out.calls(a, lookupTestNumber, []lookupLeg{leg("first", "failed", first.Time, same.Time), leg("last", "ended", onlyOther.Time, latest.Time)})
	out.correlate(a, lookupTestNumber, true)
	if out.LastFailure == nil || out.LastFailure.Latest || out.Change.State != "near_failure" || out.Change.ID != edited.ID || !out.Change.DuringAttempt {
		t.Fatalf("wrong failed attempt timing: %+v", out.Change)
	}
	if c := reportAt(latest.Time.Add(15 * time.Minute)); c.ID != latest.ID || c.PreviousID != onlyOther.ID || !slices.Equal(c.Sections, []string{"ims"}) {
		t.Fatalf("lost inclusive window: %+v", c)
	}
	if c := reportAt(latest.Time.Add(15*time.Minute + 1)); c.ID != 0 || c.State != "none" {
		t.Fatalf("out of window: %+v", c)
	}
	altered := first
	altered.Size = app.MaxLookupVersionBytes + 1
	future := first
	future.Time = latest.Time
	for _, v := range []app.VersionInfo{altered, future, latest} {
		var c lookupChange
		c.compare(a.Versions, v, edited)
		if c.PreviousID != 0 || c.Sections != nil {
			t.Fatalf("compared incompatible versions: %+v", c)
		}
	}
	// Corrupt the older snapshot on disk. Its successor remains visible,
	// but no comparison or file error can appear in lookup results.
	path := filepath.Join(cfg.Data.Dir, "config", "000001.yaml")
	if err := os.WriteFile(path, bytes.Repeat([]byte("x"), first.Size), 0600); err != nil {
		t.Fatal(err)
	}
	if c := reportAt(edited.Time); c.ID != edited.ID || c.PreviousID != 0 || c.Sections != nil {
		t.Fatalf("unverified comparison: %+v", c)
	}
	// An apparently small index entry must not allow an unbounded disk read.
	if err := os.Truncate(path, app.MaxLookupVersionBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Versions.LoadForLookup(first.ID); err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("expected lookup size limit, got %v", err)
	}
	if c := reportAt(edited.Time); c.ID != edited.ID || c.PreviousID != 0 || c.Sections != nil {
		t.Fatalf("oversized comparison: %+v", c)
	}
}
