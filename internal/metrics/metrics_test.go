package metrics

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// parseExposition checks Prometheus text format line by line and returns
// the samples: metric name with its labels, as written.
func parseExposition(t *testing.T, page string) map[string]map[string]string {
	t.Helper()
	if !utf8.ValidString(page) {
		t.Fatal("the exposition is not valid UTF-8")
	}
	out := map[string]map[string]string{}
	for n, line := range strings.Split(strings.TrimSuffix(page, "\n"), "\n") {
		if strings.HasPrefix(line, "# ") {
			continue
		}
		name := line
		labels := map[string]string{}
		if i := strings.IndexByte(line, '{'); i >= 0 {
			name = line[:i]
			rest := line[i+1:]
			for {
				eq := strings.Index(rest, `="`)
				if eq <= 0 {
					t.Fatalf("line %d: bad label in %q", n+1, line)
				}
				key := rest[:eq]
				rest = rest[eq+2:]
				var v strings.Builder
				closed := false
				for j := 0; j < len(rest); j++ {
					c := rest[j]
					if c == '\\' && j+1 < len(rest) {
						j++
						switch rest[j] {
						case '\\', '"':
							v.WriteByte(rest[j])
						case 'n':
							v.WriteByte('\n')
						default:
							t.Fatalf("line %d: bad escape in %q", n+1, line)
						}
						continue
					}
					if c == '"' {
						rest = rest[j+1:]
						closed = true
						break
					}
					if c == '\n' {
						t.Fatalf("line %d: raw newline in a label value", n+1)
					}
					v.WriteByte(c)
				}
				if !closed {
					t.Fatalf("line %d: unterminated label value in %q", n+1, line)
				}
				labels[key] = v.String()
				if strings.HasPrefix(rest, ",") {
					rest = rest[1:]
					continue
				}
				if !strings.HasPrefix(rest, "} ") {
					t.Fatalf("line %d: no value after the labels in %q", n+1, line)
				}
				line = name + rest[1:]
				break
			}
		}
		f := strings.Fields(line)
		if len(f) != 2 {
			t.Fatalf("line %d: %q is not name and value", n+1, line)
		}
		if _, err := strconv.ParseFloat(f[1], 64); err != nil {
			t.Fatalf("line %d: value %q: %v", n+1, f[1], err)
		}
		key := f[0]
		for _, k := range sortedKeys(labels) {
			key += "|" + k + "=" + labels[k]
		}
		out[key] = labels
	}
	return out
}

func page(r *Registry) string {
	var b strings.Builder
	r.WriteProm(&b)
	return b.String()
}

// TestMethodLabelIsBounded: requests with made-up methods, as a scan or an
// attack sends them before any authentication, are counted as "other"; the
// known methods keep their names, and the page stays valid.
func TestMethodLabelIsBounded(t *testing.T) {
	r := NewRegistry()
	req := r.Vec("ims_sip_requests_total", "x", "function", "method")
	rep := r.Vec("ims_sip_final_replies_total", "x", "function", "method", "class")
	rnd := rand.New(rand.NewPCG(1, 2))
	for i := 0; i < 20000; i++ {
		b := make([]byte, 1+rnd.IntN(64))
		for j := range b {
			b[j] = byte(rnd.IntN(256))
		}
		m := string(b)
		if i%3 == 0 {
			m = strings.Repeat("Q", 30000) + strconv.Itoa(i)
		}
		req.With("pcscf", m).Inc()
		rep.With("pcscf", m, "4xx").Inc()
	}
	req.With("pcscf", "\xff\xfeBAD").Inc()
	req.With("pcscf", "INVITE").Inc()
	req.With("scscf", "REGISTER").Add(2)
	req.With("pcscf", "invite").Inc() // methods are case-sensitive (RFC 3261 §7.1)
	samples := parseExposition(t, page(r))
	if n := len(*req.m.Load()); n != 3 {
		t.Fatalf("%d request series, want 3 (pcscf other, pcscf INVITE and scscf REGISTER)", n)
	}
	if n := len(*rep.m.Load()); n != 1 {
		t.Fatalf("%d reply series, want 1", n)
	}
	for _, want := range []string{
		"ims_sip_requests_total|function=pcscf|method=other",
		"ims_sip_requests_total|function=pcscf|method=INVITE",
		"ims_sip_requests_total|function=scscf|method=REGISTER",
		"ims_sip_final_replies_total|class=4xx|function=pcscf|method=other",
	} {
		if _, ok := samples[want]; !ok {
			t.Errorf("no sample %s", want)
		}
	}
	if got := req.With("pcscf", "anything").Value(); got != 20000+2 {
		t.Fatalf("other counted %d, want %d", got, 20000+2)
	}
	for _, m := range []string{"INVITE", "ACK", "BYE", "CANCEL", "REGISTER", "OPTIONS", "PRACK", "UPDATE", "INFO", "REFER", "MESSAGE", "SUBSCRIBE", "NOTIFY", "PUBLISH"} {
		if SIPMethod(m) != m {
			t.Errorf("%s is not counted under its name", m)
		}
	}
}

// TestLabelValuesAreCleaned: values that are not valid UTF-8, hold NUL or
// are very long cannot break the page or merge with other labels.
func TestLabelValuesAreCleaned(t *testing.T) {
	r := NewRegistry()
	v := r.Vec("ims_test_total", "x", "a", "b")
	v.With("x\x00y", "z").Inc() // NUL once separated values in the key
	v.With("x", "y\x00z").Inc()
	v.With("\xc3\x28", `quote " backslash \ newline`+"\n").Inc()
	v.With(strings.Repeat("é", 200), "long").Inc()
	v.With("only one value").Inc()
	h := r.Histogram("ims_test_seconds", "x", "peer")
	h.Observe(time.Millisecond, "\xff")
	samples := parseExposition(t, page(r))
	if n := len(*v.m.Load()); n != 5 {
		t.Fatalf("%d series, want 5", n)
	}
	found := 0
	for k, labels := range samples {
		if !strings.HasPrefix(k, "ims_test_total|") {
			continue
		}
		found++
		for name, val := range labels {
			if len(val) > maxLabel || strings.ContainsRune(val, 0) || !utf8.ValidString(val) {
				t.Errorf("label %s=%q was not cleaned", name, val)
			}
		}
		if len(labels) != 2 {
			t.Errorf("sample %s has %d labels", k, len(labels))
		}
	}
	if found != 5 {
		t.Fatalf("%d samples on the page, want 5", found)
	}
	if _, ok := samples["ims_test_total|a=only one value|b="]; !ok {
		t.Error("a missing label value is not written as empty")
	}
}

// TestSeriesCap: a family keeps MaxSeries label combinations; more go to
// one overflow series.
func TestSeriesCap(t *testing.T) {
	r := NewRegistry()
	v := r.Vec("ims_sessions_total", "x", "function", "result")
	h := r.Histogram("ims_diameter_request_duration_seconds", "x", "app", "command")
	for i := 0; i < MaxSeries+500; i++ {
		v.With("scscf", strconv.Itoa(i)).Inc()
		h.Observe(time.Millisecond, "Cx", strconv.Itoa(i))
	}
	if n := len(*v.m.Load()); n != MaxSeries+1 {
		t.Fatalf("%d series, want %d and the overflow series", n, MaxSeries)
	}
	if n := len(*h.m.Load()); n != MaxSeries+1 {
		t.Fatalf("%d histogram series, want %d and the overflow series", n, MaxSeries)
	}
	if got := v.With(Overflow, Overflow).Value(); got != 500 {
		t.Fatalf("overflow counted %d, want 500", got)
	}
	if got := v.With("scscf", "7").Value(); got != 1 {
		t.Fatalf("a series kept before the cap counts %d", got)
	}
	samples := parseExposition(t, page(r))
	if _, ok := samples["ims_sessions_total|function=overflow|result=overflow"]; !ok {
		t.Fatal("no overflow sample")
	}
	if _, ok := samples["ims_diameter_request_duration_seconds_count|app=overflow|command=overflow"]; !ok {
		t.Fatal("no overflow histogram sample")
	}
}

// TestHistogramPage keeps the histogram format: cumulative buckets, +Inf,
// sum and count, with and without labels.
func TestHistogramPage(t *testing.T) {
	r := NewRegistry()
	h := r.HistogramOf("ims_call_post_dial_delay_seconds", "x", []float64{1, 2}, "function", "leg")
	h.Observe(1500*time.Millisecond, "scscf", "orig")
	h.Observe(500*time.Millisecond, "scscf", "orig")
	plain := r.HistogramOf("ims_plain_seconds", "y", []float64{1})
	plain.Observe(3 * time.Second)
	got := page(r)
	for _, want := range []string{
		"# HELP ims_call_post_dial_delay_seconds x\n# TYPE ims_call_post_dial_delay_seconds histogram\n",
		`ims_call_post_dial_delay_seconds_bucket{function="scscf",leg="orig",le="1"} 1` + "\n",
		`ims_call_post_dial_delay_seconds_bucket{function="scscf",leg="orig",le="2"} 2` + "\n",
		`ims_call_post_dial_delay_seconds_bucket{function="scscf",leg="orig",le="+Inf"} 2` + "\n",
		`ims_call_post_dial_delay_seconds_sum{function="scscf",leg="orig"} 2` + "\n",
		`ims_call_post_dial_delay_seconds_count{function="scscf",leg="orig"} 2` + "\n",
		`ims_plain_seconds_bucket{le="1"} 0` + "\n",
		`ims_plain_seconds_bucket{le="+Inf"} 1` + "\n",
		"ims_plain_seconds_sum 3\nims_plain_seconds_count 1\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	parseExposition(t, got)
}

// stalled is a client that stops reading: every write blocks until release.
type stalled struct {
	release chan struct{}
	writing chan struct{}
	buf     bytes.Buffer
}

func (s *stalled) Write(b []byte) (int, error) {
	select {
	case s.writing <- struct{}{}:
	default:
	}
	<-s.release
	return s.buf.Write(b)
}

func blocks(f func()) bool {
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
		return false
	case <-time.After(2 * time.Second):
		return true
	}
}

// TestStalledScrapeDoesNotBlockCounting: a scrape whose client stops
// reading holds no metric lock, so counting new and known label sets and
// observing durations carry on (the SIP functions count every request).
func TestStalledScrapeDoesNotBlockCounting(t *testing.T) {
	r := NewRegistry()
	v := r.Vec("ims_sip_requests_total", "x", "function", "method")
	sessions := r.Vec("ims_sessions_total", "x", "function", "result")
	h := r.Histogram("ims_diameter_request_duration_seconds", "x", "app", "command")
	for i := 0; i < 500; i++ {
		sessions.With("scscf", fmt.Sprintf("r%03d%s", i, strings.Repeat("A", 100))).Inc()
	}
	v.With("pcscf", "INVITE").Inc()
	h.Observe(time.Millisecond, "Cx", "MAR")
	w := &stalled{release: make(chan struct{}), writing: make(chan struct{}, 1)}
	scraped := make(chan struct{})
	go func() { r.WriteProm(w); close(scraped) }()
	select {
	case <-w.writing:
	case <-time.After(5 * time.Second):
		t.Fatal("the scrape never wrote")
	}
	for name, f := range map[string]func(){
		"new label set":         func() { v.With("scscf", "MESSAGE").Inc() },
		"known label set":       func() { v.With("pcscf", "INVITE").Inc() },
		"new series of another": func() { sessions.With("pcscf", "new").Inc() },
		"histogram":             func() { h.Observe(time.Millisecond, "Cx", "MAR") },
		"new histogram series":  func() { h.Observe(time.Millisecond, "Sh", "UDR") },
		"second scrape":         func() { var b bytes.Buffer; r.WriteProm(&b) },
	} {
		if blocks(f) {
			t.Errorf("%s waits for the stalled scrape", name)
		}
	}
	close(w.release)
	<-scraped
	parseExposition(t, w.buf.String())
}

func BenchmarkWithExisting(b *testing.B) {
	r := NewRegistry()
	v := r.Vec("ims_sip_requests_total", "x", "function", "method")
	v.With("pcscf", "INVITE")
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			v.With("pcscf", "INVITE").Inc()
		}
	})
}
