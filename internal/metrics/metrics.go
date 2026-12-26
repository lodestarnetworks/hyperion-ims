// Package metrics provides lock-light counters, Prometheus text exposition
// and per-minute history for the console charts.
//
// Label values often come from the network: a SIP method, a response code,
// a peer's result. A family therefore keeps at most MaxSeries label
// combinations, cleans every value (valid UTF-8, no NUL, at most
// maxLabel bytes), and counts a label named "method" by SIP method only
// for the methods it knows (SIPMethod). Counting never waits for a scrape:
// series that exist are found without a lock, and the exposition is
// rendered from a snapshot before anything is written to the client.
package metrics

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// MaxSeries is how many label combinations one family keeps. What comes
// after counts in one overflow series whose label values are all Overflow,
// so a stream of new values (a scan with made-up methods, a peer sending
// arbitrary result codes) cannot grow memory or the exposition without
// bound.
const MaxSeries = 2000

// Overflow is the label value of a family's overflow series (MaxSeries).
const Overflow = "overflow"

// maxLabel is the longest label value kept, in bytes.
const maxLabel = 128

// sipMethods are the methods a label named "method" is counted by (RFC 3261,
// 3262, 3265, 3311, 3428, 3515, 3903, 6086).
var sipMethods = map[string]bool{
	"INVITE": true, "ACK": true, "BYE": true, "CANCEL": true, "REGISTER": true, "OPTIONS": true, "PRACK": true, "UPDATE": true,
	"INFO": true, "REFER": true, "MESSAGE": true, "SUBSCRIBE": true, "NOTIFY": true, "PUBLISH": true,
}

// SIPMethod is the label value for a SIP method: the method itself when it
// is one this node knows, "other" for anything else. A proxy forwards
// methods it does not know (RFC 3261 §16), so the method is whatever the
// sender wrote and must not become a label of its own.
func SIPMethod(m string) string {
	if sipMethods[m] {
		return m
	}
	return "other"
}

// cleanLabel makes a label value safe to keep and to expose: valid UTF-8,
// no NUL (which separates values in a series key) and at most maxLabel
// bytes. Values that are already clean come back unchanged.
func cleanLabel(v string) string {
	if len(v) <= maxLabel && utf8.ValidString(v) && strings.IndexByte(v, 0) < 0 {
		return v
	}
	v = strings.ReplaceAll(strings.ToValidUTF8(v, "\uFFFD"), "\x00", "\uFFFD")
	if len(v) > maxLabel {
		cut := maxLabel
		for cut > 0 && !utf8.RuneStart(v[cut]) {
			cut--
		}
		v = v[:cut]
	}
	return v
}

// labelSet holds what a family needs to clean its label values.
type labelSet struct {
	names  []string
	method int // index of the label named "method", -1 when there is none
}

func newLabelSet(names []string) labelSet {
	ls := labelSet{names: names, method: -1}
	for i, n := range names {
		if n == "method" {
			ls.method = i
		}
	}
	return ls
}

// values returns the cleaned values for the family's labels (missing ones
// empty, extra ones dropped) and the key of their series. The caller's
// slice is not modified.
func (ls labelSet) values(in []string) ([]string, string) {
	out := in
	copied := len(in) != len(ls.names)
	if copied {
		out = make([]string, len(ls.names))
		copy(out, in)
	}
	for i := range ls.names {
		v := out[i]
		var c string
		if i == ls.method {
			c = SIPMethod(v)
		} else {
			c = cleanLabel(v)
		}
		if c != v {
			if !copied {
				out = append([]string(nil), in...)
				copied = true
			}
			out[i] = c
		}
	}
	return out, strings.Join(out, "\x00")
}

func (ls labelSet) overflow() ([]string, string) {
	vals := make([]string, len(ls.names))
	for i := range vals {
		vals[i] = Overflow
	}
	return vals, strings.Join(vals, "\x00")
}

// Counter is a monotonically increasing value.
type Counter struct{ v atomic.Uint64 }

// Inc adds one.
func (c *Counter) Inc() { c.v.Add(1) }

// Add adds n.
func (c *Counter) Add(n uint64) { c.v.Add(n) }

// Value returns the count.
func (c *Counter) Value() uint64 { return c.v.Load() }

// cseries is one counter of a family with its label values.
type cseries struct {
	Counter
	values []string
}

// Vec is a family of counters keyed by label values. The map of series is
// copied on write: counting a series that exists takes no lock, and a scrape
// reads a snapshot.
type Vec struct {
	name, help string
	labels     labelSet
	mu         sync.Mutex // serialises additions
	m          atomic.Pointer[map[string]*cseries]
}

// With returns the counter for label values (in label order).
func (v *Vec) With(values ...string) *Counter {
	vals, k := v.labels.values(values)
	if s := (*v.m.Load())[k]; s != nil {
		return &s.Counter
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	cur := *v.m.Load()
	if s := cur[k]; s != nil {
		return &s.Counter
	}
	if len(cur) >= MaxSeries {
		vals, k = v.labels.overflow()
		if s := cur[k]; s != nil {
			return &s.Counter
		}
	}
	// The series keeps its own copy: variadic arguments can be a slice
	// the caller reuses.
	s := &cseries{values: append([]string(nil), vals...)}
	next := make(map[string]*cseries, len(cur)+1)
	for key, x := range cur {
		next[key] = x
	}
	next[k] = s
	v.m.Store(&next)
	return &s.Counter
}

// Histogram tracks latency in fixed buckets (seconds).
type Histogram struct {
	name, help string
	labels     labelSet
	buckets    []float64
	mu         sync.Mutex // serialises additions
	m          atomic.Pointer[map[string]*hseries]
}

type hseries struct {
	values []string
	mu     sync.Mutex
	counts []uint64
	sum    float64
	n      uint64
}

// Observe records a duration.
func (h *Histogram) Observe(d time.Duration, values ...string) {
	s := d.Seconds()
	hs := h.series(values)
	hs.mu.Lock()
	for i, b := range h.buckets {
		if s <= b {
			hs.counts[i]++
		}
	}
	hs.sum += s
	hs.n++
	hs.mu.Unlock()
}

func (h *Histogram) series(values []string) *hseries {
	vals, k := h.labels.values(values)
	if hs := (*h.m.Load())[k]; hs != nil {
		return hs
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	cur := *h.m.Load()
	if hs := cur[k]; hs != nil {
		return hs
	}
	if len(cur) >= MaxSeries {
		vals, k = h.labels.overflow()
		if hs := cur[k]; hs != nil {
			return hs
		}
	}
	hs := &hseries{values: append([]string(nil), vals...), counts: make([]uint64, len(h.buckets))}
	next := make(map[string]*hseries, len(cur)+1)
	for key, x := range cur {
		next[key] = x
	}
	next[k] = hs
	h.m.Store(&next)
	return hs
}

// Registry holds every metric.
type Registry struct {
	mu     sync.Mutex
	vecs   []*Vec
	hists  []*Histogram
	gauges []gauge
	Series *Series
}

type gauge struct {
	name, help string
	f          func() float64
}

// NewRegistry creates a registry with 60 minutes of history.
func NewRegistry() *Registry { return &Registry{Series: NewSeries(60)} }

// Vec registers a counter family. A label named "method" holds a SIP
// method (SIPMethod).
func (r *Registry) Vec(name, help string, labels ...string) *Vec {
	v := &Vec{name: name, help: help, labels: newLabelSet(labels)}
	empty := map[string]*cseries{}
	v.m.Store(&empty)
	r.mu.Lock()
	r.vecs = append(r.vecs, v)
	r.mu.Unlock()
	return v
}

// Histogram registers a latency histogram, with marks from half a
// millisecond to five seconds (network round trips).
func (r *Registry) Histogram(name, help string, labels ...string) *Histogram {
	return r.HistogramOf(name, help, []float64{.0005, .001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5}, labels...)
}

// HistogramOf registers a histogram with its own marks, in seconds and
// rising: what people wait for is measured in seconds, not milliseconds.
func (r *Registry) HistogramOf(name, help string, buckets []float64, labels ...string) *Histogram {
	h := &Histogram{name: name, help: help, labels: newLabelSet(labels), buckets: buckets}
	empty := map[string]*hseries{}
	h.m.Store(&empty)
	r.mu.Lock()
	r.hists = append(r.hists, h)
	r.mu.Unlock()
	return h
}

// Gauge registers a value computed at scrape time.
func (r *Registry) Gauge(name, help string, f func() float64) {
	r.mu.Lock()
	r.gauges = append(r.gauges, gauge{name, help, f})
	r.mu.Unlock()
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// writeLabels writes name="value" pairs, without braces.
func writeLabels(b *bytes.Buffer, names, values []string) {
	for i, n := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		v := ""
		if i < len(values) {
			v = values[i]
		}
		b.WriteString(n)
		b.WriteString(`="`)
		_, _ = labelEscaper.WriteString(b, v)
		b.WriteByte('"')
	}
}

func labelText(names, values []string) string {
	if len(names) == 0 {
		return ""
	}
	var b bytes.Buffer
	b.WriteByte('{')
	writeLabels(&b, names, values)
	b.WriteByte('}')
	return b.String()
}

func sortedKeys[T any](m map[string]T) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// WriteProm writes Prometheus text exposition. It renders the whole page
// from snapshots first and holds no metric lock while it writes to w, so a
// client that stops reading cannot hold up the code that counts.
func (r *Registry) WriteProm(w io.Writer) {
	var b bytes.Buffer
	r.render(&b)
	_, _ = w.Write(b.Bytes())
}

func (r *Registry) render(b *bytes.Buffer) {
	r.mu.Lock()
	vecs, hists, gauges := append([]*Vec(nil), r.vecs...), append([]*Histogram(nil), r.hists...), append([]gauge(nil), r.gauges...)
	r.mu.Unlock()
	for _, v := range vecs {
		fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s counter\n", v.name, v.help, v.name)
		m := *v.m.Load()
		for _, k := range sortedKeys(m) {
			s := m[k]
			fmt.Fprintf(b, "%s%s %d\n", v.name, labelText(v.labels.names, s.values), s.Value())
		}
	}
	for _, h := range hists {
		fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s histogram\n", h.name, h.help, h.name)
		m := *h.m.Load()
		counts := make([]uint64, len(h.buckets))
		for _, k := range sortedKeys(m) {
			hs := m[k]
			hs.mu.Lock()
			copy(counts, hs.counts)
			sum, n := hs.sum, hs.n
			hs.mu.Unlock()
			var inner bytes.Buffer
			writeLabels(&inner, h.labels.names, hs.values)
			if inner.Len() > 0 {
				inner.WriteByte(',')
			}
			for i, le := range h.buckets {
				fmt.Fprintf(b, "%s_bucket{%sle=\"%g\"} %d\n", h.name, inner.Bytes(), le, counts[i])
			}
			fmt.Fprintf(b, "%s_bucket{%sle=\"+Inf\"} %d\n", h.name, inner.Bytes(), n)
			base := labelText(h.labels.names, hs.values)
			fmt.Fprintf(b, "%s_sum%s %g\n%s_count%s %d\n", h.name, base, sum, h.name, base, n)
		}
	}
	for _, g := range gauges {
		v := g.f()
		if math.IsNaN(v) {
			continue
		}
		fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s gauge\n%s %g\n", g.name, g.help, g.name, g.name, v)
	}
}

// Series keeps per-minute counts for console sparklines.
type Series struct {
	mu    sync.Mutex
	slots int
	start int64 // minute index of slot 0 of the window
	data  map[string][]int64
}

// NewSeries keeps n minutes.
func NewSeries(n int) *Series { return &Series{slots: n, data: map[string][]int64{}} }

func minuteNow() int64 { return time.Now().Unix() / 60 }

// Add counts n events for key in the current minute.
func (s *Series) Add(key string, n int64) {
	now := minuteNow()
	s.mu.Lock()
	s.advance(now)
	d := s.data[key]
	if d == nil {
		d = make([]int64, s.slots)
		s.data[key] = d
	}
	d[s.slots-1] += n
	s.mu.Unlock()
}

func (s *Series) advance(now int64) {
	last := s.start + int64(s.slots) - 1
	if s.start == 0 {
		s.start = now - int64(s.slots) + 1
		return
	}
	if now <= last {
		return
	}
	shift := int(now - last)
	for k, d := range s.data {
		if shift >= s.slots {
			s.data[k] = make([]int64, s.slots)
			continue
		}
		copy(d, d[shift:])
		for i := s.slots - shift; i < s.slots; i++ {
			d[i] = 0
		}
	}
	s.start = now - int64(s.slots) + 1
}

// Snapshot returns a copy of every series aligned to the current minute.
func (s *Series) Snapshot() map[string][]int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.advance(minuteNow())
	out := make(map[string][]int64, len(s.data))
	for k, d := range s.data {
		out[k] = append([]int64(nil), d...)
	}
	return out
}
