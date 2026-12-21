// Package metrics provides lock-light counters, Prometheus text exposition
// and per-minute history for the console charts.
package metrics

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Counter is a monotonically increasing value.
type Counter struct{ v atomic.Uint64 }

// Inc adds one.
func (c *Counter) Inc() { c.v.Add(1) }

// Add adds n.
func (c *Counter) Add(n uint64) { c.v.Add(n) }

// Value returns the count.
func (c *Counter) Value() uint64 { return c.v.Load() }

// Vec is a family of counters keyed by label values.
type Vec struct {
	name, help string
	labels     []string
	mu         sync.RWMutex
	m          map[string]*Counter
}

// With returns the counter for label values (in label order).
func (v *Vec) With(values ...string) *Counter {
	k := strings.Join(values, "\x00")
	v.mu.RLock()
	c := v.m[k]
	v.mu.RUnlock()
	if c != nil {
		return c
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if c = v.m[k]; c == nil {
		c = &Counter{}
		v.m[k] = c
	}
	return c
}

// Histogram tracks latency in fixed buckets (seconds).
type Histogram struct {
	name, help string
	labels     []string
	buckets    []float64
	mu         sync.Mutex
	series     map[string]*hseries
}

type hseries struct {
	counts []uint64
	sum    float64
	n      uint64
}

// Observe records a duration.
func (h *Histogram) Observe(d time.Duration, values ...string) {
	s := d.Seconds()
	k := strings.Join(values, "\x00")
	h.mu.Lock()
	hs := h.series[k]
	if hs == nil {
		hs = &hseries{counts: make([]uint64, len(h.buckets))}
		h.series[k] = hs
	}
	for i, b := range h.buckets {
		if s <= b {
			hs.counts[i]++
		}
	}
	hs.sum += s
	hs.n++
	h.mu.Unlock()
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

// Vec registers a counter family.
func (r *Registry) Vec(name, help string, labels ...string) *Vec {
	v := &Vec{name: name, help: help, labels: labels, m: map[string]*Counter{}}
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
	h := &Histogram{name: name, help: help, labels: labels, series: map[string]*hseries{}, buckets: buckets}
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

func labelText(names []string, key string) string {
	if len(names) == 0 {
		return ""
	}
	vals := strings.Split(key, "\x00")
	var b strings.Builder
	b.WriteByte('{')
	for i, n := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		v := ""
		if i < len(vals) {
			v = vals[i]
		}
		b.WriteString(n)
		b.WriteString(`="`)
		b.WriteString(strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

// WriteProm writes Prometheus text exposition.
func (r *Registry) WriteProm(w io.Writer) {
	r.mu.Lock()
	vecs, hists, gauges := append([]*Vec(nil), r.vecs...), append([]*Histogram(nil), r.hists...), append([]gauge(nil), r.gauges...)
	r.mu.Unlock()
	for _, v := range vecs {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", v.name, v.help, v.name)
		v.mu.RLock()
		keys := make([]string, 0, len(v.m))
		for k := range v.m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(w, "%s%s %d\n", v.name, labelText(v.labels, k), v.m[k].Value())
		}
		v.mu.RUnlock()
	}
	for _, h := range hists {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s histogram\n", h.name, h.help, h.name)
		h.mu.Lock()
		keys := make([]string, 0, len(h.series))
		for k := range h.series {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			hs := h.series[k]
			base := labelText(h.labels, k)
			inner := strings.TrimSuffix(strings.TrimPrefix(base, "{"), "}")
			sep := ""
			if inner != "" {
				sep = ","
			}
			for i, b := range h.buckets {
				fmt.Fprintf(w, "%s_bucket{%s%sle=\"%g\"} %d\n", h.name, inner, sep, b, hs.counts[i])
			}
			fmt.Fprintf(w, "%s_bucket{%s%sle=\"+Inf\"} %d\n", h.name, inner, sep, hs.n)
			fmt.Fprintf(w, "%s_sum%s %g\n%s_count%s %d\n", h.name, base, hs.sum, h.name, base, hs.n)
		}
		h.mu.Unlock()
	}
	for _, g := range gauges {
		v := g.f()
		if math.IsNaN(v) {
			continue
		}
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n%s %g\n", g.name, g.help, g.name, g.name, v)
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
