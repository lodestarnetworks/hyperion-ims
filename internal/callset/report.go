package callset

import (
	"errors"
	"slices"
	"time"
)

// Report is what became of the calls.
type Report struct {
	Calls    int `json:"calls"`
	Answered int `json:"answered"`
	// Kept calls lasted until one of their phones hung up, with audio both ways,
	// and the other phone was told. A dropped one ended before that or had gone
	// silent: its people would have had to dial again.
	Kept        int            `json:"kept"`
	Dropped     int            `json:"dropped"`
	NotReleased int            `json:"not_released"` // lasted, but could not be ended properly
	Why         map[string]int `json:"why,omitempty"`
	Setup       *Spread        `json:"setup_ms,omitempty"`
	Transit     *Spread        `json:"transit_ms,omitempty"` // from one phone to the other, to the millisecond, 255 for more
	Whole       Part           `json:"whole"`
	Parts       []Part         `json:"parts"` // from the start, and from each mark on

	setup []float64
}

// Part is the audio of a part of the run, both directions of all calls.
type Part struct {
	From    string  `json:"from"`
	At      float64 `json:"at_seconds"`
	Dropped int     `json:"dropped_calls"`
	Due     uint64  `json:"packets_due"`
	Missed  uint64  `json:"missed_by_generator"` // too late or a failed socket write
	Sent    uint64  `json:"sent"`
	Heard   uint64  `json:"received"`
	Lost    uint64  `json:"lost"`
	Twice   uint64  `json:"received_twice"`
	Wrong   uint64  `json:"wrong"` // not what was sent, or from elsewhere
	// Gap is the longest time a phone heard nothing, one figure for each
	// direction of each call. 20 ms is no gap at all.
	Gap *Spread `json:"longest_gap_ms,omitempty"`
	// Gaps are those figures, for Join (Options.Raw).
	Gaps []float64 `json:"gaps_ms,omitempty"`

	// Reordered is a subset of Heard: unique packets that arrived behind
	// a later frame within the receiver's duplicate detection window.
	Reordered uint64 `json:"reordered"`
	// A nil pointer means one or more inputs lacked this measurement.
	LateByTransit *LateByTransit   `json:"late_by_transit,omitempty"`
	Diagnostics   *Diagnostics     `json:"diagnostics,omitempty"`
	Intervals     *PacketIntervals `json:"packet_intervals,omitempty"`
	Ingress       *Ingress         `json:"ingress,omitempty"`
	// FirstFresh measures from this mark to receipt of the first packet
	// sent after it in each direction. Both events must be in this part.
	// Only marked parts have this timing, and only with every direction of
	// every answered call represented. FreshSamples is for Join (Options.Raw).
	FreshDirections int       `json:"fresh_directions"`
	FirstFresh      *Spread   `json:"first_fresh_ms,omitempty"`
	FreshSamples    []float64 `json:"fresh_samples_ms,omitempty"`
	// FirstTimely adds a 60 ms transit limit and requires forward sequence
	// progress. The original FirstFresh remains comparable to earlier runs.
	TimelyDirections int       `json:"timely_directions,omitempty"`
	FirstTimely      *Spread   `json:"first_timely_ms,omitempty"`
	TimelySamples    []float64 `json:"timely_samples_ms,omitempty"`
}

// LateByTransit counts unique packets received after each delay from send
// time. A packet counts at every threshold it exceeded, in its send part.
// Missing packets and unsent frames are measured separately.
type LateByTransit struct {
	Over40MS  uint64 `json:"over_40_ms"`
	Over60MS  uint64 `json:"over_60_ms"`
	Over100MS uint64 `json:"over_100_ms"`
	Over150MS uint64 `json:"over_150_ms"`
}

func measuredPart(from string, at float64) Part {
	return Part{From: from, At: at, LateByTransit: &LateByTransit{}, Diagnostics: &Diagnostics{}}
}

// Older inputs have no counts. Keep the aggregate unknown if any are missing.
func (p *Part) addLate(c *LateByTransit) {
	if c == nil || p.LateByTransit == nil {
		p.LateByTransit = nil
		return
	}
	p.LateByTransit.Over40MS += c.Over40MS
	p.LateByTransit.Over60MS += c.Over60MS
	p.LateByTransit.Over100MS += c.Over100MS
	p.LateByTransit.Over150MS += c.Over150MS
}

// Spread is how a figure is spread over what was measured.
type Spread struct {
	P50 float64 `json:"p50"`
	P95 float64 `json:"p95"`
	P99 float64 `json:"p99"`
	Max float64 `json:"max"`
}

func spread(v []float64) *Spread {
	if len(v) == 0 {
		return nil
	}
	v = slices.Clone(v)
	slices.Sort(v)
	at := func(p int) float64 { return v[(len(v)*p+99)/100-1] } // nearest rank
	return &Spread{at(50), at(95), at(99), v[len(v)-1]}
}

func ms(ns int64) float64 { return float64(ns/int64(time.Microsecond)) / 1000 }

func (r *Run) report() Report {
	out := Report{Calls: len(r.calls), Why: map[string]int{}}
	out.Parts = append(out.Parts, measuredPart("start", 0))
	marks := r.marks.all()
	for _, m := range marks {
		out.Parts = append(out.Parts, measuredPart(m.label, float64(m.at/int64(time.Millisecond))/1000))
	}
	out.Whole.From = "start"
	if r.o.ObserveIngress {
		for i := range out.Parts {
			out.Parts[i].Ingress = &Ingress{}
			out.Parts[i].Intervals = &PacketIntervals{}
		}
	}
	var transit [transitBins]uint64
	for _, c := range r.calls {
		if c.failed != "" {
			out.Why["not answered: "+c.failed]++
			continue
		}
		out.Answered++
		out.setup = append(out.setup, ms(int64(c.setup)))
		switch {
		case c.lost != "":
			out.Dropped++
			out.Why["dropped: "+c.lost]++
			out.Parts[r.marks.part(c.lostAt)].Dropped++
		case c.left != "":
			out.NotReleased++
		default:
			out.Kept++
		}
		if c.left != "" {
			out.Why["not released: "+c.left]++
		}
		for _, f := range c.flows {
			end := f.closed.Load()
			f.rx.silence(end, &r.marks)
			if r.o.ObserveIngress && f.rx.any && end > f.rx.last {
				x := out.Parts[r.marks.part(end)].Intervals
				x.MaxTailNS = max(x.MaxTailNS, end-f.rx.last)
			}
			longest := int64(0)
			for i := range out.Parts {
				p := &out.Parts[i]
				var tx txPart
				var rx rxPart
				if i < len(f.tx) {
					tx = f.tx[i]
				}
				if i < len(f.rx.parts) {
					rx = f.rx.parts[i]
				}
				p.Due, p.Sent, p.Missed = p.Due+tx.due, p.Sent+tx.sent, p.Missed+tx.due-tx.sent
				lost := tx.sent - min(rx.received, tx.sent)
				p.Heard, p.Lost, p.Twice, p.Wrong = p.Heard+rx.received, p.Lost+lost, p.Twice+rx.twice, p.Wrong+rx.wrong
				p.Diagnostics.observe(f, &tx, &rx, i, marks, lost)
				p.Reordered += rx.reordered
				p.addLate(&rx.late)
				if x := p.Intervals; x != nil {
					x.MaxSendNS = max(x.MaxSendNS, tx.maxSend)
					x.SendPairs += tx.sendPairs
					if rx.intervals != nil {
						x.add(rx.intervals)
					}
				}
				if p.Ingress != nil {
					if rx.ingress == nil {
						// Timestamping unsupported or refused on this socket.
						p.Ingress.Unavailable += rx.received
						p.Ingress.LateUnknown += rx.late.Over60MS
					} else {
						p.Ingress.add(rx.ingress)
					}
				}
				// The sender marks the packet. Exclude backlog crossing the
				// next mark, and use the original nanosecond mark for timing.
				if i > 0 && rx.received > 0 && rx.firstSent >= marks[i-1].at && rx.firstHeard >= rx.firstSent &&
					(i == len(marks) || rx.firstHeard < marks[i].at) {
					p.FreshDirections++
					p.FreshSamples = append(p.FreshSamples, ms(rx.firstHeard-marks[i-1].at))
				}
				if i > 0 && rx.timelyAt > 0 && rx.timelyAt >= marks[i-1].at && (i == len(marks) || rx.timelyAt < marks[i].at) {
					p.TimelyDirections++
					p.TimelySamples = append(p.TimelySamples, ms(rx.timelyAt-marks[i-1].at))
				}
				if tx.due > 0 || rx.gap > 0 {
					p.Gaps = append(p.Gaps, ms(rx.gap))
				}
				longest = max(longest, rx.gap)
			}
			out.Whole.Gaps = append(out.Whole.Gaps, ms(longest))
			for i, n := range f.rx.transit {
				transit[i] += uint64(n)
			}
		}
	}
	out.finish()
	out.Transit = spreadOf(transit[:])
	if !r.o.Raw {
		out.Compact()
	}
	return out
}

// Compact drops per-direction samples after the summary has been calculated.
// Save the raw reports separately if they will be used in another Join.
func (r *Report) Compact() {
	r.Whole.Gaps = nil
	for i := range r.Parts {
		r.Parts[i].Gaps = nil
		r.Parts[i].FreshSamples = nil
		r.Parts[i].TimelySamples = nil
	}
}

// finish fills in what follows from the parts.
func (r *Report) finish() {
	r.Setup = spread(r.setup)
	w := &r.Whole
	w.LateByTransit = &LateByTransit{}
	w.Diagnostics = &Diagnostics{}
	w.Ingress = &Ingress{}
	w.Intervals = &PacketIntervals{}
	if len(r.Parts) == 0 {
		w.Ingress = nil
		w.Intervals = nil
	}
	for i := range r.Parts {
		p := &r.Parts[i]
		p.Gap = spread(p.Gaps)
		if i > 0 && p.FreshDirections == 2*r.Answered && len(p.FreshSamples) == p.FreshDirections {
			p.FirstFresh = spread(p.FreshSamples)
		} else {
			p.FreshSamples = nil
		}
		if i > 0 && p.TimelyDirections == 2*r.Answered && len(p.TimelySamples) == p.TimelyDirections {
			p.FirstTimely = spread(p.TimelySamples)
		} else {
			p.TimelySamples = nil
		}
		w.Reordered += p.Reordered
		w.addLate(p.LateByTransit)
		w.addDiagnostics(p.Diagnostics)
		w.addIngress(p.Ingress)
		w.addIntervals(p.Intervals)
		w.Dropped, w.Due, w.Missed, w.Sent = w.Dropped+p.Dropped, w.Due+p.Due, w.Missed+p.Missed, w.Sent+p.Sent
		w.Heard, w.Lost, w.Twice, w.Wrong = w.Heard+p.Heard, w.Lost+p.Lost, w.Twice+p.Twice, w.Wrong+p.Wrong
	}
	w.Gap = spread(w.Gaps)
}

// spreadOf is spread for counts by millisecond.
func spreadOf(bins []uint64) *Spread {
	var all uint64
	for _, n := range bins {
		all += n
	}
	if all == 0 {
		return nil
	}
	at := func(p uint64) float64 {
		var sum uint64
		for i, n := range bins {
			if sum += n; sum*100 >= all*p {
				return float64(i)
			}
		}
		return float64(len(bins) - 1)
	}
	return &Spread{at(50), at(95), at(99), at(100)}
}

// Join is the report of several generators that ran side by side, each with
// Options.Raw. Their marks have to be the same, in the same order. How long
// setup and transit took is not joined: each generator has its own clock.
func Join(reports ...Report) (Report, error) {
	if len(reports) == 0 {
		return Report{}, errors.New("no reports")
	}
	out := Report{Why: map[string]int{}}
	for _, p := range reports[0].Parts {
		part := measuredPart(p.From, p.At)
		if p.Intervals != nil {
			part.Intervals = &PacketIntervals{}
		}
		if p.Ingress != nil {
			part.Ingress = &Ingress{}
		}
		out.Parts = append(out.Parts, part)
	}
	out.Whole.From = "start"
	for _, r := range reports {
		if len(r.Parts) != len(out.Parts) {
			return Report{}, errors.New("the reports have different marks")
		}
		out.Calls, out.Answered, out.Kept = out.Calls+r.Calls, out.Answered+r.Answered, out.Kept+r.Kept
		out.Dropped, out.NotReleased = out.Dropped+r.Dropped, out.NotReleased+r.NotReleased
		for why, n := range r.Why {
			out.Why[why] += n
		}
		for i, p := range r.Parts {
			o := &out.Parts[i]
			if o.From != p.From {
				return Report{}, errors.New("the reports have different marks")
			}
			if p.Gap != nil && len(p.Gaps) == 0 {
				return Report{}, errors.New("a report lacks the figures of the single calls")
			}
			o.Dropped, o.Due, o.Missed, o.Sent = o.Dropped+p.Dropped, o.Due+p.Due, o.Missed+p.Missed, o.Sent+p.Sent
			o.Heard, o.Lost, o.Twice, o.Wrong = o.Heard+p.Heard, o.Lost+p.Lost, o.Twice+p.Twice, o.Wrong+p.Wrong
			o.Gaps = append(o.Gaps, p.Gaps...)
			o.Reordered += p.Reordered
			o.addLate(p.LateByTransit)
			o.addDiagnostics(p.Diagnostics)
			o.addIngress(p.Ingress)
			o.addIntervals(p.Intervals)
			o.TimelyDirections += p.TimelyDirections
			if len(p.TimelySamples) == p.TimelyDirections && p.TimelyDirections == 2*r.Answered {
				o.TimelySamples = append(o.TimelySamples, p.TimelySamples...)
			}
			o.FreshDirections += p.FreshDirections
			// Older reports may lack this optional measurement. Never
			// manufacture timing from a partial or inconsistent input.
			if len(p.FreshSamples) == p.FreshDirections && p.FreshDirections == 2*r.Answered {
				o.FreshSamples = append(o.FreshSamples, p.FreshSamples...)
			}
		}
		out.Whole.Gaps = append(out.Whole.Gaps, r.Whole.Gaps...)
	}
	out.finish()
	return out, nil
}
