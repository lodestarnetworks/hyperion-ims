package callset

import "time"

// Ingress divides unique arrivals by what the synthetic phone knew at
// read time. Samples + Unavailable + ClockErrors equals Heard. AlreadyLate,
// LateAfterArrival and LateUnknown partition LateByTransit.Over60MS.
// These are kernel receive timestamps, not relay processing timestamps.
// Delay after ingress includes the socket queue, scheduling and the read.
type Ingress struct {
	Samples            uint64  `json:"samples"`
	Unavailable        uint64  `json:"unavailable"`            // no usable timestamp
	ClockErrors        uint64  `json:"clock_errors"`           // clock mismatch or impossible ordering
	AlreadyLate        uint64  `json:"already_late"`           // over 60 ms by kernel arrival
	LateAfterArrival   uint64  `json:"late_after_arrival"`     // crossed 60 ms after kernel arrival
	LateUnknown        uint64  `json:"late_unknown"`           // late at read with no reliable timestamp
	Over60MSAtReceiver uint64  `json:"over_60_ms_at_receiver"` // over 60 ms after ingress alone
	MaxReceiverDelayMS float64 `json:"max_receiver_delay_ms"`
}

func (g *Ingress) add(h *Ingress) {
	g.Samples += h.Samples
	g.Unavailable += h.Unavailable
	g.ClockErrors += h.ClockErrors
	g.AlreadyLate += h.AlreadyLate
	g.LateAfterArrival += h.LateAfterArrival
	g.LateUnknown += h.LateUnknown
	g.Over60MSAtReceiver += h.Over60MSAtReceiver
	g.MaxReceiverDelayMS = max(g.MaxReceiverDelayMS, h.MaxReceiverDelayMS)
}

// Keep mixed or older runs unknown, including a single missing phase.
func (p *Part) addIngress(other *Ingress) {
	if p.Ingress == nil || other == nil {
		p.Ingress = nil
		return
	}
	p.Ingress.add(other)
}

// Compare both clock readings with the run origin, and with each other,
// across each blocking receive. Linux socket timestamps use realtime.
// Realtime steps, including a step before the read, must not be mistaken
// for latency. Smaller differences than this tolerance are unresolved.
const ingressTolerance = int64(250 * time.Microsecond)

type ingressInstant struct {
	mono int64 // elapsed since the monotonic origin
	wall int64 // Unix nanoseconds
}

func (c clock) instant() ingressInstant {
	t := time.Now()
	return ingressInstant{int64(t.Sub(c.zero)), t.UnixNano()}
}

func (v ingressInstant) agrees(origin int64) bool {
	if v.wall < origin || v.mono < 0 {
		return false
	}
	d := (v.wall - origin) - v.mono
	return d >= -ingressTolerance && d <= ingressTolerance
}

func (g *Ingress) observe(origin, sent, stamp int64, before, after ingressInstant) (int64, bool) {
	const limit = int64(60 * time.Millisecond)
	late := after.mono-sent > limit // same monotonic observation as LateByTransit
	switch {
	case stamp == 0:
		g.Unavailable++
	case origin <= 0 || !before.agrees(origin) || !after.agrees(origin) ||
		after.mono < before.mono || after.wall < before.wall ||
		!after.agreesSince(before) ||
		sent < 0 || stamp < origin || stamp > after.wall || stamp-origin < sent || stamp-origin > after.mono:
		g.ClockErrors++
	default:
		g.Samples++
		delay := after.mono - (stamp - origin)
		g.MaxReceiverDelayMS = max(g.MaxReceiverDelayMS, float64(delay)/float64(time.Millisecond))
		if delay > limit {
			g.Over60MSAtReceiver++
		}
		if late {
			if stamp-origin-sent > limit {
				g.AlreadyLate++
			} else {
				g.LateAfterArrival++
			}
		}
		return stamp - origin, true
	}
	if late {
		g.LateUnknown++
	}
	return 0, false
}

func (v ingressInstant) agreesSince(before ingressInstant) bool {
	d := (v.wall - before.wall) - (v.mono - before.mono)
	return d >= -ingressTolerance && d <= ingressTolerance
}
