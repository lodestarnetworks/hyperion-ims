package callset

import "time"

// Diagnostics separates unsent frames from missing deliveries. Lateness
// compares the worker's attempt time to the original schedule, including
// frames it was already too late to send.
type Diagnostics struct {
	DeadlineMisses       uint64            `json:"deadline_misses"`
	WriteErrors          uint64            `json:"write_errors"`
	MaxAttemptLatenessMS float64           `json:"max_attempt_lateness_ms"`
	MissingBySendTime    MissingBySendTime `json:"missing_by_send_time"`
}

// MissingBySendTime groups sent but unheard frames by their embedded send
// time before the next mark. The first three counts are cumulative. The
// time says nothing about when or where a packet was dropped.
type MissingBySendTime struct {
	Within1MS       uint64 `json:"within_1_ms"`
	Within5MS       uint64 `json:"within_5_ms"`
	Within20MS      uint64 `json:"within_20_ms"`
	Earlier         uint64 `json:"earlier"`
	NoFollowingMark uint64 `json:"no_following_mark"`
	Unresolved      uint64 `json:"unresolved"`
}

func (d *Diagnostics) observe(f *flow, tx *txPart, rx *rxPart, part int, marks []mark, lost uint64) {
	d.DeadlineMisses += tx.due - tx.sent - tx.writeErrors
	d.WriteErrors += tx.writeErrors
	d.MaxAttemptLatenessMS = max(d.MaxAttemptLatenessMS, float64(tx.maxLateness)/float64(time.Millisecond))
	if lost == 0 {
		return
	}
	m := &d.MissingBySendTime
	if lost != 1 || rx.twice != 0 || !f.consistent() {
		m.Unresolved += lost
		return
	}
	frame := tx.packets.frame ^ rx.packets.frame
	sent := int64(tx.packets.sent ^ rx.packets.sent)
	// The worker advances one frame per slot even when it skips a send.
	// Require the recovered frame and timestamp to agree on that slot and
	// part. A concurrent mark can straddle the sender's part lookup.
	if f.every <= 0 || frame < tx.firstFrame || frame-tx.firstFrame >= tx.due || f.rx.alreadyHeard(frame) ||
		tx.firstDue < 0 || sent < tx.firstDue || uint64((sent-tx.firstDue)/f.every) != frame-tx.firstFrame ||
		(part > 0 && sent < marks[part-1].at) || (part < len(marks) && sent >= marks[part].at) {
		m.Unresolved++
		return
	}
	if part == len(marks) {
		m.NoFollowingMark++
		return
	}
	const ms = int64(time.Millisecond)
	before := marks[part].at - sent
	if before <= ms {
		m.Within1MS++
	}
	if before <= 5*ms {
		m.Within5MS++
	}
	if before <= 20*ms {
		m.Within20MS++
	} else {
		m.Earlier++
	}
}

// Within the receiver's window the candidate must still be absent.
func (r *receiver) alreadyHeard(n uint64) bool {
	return r.any && n <= r.highest && r.highest-n < window &&
		r.seen[n/64%uint64(len(r.seen))]&(1<<(n%64)) != 0
}

// An invalid arrival has no reliable send part. Also reject inconsistent
// parts elsewhere in the direction, e.g. a frame credited to the wrong part.
func (f *flow) consistent() bool {
	if f.rx.uncertain {
		return false
	}
	for i := range f.rx.parts {
		rx := &f.rx.parts[i]
		var tx txPart
		if i < len(f.tx) {
			tx = f.tx[i]
		}
		if rx.wrong != 0 || rx.received > tx.sent || (rx.received == tx.sent && rx.packets != tx.packets) {
			return false
		}
	}
	return true
}

func (p *Part) addDiagnostics(other *Diagnostics) {
	d := p.Diagnostics
	if d == nil || other == nil {
		p.Diagnostics = nil
		return
	}
	d.DeadlineMisses += other.DeadlineMisses
	d.WriteErrors += other.WriteErrors
	d.MaxAttemptLatenessMS = max(d.MaxAttemptLatenessMS, other.MaxAttemptLatenessMS)
	m, n := &d.MissingBySendTime, &other.MissingBySendTime
	m.Within1MS += n.Within1MS
	m.Within5MS += n.Within5MS
	m.Within20MS += n.Within20MS
	m.Earlier += n.Earlier
	m.NoFollowingMark += n.NoFollowingMark
	m.Unresolved += n.Unresolved
}
