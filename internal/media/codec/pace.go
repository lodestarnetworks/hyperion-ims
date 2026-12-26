package codec

import "time"

// Pace limits the audio one stream has decoded to a little more than the
// time that passes (a quarter more, for a sender whose clock runs fast),
// after a burst of up to two seconds (what a network can hold back and
// release at once). Every packet counts as at least the shortest frame
// (Opus's 2.5 ms). A party sending packets faster than their audio plays
// would otherwise have the process decode, and translate, as much audio as
// it likes, on the CPU every call shares. The zero Pace starts with the
// whole burst; a Pace is not safe for concurrent use.
type Pace struct {
	avail time.Duration
	last  time.Time
}

const (
	paceBurst = 2 * time.Second
	paceMin   = 2500 * time.Microsecond
)

// Allow reports whether a packet arriving at now may be decoded.
func (p *Pace) Allow(now time.Time) bool {
	switch d := now.Sub(p.last); {
	case p.last.IsZero():
		p.avail, p.last = paceBurst, now
	case d > 0:
		p.avail, p.last = min(p.avail+d+d/4, paceBurst), now
	}
	return p.avail > 0
}

// Spend takes what one packet gave (samples at rate per second) from the
// budget.
func (p *Pace) Spend(samples, rate int) {
	p.avail -= max(time.Duration(samples)*time.Second/time.Duration(max(rate, 1)), paceMin)
}
