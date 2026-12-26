package tas

import (
	"slices"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// Places for running scripts. Every script process holds one from its
// start until it is reaped, and there are tas.scripts.max_running of them.
// Music, radio and hold lines keep theirs for as long as their callers
// listen, so on their own they could take every place and leave none for
// short services such as balance lines and star codes. So a number may
// have a cap of its own (tas.numbers[].max_running), and the last places
// (tas.scripts.reserve) are not given to a number while one of its scripts
// has been running for longer than scriptLongLived. Short services always
// find those free unless short scripts fill them. Calls to a subscriber's
// own line (incoming entries, such as a business line whose callers wait
// while the desk phone rings) and calls the event socket stand-in placed
// (alarm and ring-back calls, which take their place only once answered)
// may use the reserve: refusing them would turn away a caller or drop an
// answered call while places are free. They stay within max_running and
// their own cap.

// scriptLongLived is how long a number's script runs before the number
// counts as a long-running line.
const scriptLongLived = time.Minute

// scriptLine is what a script's place is counted under.
type scriptLine struct {
	key     string // the number entry, or "event socket"
	max     int    // the entry's own cap; 0: none
	reserve bool   // may use the places kept for short scripts
}

// eventSocketLine counts the scripts run on calls the event socket
// stand-in placed.
var eventSocketLine = scriptLine{key: "event socket", reserve: true}

// lineOf is the line a number entry's scripts are counted under: the
// entry as the configuration tells it from the others.
func lineOf(n config.ServiceNumber) scriptLine {
	key := n.Number
	if n.Incoming {
		key += " (incoming)"
	}
	if n.From != "" {
		key += " from " + n.From
	}
	return scriptLine{key: key, max: n.MaxRunning, reserve: n.Incoming}
}

type scriptPlace struct {
	line    string
	started time.Time
}

type scriptPlaces struct {
	mu      sync.Mutex
	running int
	lines   map[string][]*scriptPlace // each line's places, oldest first
}

// take gives a script of line one of total places, reserve of which are
// kept for short scripts. Without one it says which limit refused it.
func (p *scriptPlaces) take(line scriptLine, total, reserve int, now time.Time) (*scriptPlace, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	held := p.lines[line.key]
	switch {
	case p.running >= total:
		return nil, "tas.scripts.max_running"
	case line.max > 0 && len(held) >= line.max:
		return nil, "the number's max_running"
	case !line.reserve && p.running >= total-reserve && len(held) > 0 && now.Sub(held[0].started) > scriptLongLived:
		return nil, "tas.scripts.reserve"
	}
	if p.lines == nil {
		p.lines = map[string][]*scriptPlace{}
	}
	place := &scriptPlace{line: line.key, started: now}
	p.lines[line.key] = append(held, place)
	p.running++
	return place, ""
}

// release gives a place back.
func (p *scriptPlaces) release(place *scriptPlace) {
	p.mu.Lock()
	defer p.mu.Unlock()
	held := p.lines[place.line]
	i := slices.Index(held, place)
	if i < 0 {
		return
	}
	p.running--
	if held = slices.Delete(held, i, i+1); len(held) == 0 {
		delete(p.lines, place.line)
	} else {
		p.lines[place.line] = held
	}
}

// count is how many places are taken.
func (p *scriptPlaces) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.running
}
