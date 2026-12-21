package tas

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// sessionStats keeps the figures an application server is watched by: how
// many call dialogs there have been, how many at once, and how fast they
// begin. They are what FreeSWITCH's "status" command prints, so the event
// socket stand-in can answer it, and they are on the metrics page.
type sessionStats struct {
	mu       sync.Mutex
	total    uint64
	now      int
	peak     int
	peakRate int
	ring     [300]sessionSecond // the last five minutes, a second each
}

type sessionSecond struct {
	sec   int64
	most  int // the most dialogs at once during the second
	began int // how many began in it
}

// SessionFigures are the application server's call dialog counts.
type SessionFigures struct {
	Total    uint64 // since start
	Now      int    // in progress
	Peak     int    // the most at once since start
	Peak5    int    // and in the last five minutes
	Rate     int    // begun in the last whole second
	PeakRate int    // the most begun in one second since start
	Rate5    int    // and in the last five minutes
}

func (s *sessionStats) slot(sec int64) *sessionSecond {
	b := &s.ring[sec%int64(len(s.ring))]
	if b.sec != sec {
		*b = sessionSecond{sec: sec, most: s.now}
	}
	return b
}

func (s *sessionStats) began(at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total++
	s.now++
	if s.now > s.peak {
		s.peak = s.now
	}
	b := s.slot(at.Unix())
	b.began++
	if s.now > b.most {
		b.most = s.now
	}
	if b.began > s.peakRate {
		s.peakRate = b.began
	}
}

func (s *sessionStats) ended(at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// The second it ended in still had it: a long call that just ended
	// stays in the five-minute peak.
	s.slot(at.Unix())
	if s.now > 0 {
		s.now--
	}
}

func (s *sessionStats) figures(at time.Time) SessionFigures {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec := at.Unix()
	f := SessionFigures{Total: s.total, Now: s.now, Peak: s.peak, Peak5: s.now, PeakRate: s.peakRate}
	for _, b := range s.ring {
		if b.sec == 0 || b.sec > sec || sec-b.sec >= int64(len(s.ring)) {
			continue
		}
		if b.most > f.Peak5 {
			f.Peak5 = b.most
		}
		if b.began > f.Rate5 {
			f.Rate5 = b.began
		}
		if b.sec == sec-1 {
			f.Rate = b.began
		}
	}
	return f
}

// Sessions returns the call dialog counts.
func (t *TAS) Sessions() SessionFigures { return t.sessions.figures(time.Now()) }

// SessionCapacity is how many call dialogs with media there can be at
// once: the media server's ports, in use or free. 0 without media.
func (t *TAS) SessionCapacity() int {
	if m := t.Media(); m != nil {
		return m.Active() + m.FreePorts()
	}
	return 0
}

// freeswitchStatus answers "status" the way FreeSWITCH prints it, line for
// line, because monitoring written for FreeSWITCH reads those lines:
//
//	UP 0 years, 0 days, 3 hours, 12 minutes, 9 seconds, 120 milliseconds, 0 microseconds
//	... is ready
//	41 session(s) since startup
//	1 session(s) - peak 3, last 5min 1
//	0 session(s) per Sec out of max 500, peak 2, last 5min 1
//	500 session(s) max
//
// The units are always plural ("1 hours"): readers that expect FreeSWITCH's
// "1 hour" take either, and some only know the plural. Hyperion has no
// limit on sessions a second, so that maximum is the session capacity:
// no more can begin in a second than there are media ports.
func (t *TAS) freeswitchStatus(now time.Time) string {
	up := now.Sub(t.Started)
	if up < 0 {
		up = 0
	}
	const day = 24 * time.Hour
	years := up / (365 * day)
	up -= years * 365 * day
	days := up / day
	up -= days * day
	hours := up / time.Hour
	up -= hours * time.Hour
	minutes := up / time.Minute
	up -= minutes * time.Minute
	seconds := up / time.Second
	up -= seconds * time.Second
	millis := up / time.Millisecond
	up -= millis * time.Millisecond
	micros := up / time.Microsecond
	f := t.sessions.figures(now)
	max := t.SessionCapacity()
	var b strings.Builder
	fmt.Fprintf(&b, "UP %d years, %d days, %d hours, %d minutes, %d seconds, %d milliseconds, %d microseconds\n",
		years, days, hours, minutes, seconds, millis, micros)
	b.WriteString("Hyperion IMS application server (FreeSWITCH event socket stand-in) is ready\n")
	fmt.Fprintf(&b, "%d session(s) since startup\n", f.Total)
	fmt.Fprintf(&b, "%d session(s) - peak %d, last 5min %d \n", f.Now, f.Peak, f.Peak5)
	fmt.Fprintf(&b, "%d session(s) per Sec out of max %d, peak %d, last 5min %d \n", f.Rate, max, f.PeakRate, f.Rate5)
	fmt.Fprintf(&b, "%d session(s) max\n", max)
	return b.String()
}

// freeswitchShow answers "show calls|channels|registrations [count|as
// json]". A call is a dialog a caller set up with the application server;
// a channel is any of its call dialogs, the ones it makes included. Phones
// register with the registrars, not here, so there are no registrations.
// The rows name no one: an id, a direction and when it began.
func (t *TAS) freeswitchShow(what string) (string, bool) {
	fields := strings.Fields(what)
	if len(fields) == 0 {
		return "", false
	}
	type row struct {
		UUID         string `json:"uuid"`
		Direction    string `json:"direction"`
		Created      string `json:"created"`
		CreatedEpoch string `json:"created_epoch"`
		State        string `json:"state"`
		CallState    string `json:"callstate"`
	}
	var rows []row
	switch fields[0] {
	case "calls", "channels":
		t.dialogs.Range(func(_, v any) bool {
			d := v.(*dialog)
			switch {
			case d.kind == "call":
				rows = append(rows, row{d.id, "inbound", d.created.Format("2006-01-02 15:04:05"), fmt.Sprint(d.created.Unix()), "CS_EXECUTE", "ACTIVE"})
			case d.kind == "leg" && fields[0] == "channels":
				rows = append(rows, row{d.id, "outbound", d.created.Format("2006-01-02 15:04:05"), fmt.Sprint(d.created.Unix()), "CS_EXCHANGE_MEDIA", "ACTIVE"})
			}
			return true
		})
	case "registrations":
	default:
		return "", false
	}
	if len(fields) >= 3 && fields[1] == "as" && fields[2] == "json" {
		out := map[string]any{"row_count": len(rows)}
		if len(rows) > 0 {
			out["rows"] = rows
		}
		text, _ := json.Marshal(out)
		return string(text), true
	}
	return fmt.Sprintf("\n%d total.\n", len(rows)), true
}
