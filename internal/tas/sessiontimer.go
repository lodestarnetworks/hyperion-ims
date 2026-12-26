package tas

import (
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Session timers (RFC 4028) on the calls the application server answers
// itself: voicemail, announcements, conferences, fax. A caller that asks
// for one gets it, with the refreshing left to whoever the request names
// (the caller, unless it asks otherwise), and a call whose refresh never
// comes is ended, so that a phone which vanished does not hold a mailbox
// or a conference seat for ever. Calls the server only passes on carry
// the parties' own timers untouched.

const minSE = 90 // seconds: the smallest interval accepted (RFC 4028 §4)

// TimerUnit is the length of a second of session timer (tests shorten it).
var TimerUnit = time.Second

// sessionExpires reads a Session-Expires header.
func sessionExpires(m *sip.Message) (secs int, refresher string, ok bool) {
	v := m.Get(sip.HdrSessionExpires)
	if v == "" {
		return 0, "", false
	}
	first, params, _ := strings.Cut(v, ";")
	n, err := strconv.Atoi(strings.TrimSpace(first))
	if err != nil || n <= 0 {
		return 0, "", false
	}
	for _, p := range strings.Split(params, ";") {
		k, val, _ := strings.Cut(strings.TrimSpace(p), "=")
		if strings.EqualFold(k, "refresher") {
			refresher = strings.ToLower(strings.TrimSpace(val))
		}
	}
	return n, refresher, true
}

// timerTooSmall refuses an INVITE whose interval is under the minimum
// (422 with Min-SE); true when it did.
func (t *TAS) timerTooSmall(r *proxy.Request) bool {
	secs, _, ok := sessionExpires(r.In)
	if !ok || secs >= minSE {
		return false
	}
	r.Reply(422, "Session Interval Too Small", []sip.Header{{Name: sip.HdrMinSE, Value: strconv.Itoa(minSE)}})
	return true
}

// timerAnswer writes the session timer into our 2xx to a request that
// asks for one, and arms it.
func (d *dialog) timerAnswer(req, resp *sip.Message) {
	secs, refresher, ok := sessionExpires(req)
	if !ok || secs < minSE || !req.HasOption(sip.HdrSupported, "timer") {
		d.timerStop()
		return
	}
	if refresher != "uas" {
		refresher = "uac"
	} else if !strings.Contains(strings.ToUpper(req.Get(sip.HdrAllow)), "UPDATE") {
		// Asked to refresh ourselves by a party that takes no UPDATE: no
		// timer for this session, and the party refreshes if it cares.
		d.timerStop()
		return
	}
	resp.Set(sip.HdrSessionExpires, strconv.Itoa(secs)+";refresher="+refresher)
	if refresher == "uac" {
		resp.Add(sip.HdrRequire, "timer")
	}
	d.timerArm(secs, refresher == "uas")
}

func (d *dialog) timerStop() {
	d.mu.Lock()
	d.seGen++
	d.mu.Unlock()
}

// timerArm starts the interval again: with weRefresh the server sends an
// UPDATE at half of it; otherwise it waits for the other party's refresh
// and ends the call when the interval passes without one.
func (d *dialog) timerArm(secs int, weRefresh bool) {
	d.mu.Lock()
	d.seGen++
	gen := d.seGen
	d.mu.Unlock()
	current := func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.seGen == gen
	}
	interval := time.Duration(secs) * TimerUnit
	// A panic here ends this timer only, logged and counted. One in the
	// hang-up's end hooks comes once the dialog has ended (finish).
	safe.Go(d.t.Log, "tas session timer", func() {
		if !weRefresh {
			select {
			case <-d.ended:
			case <-time.After(interval):
				if current() {
					d.t.Log.Info("session timer expired without a refresh; ending the call", "call", d.callID)
					d.hangup(`SIP;cause=408;text="Session timer expired"`)
				}
			}
			return
		}
		for {
			select {
			case <-d.ended:
				return
			case <-time.After(interval / 2):
			}
			if !current() {
				return
			}
			m := d.request(sip.MethodUpdate)
			m.Add(sip.HdrSupported, "timer")
			m.Add(sip.HdrSessionExpires, strconv.Itoa(secs)+";refresher=uac")
			resp, err := d.send(m, 10*time.Second)
			if err != nil || resp.StatusCode == 408 || resp.StatusCode == 481 {
				if current() {
					d.hangup(`SIP;cause=408;text="Session refresh failed"`)
				}
				return
			}
			if resp.StatusCode >= 300 {
				return // refused: the session carries on without a timer
			}
		}
	})
}
