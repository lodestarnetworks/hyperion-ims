package tas

import (
	"context"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

const unrecognisedText = "Sorry, the number you have dialled has not been recognised."

// A SIP 404 can also mean no route (Q.850 2/3) or a misrouted ported
// number (26). An explicit conflicting cause takes precedence (RFC 3398).
func unrecognisedNumber(m *sip.Message, dialled string) bool {
	switch m.StatusCode {
	case 404, 604, 484:
	default:
		return false
	}
	unallocated := false
	for _, v := range m.Values(sip.HdrReason) {
		proto, _, _ := strings.Cut(v, ";")
		cause, _ := sip.ParamValue(v, "cause")
		switch strings.ToLower(strings.TrimSpace(proto)) {
		case "q.850":
			if cause != "1" {
				return false
			}
			unallocated = true
		case "sip":
			if cause != "404" && cause != "604" {
				return false
			}
		}
	}
	if unallocated {
		return true
	}
	if m.StatusCode == 484 {
		// The local UK rule also refuses overseas and incomplete relay
		// calls. Neither is evidence of an unrecognised domestic number.
		return m.Reason == "UK destination or complete relay number required" &&
			!strings.HasPrefix(dialled, "18001") && !strings.HasPrefix(dialled, "18002") &&
			(strings.HasPrefix(dialled, "+44") || strings.HasPrefix(dialled, "0044") ||
				!strings.HasPrefix(dialled, "+") && !strings.HasPrefix(dialled, "00"))
	}
	reason := strings.ToLower(m.Reason)
	return !strings.Contains(reason, "route") && !strings.Contains(reason, "routing")
}

// Install only on an ordinary outgoing call after services, barring and
// credit checks. Wait for the S-CSCF to finish local fallback and trunk
// selection. Do not talk over an earlier in-band announcement or ringing.
func (t *TAS) watchUnrecognised(r *proxy.Request, dialled string) {
	num := strings.TrimPrefix(dialled, "+")
	if !isDigits(num) || !core.HasSDP(r.In) || r.IsInDialog() || r.In.EmergencyRoute {
		return
	}
	cfg := t.Cfg()
	for _, emergency := range cfg.Emergency.Numbers {
		if num == emergency {
			return
		}
	}
	u, err := sip.ParseURI(r.Out.RequestURI)
	if err != nil || u.HasParam("gr") || !(u.Scheme == "tel" || u.UserIsPhone() || cfg.IsHomeDomain(u.Host)) {
		return
	}
	progress := false
	priorReply := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if resp.StatusCode < 200 && (resp.StatusCode == 180 || resp.StatusCode == 181 || core.HasSDP(resp)) {
			progress = true
		}
		return priorReply == nil || priorReply(b, resp)
	}
	prior := r.OnFailure
	r.OnFailure = func(best *sip.Message) bool {
		if prior != nil && prior(best) {
			return true
		}
		if !progress && best != nil && !r.Cancelled() && !r.ST.Cancelled() && unrecognisedNumber(best, dialled) {
			t.playUnrecognised(r, best)
			if r.ST.Cancelled() {
				r.Reply(487, "", nil)
				return true
			}
		}
		return false // preserve the original failure and Reason fields
	}
}

// earlyAnnouncement handles only the provisional dialog, including
// reliable 183s for phones requiring 100rel (RFC 3262).
type earlyAnnouncement struct {
	fromTag, toTag, rack string
	received             atomic.Bool
	ready                chan struct{}
}

func (a *earlyAnnouncement) request(d *dialog, r *proxy.Request) {
	if d.done() || r.In.CallID() != d.callID || r.In.ToTag() != a.toTag || r.In.FromTag() != a.fromTag {
		r.Reply(481, "", nil)
		return
	}
	switch r.In.Method {
	case sip.MethodPrack:
		if a.rack == "" || strings.Join(strings.Fields(r.In.Get(sip.HdrRAck)), " ") != a.rack || !a.received.CompareAndSwap(false, true) {
			r.Reply(481, "", nil)
			return
		}
		r.Reply(200, "OK", nil)
		close(a.ready)
	case sip.MethodBye:
		r.Reply(200, "OK", nil)
		d.end("remote")
	case sip.MethodUpdate:
		if len(r.In.Body) == 0 {
			r.Reply(200, "OK", nil)
			return
		}
		r.Reply(488, "", nil)
	default:
		r.Reply(481, "", nil)
	}
}

// Never answer the INVITE. The caller hears early RTP and the rating
// callback still sees a failed call with zero billable seconds.
func (t *TAS) playUnrecognised(r *proxy.Request, best *sip.Message) {
	srv := t.Media()
	if srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Ctx, time.Second)
	clip, err := t.Voice.Render(ctx, "number-not-recognised", unrecognisedText)
	cancel()
	if err != nil || clip.Duration() <= 0 || r.ST.Cancelled() {
		return
	}
	ep, err := srv.NewEndpoint()
	if err != nil {
		return
	}
	defer ep.Close()
	answer, err := ep.Answer(r.In.SDP())
	if err != nil || !ep.Remote().IsValid() || ep.Remote().Port() == 0 {
		return
	}
	d := t.uasDialog(r, "early")
	d.ep = ep
	p := r.Response(183, "Session Progress")
	for _, rr := range d.routes {
		p.Add(sip.HdrRecordRoute, rr)
	}
	p.Add(sip.HdrContact, d.contact)
	p.Add(sip.HdrPEarlyMedia, "sendonly")
	p.SetBody("application/sdp", answer)
	a := &earlyAnnouncement{fromTag: r.In.FromTag(), toTag: p.ToTag(), ready: make(chan struct{})}
	if r.In.HasOption(sip.HdrRequire, "100rel") {
		rseq := strconv.Itoa(1 + rand.IntN(1<<31-1))
		p.Add(sip.HdrRequire, "100rel")
		p.Add(sip.HdrRSeq, rseq)
		n, _, _ := r.In.CSeq()
		a.rack = rseq + " " + strconv.Itoa(int(n)) + " INVITE"
	} else {
		close(a.ready)
	}
	d.early = a
	t.track(d)
	defer d.end("tas")
	best.Set(sip.HdrTo, p.Get(sip.HdrTo))
	r.Send(p.Clone())

	// OnFailure runs on the request's serial event loop. A queued CANCEL
	// is already visible on the server transaction while playback runs.
	poll := time.NewTicker(50 * time.Millisecond)
	defer poll.Stop()
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	interval := t.Cfg().Timers.T1.Duration
	var retry <-chan time.Time
	if a.rack != "" {
		retry = time.After(interval)
	}
	var done <-chan struct{}
	ready := a.ready
	for {
		select {
		case <-ready:
			ready, retry = nil, nil
			done = ep.Play(mrf.Sequence(mrf.Silence(400*time.Millisecond), mrf.Clip(clip), mrf.Silence(160*time.Millisecond)))
		case <-retry:
			if !a.received.Load() {
				r.Send(p.Clone())
				interval *= 2
				retry = time.After(interval)
			}
		case <-poll.C:
			if r.ST.Cancelled() {
				return
			}
		case <-done:
			return
		case <-d.ended:
			return
		case <-deadline.C:
			return
		case <-t.stop:
			return
		}
	}
}
