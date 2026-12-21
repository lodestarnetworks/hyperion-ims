package tas

import (
	"sync"

	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// earlyRingback plays network ringback to the caller while the called
// party rings without early media of its own (a desk phone, a carrier
// that sends only 180): a 183 with the TAS's SDP and P-Early-Media, the
// forking model of customised alerting tones (TS 24.182). A subscriber
// with a tone of their own (services' cat) has that played instead. The
// callee's answer then comes from its own dialog.
func (t *TAS) earlyRingback(r *proxy.Request, s served) {
	cfg := t.Cfg().TAS.Ringback
	// A subscriber's own alerting tone (services' cat) is played whether
	// or not the network's ringback is on.
	svc, _ := t.Services(s.key)
	own, hasOwn := t.alertingTone(svc.CAT)
	if !hasOwn && (!cfg.Enabled || (cfg.For != "all" && t.AccountNumber(s.key) == "")) {
		return
	}
	if !core.HasSDP(r.In) || r.In.HasOption(sip.HdrRequire, "100rel") {
		return
	}
	var mu sync.Mutex
	var ep *mrf.Endpoint
	stop := func() {
		mu.Lock()
		if ep != nil {
			ep.Close()
		}
		mu.Unlock()
	}
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		code := resp.StatusCode
		if code == 180 && !core.HasSDP(resp) && r.Replied() == 0 {
			mu.Lock()
			started := ep != nil
			if !started {
				if srv := t.Media(); srv != nil {
					if e, err := srv.NewEndpoint(); err == nil {
						if ans, err := e.Answer(r.In.SDP()); err == nil {
							ep = e
							p := r.Response(183, "Session Progress")
							p.Add(sip.HdrPEarlyMedia, "sendonly")
							p.SetBody("application/sdp", ans)
							r.Send(p)
							tone := cfg.Tone
							if tone == "" {
								tone = "ringback"
							}
							if hasOwn {
								ep.Play(own)
							} else if src, ok := mrf.Tone(tone); ok {
								ep.Play(src)
							}
						} else {
							e.Close()
						}
					}
				}
			}
			playing := ep != nil
			mu.Unlock()
			if playing {
				return false // our 183 stands in for the 180
			}
		}
		if code >= 200 {
			stop()
		}
		if prev != nil {
			return prev(b, resp)
		}
		return true
	}
	prevDone := r.OnDone
	r.OnDone = func(final *sip.Message) {
		stop()
		if prevDone != nil {
			prevDone(final)
		}
	}
}
