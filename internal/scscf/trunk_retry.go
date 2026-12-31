package scscf

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/routing"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// RFC 3261 §§20.33, 21.5.4. Apply a carrier's 503 advice to new
// originating calls only. Keep emergency and in-dialog routing intact.
func retryEligible(r *proxy.Request, d routing.Decision, leg string) bool {
	return r.In.Method == sip.MethodInvite && !d.Emergency && !r.Out.EmergencyRoute && legName(leg) == "orig" && !r.IsInDialog()
}

// The leading delta-seconds is the delay. An optional duration describes
// subsequent availability, not the pause. Ignore ambiguous or malformed
// advice and cap the impact of a single response at five minutes.
var retryParam = regexp.MustCompile("^[a-zA-Z0-9.!%*_+`'~-]+([ \\t]*=[ \\t]*([a-zA-Z0-9.!%*_+`'~-]+|\\[[0-9a-fA-F:.]+\\]|\"([^\"\\\\]|\\\\.)*\"))?$")

func trunkRetryAfter(m *sip.Message) time.Duration {
	if m.Count(sip.HdrRetryAfter) != 1 {
		return 0
	}
	v := strings.TrimSpace(m.Get(sip.HdrRetryAfter))
	i := 0
	for i < len(v) && v[i] >= '0' && v[i] <= '9' {
		i++
	}
	seconds, err := strconv.ParseUint(v[:i], 10, 32)
	if err != nil || seconds == 0 {
		return 0
	}
	v = strings.TrimSpace(v[i:])
	if strings.HasPrefix(v, "(") {
		// SIP comments can nest, contain semicolons and quote ')' with '\'.
		depth := 1
		for i = 1; i < len(v) && depth > 0; i++ {
			switch v[i] {
			case '\\':
				i++
			case '(':
				depth++
			case ')':
				depth--
			}
		}
		if depth != 0 {
			return 0
		}
		v = strings.TrimSpace(v[i:])
	}
	if v != "" {
		if v[0] != ';' {
			return 0
		}
		seenDuration := false
		for _, param := range sip.SplitParameters(v[1:]) {
			if !retryParam.MatchString(param) {
				return 0
			}
			name, val, _ := strings.Cut(param, "=")
			if strings.EqualFold(strings.TrimSpace(name), "duration") {
				if _, err := strconv.ParseUint(strings.TrimSpace(val), 10, 32); err != nil || seenDuration {
					return 0
				}
				seenDuration = true
			}
		}
	}
	return min(time.Duration(seconds)*time.Second, 5*time.Minute)
}

// One local deadline per configured trunk, independent of OPTIONS health,
// registration and call limits. Reusing an ID for another peer must not
// carry the old peer's advice across a reload.
type trunkRetry struct {
	address, transport, listener string
	until                        time.Time
}

func (h trunkRetry) matches(t *config.Trunk) bool {
	return t != nil && t.Enabled && h.address == t.Address && h.transport == t.Transport && h.listener == t.Listener
}

func (tm *trunkManager) deferTrunk(t *config.Trunk, until time.Time) bool {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	h := trunkRetry{t.Address, t.Transport, t.Listener, until}
	if !h.matches(tm.s.Cfg().Trunk(t.ID)) {
		return false // late response from an earlier configuration
	}
	if old, ok := tm.retries[t.ID]; ok && old.matches(t) && !until.After(old.until) {
		return false
	}
	if tm.retries == nil {
		tm.retries = make(map[string]trunkRetry)
	}
	tm.retries[t.ID] = h
	return true
}

// noteTrunkPause heeds a carrier's 503 that says when to come back.
func (s *SCSCF) noteTrunkPause(t *config.Trunk, resp *sip.Message) {
	if resp.StatusCode != 503 {
		return
	}
	if delay := trunkRetryAfter(resp); delay > 0 && s.trunks.deferTrunk(t, time.Now().Add(delay)) {
		s.Emit("trunk.retry_after", "scscf", t.ID, "Trunk "+t.Name+" requested a pause; preferring alternate trunks", map[string]any{"seconds": int(delay / time.Second)})
	}
}

// Take a per-call snapshot before inspecting SDP. No shared lock is held
// during parsing. The ordinary path does not allocate a slice.
func (tm *trunkManager) paused(c *config.Config, ids []string, now time.Time) []bool {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	if len(tm.retries) == 0 {
		return nil
	}
	var paused []bool
	for i, id := range ids {
		if h, ok := tm.retries[id]; ok && now.Before(h.until) && h.matches(c.Trunk(id)) {
			if paused == nil {
				paused = make([]bool, len(ids))
			}
			paused[i] = true
		}
	}
	return paused
}

// Keep deferred trunks as a last resort if all alternatives fail, are at
// capacity or are unhealthy. Preserve configured order in both groups and
// never modify the rule's shared slice.
func (tm *trunkManager) preferReady(c *config.Config, ids []string, out *sip.Message, now time.Time) []string {
	paused := tm.paused(c, ids, now)
	if paused == nil {
		return ids
	}
	ready := make([]string, 0, len(ids))
	var later []string
	var offer *sdp.Session
	for i, id := range ids {
		if !paused[i] && len(later) > 0 {
			// Do not promote a carrier that cannot accept the offered
			// speech codec. DTMF and comfort noise alone are insufficient.
			if t := c.Trunk(id); t != nil && len(t.Codecs) > 0 && !t.Transcode {
				if offer == nil {
					if body := out.SDP(); len(body) > 0 {
						var err error
						if offer, err = sdp.Parse(body); err != nil {
							return ids
						}
					}
				}
				paused[i] = offer != nil && !trunkAcceptsAudio(offer, t.Codecs)
			}
		}
		if paused[i] {
			later = append(later, id)
		} else {
			ready = append(ready, id)
		}
	}
	return append(ready, later...)
}

func trunkAcceptsAudio(offer *sdp.Session, allowed []string) bool {
	for _, m := range offer.Media {
		if m.Type != "audio" || m.Port == 0 {
			continue
		}
		for _, c := range m.Codecs() {
			if !spoken(c) {
				continue
			}
			for _, name := range allowed {
				if strings.EqualFold(name, c.Name) {
					return true
				}
			}
		}
	}
	return false
}
