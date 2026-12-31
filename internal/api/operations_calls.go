package api

import (
	"math"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/app"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

type lookupCall struct {
	At       time.Time   `json:"at"`
	State    string      `json:"state"`
	Code     int         `json:"code,omitempty"`
	Policy   string      `json:"policy"`
	Media    lookupMedia `json:"media"`
	Charging string      `json:"charging"`
	// Path is what each node's functions saw of the call, from the caller on.
	Path []lookupPart `json:"path,omitempty"`
}

type lookupMedia struct {
	State              string   `json:"state"`
	FromCaller         *uint64  `json:"from_caller,omitempty"`
	FromCallee         *uint64  `json:"from_callee,omitempty"`
	LostFromCaller     *uint64  `json:"lost_from_caller,omitempty"`
	LostFromCallee     *uint64  `json:"lost_from_callee,omitempty"`
	MaxGapFromCallerMs *float64 `json:"max_gap_from_caller_ms,omitempty"`
	MaxGapFromCalleeMs *float64 `json:"max_gap_from_callee_ms,omitempty"`
}

// Only combine legs matching this number, call identity, caller tag and
// participants. A fork that failed while another answered is a failed leg,
// not an unanswered call. The protocol identifiers never leave this process.
type lookupAttempt struct {
	first, last time.Time
	main        *lookupLeg
	legs        []*lookupLeg
}

// calls finds the latest call of a number, and its last one that failed, in the
// legs of all nodes.
func (out *lookupReport) calls(a *app.App, n string, records []lookupLeg) {
	type identity struct {
		id, tag, caller, callee string
		single                  int
	}
	groups := map[identity]*lookupAttempt{}
	var attempts []*lookupAttempt
	of := func(c *lookupLeg) identity {
		k := identity{id: c.CallID, tag: c.FromTag, caller: lookupIdentity(c.Caller), callee: lookupIdentity(c.Callee)}
		if k.caller == "" {
			k.caller = c.Caller
		}
		if k.callee == "" {
			k.callee = c.Callee
		}
		return k
	}
	// A call that an application server has sent to several numbers has legs for
	// each of them. All of these are part of the attempt that it came from.
	legs, part := map[[2]string]*lookupLeg{}, map[identity]identity{}
	for i := range records {
		legs[[2]string{records[i].node, records[i].Key}] = &records[i]
	}
	for i := range records {
		whole := &records[i]
		for range records { // a number can have several numbers of its own
			from := legs[[2]string{whole.node, whole.Within}]
			if from == nil {
				break
			}
			whole = from
		}
		if c := &records[i]; whole != c {
			part[of(c)] = of(whole)
		}
	}
	for i := range records {
		c := &records[i]
		// The nodes' clocks can differ a little.
		if c.Emergency || c.Created.IsZero() || c.Created.After(out.At.Add(5*time.Second)) {
			continue
		}
		switch c.State {
		case "early", "setup", "answered", "ended", "failed":
		default:
			continue
		}
		k := of(c)
		if whole, ok := part[k]; ok {
			k = whole
		}
		if k.caller != n && k.callee != n {
			continue
		}
		if k.id == "" || k.tag == "" || k.caller == "" || k.callee == "" {
			k.single = i + 1
		}
		end := c.Ended
		if end.IsZero() {
			end = out.At
		}
		g := groups[k]
		// A later call can reuse even the same tags. Non-overlapping
		// lifetimes cannot supply missing policy or media evidence.
		if g == nil || end.Before(g.first) || g.last.Before(c.Created) {
			g = &lookupAttempt{first: c.Created, last: end, main: c}
			groups[k] = g
			attempts = append(attempts, g)
		}
		g.legs = append(g.legs, c)
		if c.Created.Before(g.first) {
			g.first = c.Created
		}
		if end.After(g.last) {
			g.last = end
		}
		if lookupPriority(&c.Call) > lookupPriority(&g.main.Call) {
			g.main = c
		}
	}
	var latest, failed *lookupAttempt
	for _, g := range attempts {
		if latest == nil || g.first.After(latest.first) {
			latest = g
		}
		if g.main.State == "failed" && !g.main.Ended.IsZero() && (failed == nil || g.main.Ended.After(failed.main.Ended)) {
			failed = g
		}
	}
	if latest == nil {
		return
	}
	if failed != nil {
		f := &failed.main.Call
		out.LastFailure = &lookupFailure{lookupFault: callFailure(f, n), Latest: latest == failed, started: failed.first}
	}
	c := latest.main
	result := &lookupCall{At: latest.first, State: c.State, Code: sipResult(c.Code), Policy: "unknown", Charging: "unknown", Media: lookupMedia{State: "unknown"}}
	out.LastCall = result
	out.Limits = append(out.Limits, "Media policy answers do not confirm radio bandwidth. Packet counts, estimated sequence loss and gaps between arrivals describe one relay leg. They cannot establish what a phone played. An initial credit grant does not confirm final billing.")
	var measured *media.Stats
	var parts []*lookupLeg
	for _, leg := range latest.legs {
		if leg != c && (leg.ToTag != c.ToTag || leg.State == "failed" && c.State != "failed" || leg.ICID != "" && c.ICID != "" && leg.ICID != c.ICID) {
			continue
		}
		parts = append(parts, leg)
		caller := lookupIdentity(leg.Caller) == n
		ownSide := caller && leg.Leg == "orig" || leg.Leg == "term" && lookupIdentity(leg.Callee) == n
		if ownSide && leg.Function == "pcscf" {
			p := lookupPolicy(&leg.Call)
			if result.Policy == "unknown" || p != "unknown" && p != "authorised" {
				result.Policy = p
			}
		}
		if caller && leg.Function == "scscf" && leg.Leg == "orig" {
			if ch := lookupCharging(&leg.Call); ch != "unknown" && (result.Charging == "unknown" || ch != "initial_grant") {
				result.Charging = ch
			}
		}
		if leg.MediaStats != nil && (measured == nil || ownSide) {
			measured = leg.MediaStats
		}
	}
	result.Path = path(parts, n)
	if measured != nil {
		result.Media = packetEvidence(*measured)
	}
	when := c.Ended
	if when.IsZero() {
		when = out.At
	}
	out.lostNodes(a, latest.first, when, result.Path)
	if result.Media.State == "one_way" {
		out.Faults = append(out.Faults, lookupFault{At: when, Step: "media", Summary: "The selected relay leg saw packets in one direction only.", Action: "Check both senders, negotiated ports and the return route."})
	}
	if result.Policy == "rejected" || result.Policy == "error" {
		out.Faults = append(out.Faults, lookupFault{At: when, Step: "policy", Summary: "The latest call recorded a policy refusal or error.", Action: "Check policy connectivity and the subscriber's media entitlement."})
	}
	if result.Charging == "cut_off" {
		out.Faults = append(out.Faults, lookupFault{At: when, Step: "charging", Summary: "Charging control ended an answered call.", Action: "Check the last grant and renewal result."})
	}
}

func lookupPriority(c *calls.Call) int {
	switch c.State {
	case "answered":
		return 5
	case "ended":
		return 4
	case "early", "setup":
		return 3
	}
	if c.EndedBy == "ocs" {
		return 2
	}
	if c.Code != 487 {
		return 1
	}
	return 0
}

func sipResult(code int) int {
	if code >= 100 && code <= 699 {
		return code
	}
	return 0
}

func lookupPolicy(c *calls.Call) string {
	value := c.RxUpdate
	if value == "" {
		value = c.RxInitial
	}
	return policyAnswer(value)
}

func policyAnswer(value string) string {
	switch value {
	case "pending", "released", "error":
		return value
	case "no_media", "invalid_sdp":
		return "error"
	}
	s := strings.TrimPrefix(value, "experimental ")
	code, err := strconv.Atoi(s)
	if err != nil || len(s) != 4 {
		return "unknown"
	}
	switch {
	case code >= 2000 && code < 3000:
		return "authorised"
	case code >= 3000 && code < 6000:
		return "rejected"
	}
	return "unknown"
}

func lookupCharging(c *calls.Call) string {
	if c.EndedBy == "ocs" {
		switch {
		case !c.Answered.IsZero():
			return "cut_off"
		case c.Code == 503:
			return "unavailable"
		case c.Code == 402 || c.Code == 403:
			return "refused"
		}
	}
	if c.Charged {
		return "initial_grant"
	}
	return "unknown"
}

func packetEvidence(s media.Stats) lookupMedia {
	up, down := s.FromCaller.Packets, s.FromCallee.Packets
	state := "no_packets"
	if up > 0 && down > 0 {
		state = "two_way"
	} else if up != 0 || down != 0 {
		state = "one_way"
	}
	m := lookupMedia{State: state, FromCaller: &up, FromCallee: &down}
	m.LostFromCaller, m.MaxGapFromCallerMs = directionEvidence(s.FromCaller)
	m.LostFromCallee, m.MaxGapFromCalleeMs = directionEvidence(s.FromCallee)
	return m
}

func directionEvidence(d media.DirStats) (lost *uint64, gap *float64) {
	if d.Packets == 0 {
		return nil, nil
	}
	// A missing gap in an older report decodes as zero.
	// Only positive intervals representable by time.Duration qualify.
	const nsPerMs = float64(time.Millisecond)
	if d.Packets >= 2 && d.MaxGapMs >= 1/nsPerMs && d.MaxGapMs <= float64(math.MaxInt64)/nsPerMs {
		gap = &d.MaxGapMs
	}
	// Without a sampled interval, a zero can also mean all traffic
	// was handled in the kernel. Retain positive historical estimates.
	if gap == nil && d.Lost == 0 {
		return nil, nil
	}
	return &d.Lost, gap
}

// Status phrases can be supplied by peers and can contain an unrelated
// subscriber's identity. Only display explanations for known outcomes.
func callFailure(c *calls.Call, n string) lookupFault {
	f := lookupFault{At: c.Ended, Step: "signalling", Code: sipResult(c.Code)}
	switch {
	case c.Function == "scscf" && c.Leg == "orig" && c.EndedBy == "ocs" && lookupIdentity(c.Caller) == n:
		f.Step, f.Summary, f.Action = "charging", "Online charging prevented the call.", "Review the initial credit request and charging service availability."
	case c.Code == 486 || c.Code == 600:
		f.Summary, f.Action = "The destination reported busy.", "Check call waiting and retry when the destination is free."
	case c.Code == 487:
		f.Summary, f.Action = "The attempt ended before answer.", "Check for cancellation or another answering branch."
	case c.Code == 480 || c.Code == 404 || c.Code == 410:
		f.Summary, f.Action = "The destination was unavailable or could not be found.", "Check the destination registration, expiry and number routing."
	case c.Code == 488 || c.Code == 415 || c.Code == 606:
		f.Step, f.Summary, f.Action = "media negotiation", "The offered session was not accepted.", "Compare codecs and media security requirements at both ends."
	case c.Code == 403 || c.Code == 603:
		f.Summary, f.Action = "The request was refused.", "Review the identity, permissions and service restrictions."
	case c.Code == 408 || c.Code == 504:
		f.Summary, f.Action = "The request timed out.", "Check reachability and response times on the next hop."
	case c.Code >= 500 && c.Code < 600:
		f.Summary, f.Action = "A server could not complete the request.", "Check service health, capacity and upstream availability."
	default:
		f.Summary, f.Action = "The call leg failed before answer. No specific cause was established.", "Review the serving node's call records and service health."
	}
	return f
}
