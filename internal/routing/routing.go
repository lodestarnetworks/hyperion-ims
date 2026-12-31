// Package routing is the declarative replacement for Kamailio route
// scripts: number normalisation, ordered rules (match then route, reject or
// divert), trunk failover with call limits, and number presentation per
// trunk.
package routing

import (
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// Numbers normalises dialled strings for one home network.
type Numbers struct {
	CountryCode         string
	NationalPrefix      string
	InternationalPrefix string
}

// NumbersFrom builds a normaliser from config.
func NumbersFrom(c *config.Config) Numbers {
	return Numbers{CountryCode: c.IMS.CountryCode, NationalPrefix: c.IMS.NationalPrefix, InternationalPrefix: c.IMS.InternationalPrefix}
}

// digits strips visual separators; it keeps a leading '+'.
func digits(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c == '*', c == '#':
			b.WriteByte(c)
		case c == '+' && b.Len() == 0:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// E164 returns the international number without '+' for a dialled string,
// or the dialled digits unchanged for short codes.
func (n Numbers) E164(dialled string) string {
	d := digits(dialled)
	switch {
	case strings.HasPrefix(d, "+"):
		return d[1:]
	case n.InternationalPrefix != "" && strings.HasPrefix(d, n.InternationalPrefix):
		return d[len(n.InternationalPrefix):]
	case n.NationalPrefix != "" && strings.HasPrefix(d, n.NationalPrefix) && len(d) > 6:
		return n.CountryCode + d[len(n.NationalPrefix):]
	}
	return d
}

// IsShort reports whether a normalised number is a short code (emergency,
// services) rather than a full E.164 number.
func (n Numbers) IsShort(e164 string) bool { return len(e164) <= 6 }

// Format presents an E.164 number (without '+') in a trunk's format.
func (n Numbers) Format(e164, format string) string {
	switch format {
	case "plus":
		if n.IsShort(e164) {
			return e164
		}
		return "+" + e164
	case "national":
		if n.CountryCode != "" && strings.HasPrefix(e164, n.CountryCode) && !n.IsShort(e164) {
			return n.NationalPrefix + e164[len(n.CountryCode):]
		}
		if n.IsShort(e164) {
			return e164
		}
		return n.InternationalPrefix + e164
	case "asis":
		return e164
	}
	return e164
}

// Request is what rules match against.
type Request struct {
	Direction string // originating | inbound
	Method    string
	Number    string // normalised dialled number (E.164 without '+', or short code)
	From      string // caller identity
	Source    netip.Addr
	Trunk     string // inbound trunk id
	Emergency bool
	When      time.Time
	// RoutingNumber is the number's routing number (E.164 without '+')
	// when it has been ported, and NPDI says the portability database
	// has been asked (RFC 4694), whether or not the number was ported.
	RoutingNumber string
	NPDI          bool
}

// Decision is the routing outcome.
type Decision struct {
	Rule    *config.Rule
	Action  string // route | reject | voicemail | onnet | none
	Trunks  []string
	Number  string // after rewrite
	Code    int
	Reason  string
	Headers []config.HeaderOp
	Charge  *bool
	// Emergency: an emergency call. Trunk call limits and health do not
	// keep it off a trunk, and the caller's number is always presented.
	Emergency bool
	// Record: the rule asks for the call to be recorded.
	Record bool
	// Hook: the routing webhook decided.
	Hook bool
	// RoutingNumber and NPDI: number portability data for the carrier.
	RoutingNumber string
	NPDI          bool
}

// Engine evaluates rules for one configuration generation.
type Engine struct {
	directory        func(string) DestinationClass
	reserved, exempt *regexp.Regexp
	rules            []compiled
	Nums             Numbers
	onNet            []string
	trunks           map[string]*TrunkState
	mu               sync.RWMutex
	hook             *hook
	// HookResult, when set, is told each webhook outcome (decided,
	// continue, error) and the error.
	HookResult func(outcome string, err error)
}

type compiled struct {
	r        *config.Rule
	number   *regexp.Regexp
	routing  *regexp.Regexp
	from     *regexp.Regexp
	rewrite  *regexp.Regexp
	sources  []netip.Prefix
	days     map[time.Weekday]bool
	from0    int
	to0      int
	hasHours bool
}

// TrunkState is live trunk status shared across configuration reloads.
type TrunkState struct {
	ID         string
	Active     atomic.Int64
	Total      atomic.Uint64
	Failed     atomic.Uint64
	Registered atomic.Bool
	RegError   atomic.Pointer[string]
	RegUntil   atomic.Int64
	Healthy    atomic.Bool
	LastPing   atomic.Int64
	PingRTT    atomic.Int64
}

var weekdays = map[string]time.Weekday{"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday}

// New compiles the routing section. prev carries trunk state across reloads.
func New(c *config.Config, prev *Engine) *Engine {
	e := &Engine{Nums: NumbersFrom(c), onNet: c.Routing.OnNet, trunks: map[string]*TrunkState{}}
	if c.Routing.IMSDirectory {
		e.directory = directoryLookup(c.Accounts.Sync)
		if pattern := c.Routing.DirectoryReserved; pattern != "" {
			e.reserved, _ = regexp.Compile(pattern)
		}
		if pattern := c.Routing.DirectoryExempt; pattern != "" {
			e.exempt, _ = regexp.Compile(pattern)
		}
	}
	for i := range c.Routing.Rules {
		r := &c.Routing.Rules[i]
		if !r.Enabled {
			continue
		}
		cr := compiled{r: r}
		if r.Match.Number != "" {
			cr.number, _ = regexp.Compile(r.Match.Number)
		}
		if r.Match.RoutingNumber != "" {
			cr.routing, _ = regexp.Compile(r.Match.RoutingNumber)
		}
		if r.Match.From != "" {
			cr.from, _ = regexp.Compile(r.Match.From)
		}
		if r.Rewrite != nil && r.Rewrite.Pattern != "" {
			cr.rewrite, _ = regexp.Compile(r.Rewrite.Pattern)
		}
		for _, s := range r.Match.Source {
			if p, err := netip.ParsePrefix(config.CIDR(s)); err == nil {
				cr.sources = append(cr.sources, p)
			}
		}
		if len(r.Match.Days) > 0 {
			cr.days = map[time.Weekday]bool{}
			for _, d := range r.Match.Days {
				if wd, ok := weekdays[strings.ToLower(d)[:min(3, len(d))]]; ok {
					cr.days[wd] = true
				}
			}
		}
		if h := r.Match.Hours; h != "" {
			var h1, m1, h2, m2 int
			if _, err := fmtSscanf(h, &h1, &m1, &h2, &m2); err == nil {
				cr.from0, cr.to0, cr.hasHours = h1*60+m1, h2*60+m2, true
			}
		}
		e.rules = append(e.rules, cr)
	}
	for _, t := range c.Routing.Trunks {
		var st *TrunkState
		if prev != nil {
			st = prev.Trunk(t.ID)
		}
		if st == nil {
			st = &TrunkState{ID: t.ID}
			st.Healthy.Store(true)
		}
		e.trunks[t.ID] = st
	}
	if h := c.Routing.Hook; h.URL != "" {
		e.hook = &hook{cfg: h, node: c.Node.Name, client: hookClient, trunks: map[string]bool{}}
		for _, t := range c.Routing.Trunks {
			e.hook.trunks[t.ID] = t.Enabled
		}
	}
	return e
}

func fmtSscanf(s string, h1, m1, h2, m2 *int) (int, error) {
	var a, b string
	var ok bool
	if a, b, ok = strings.Cut(s, "-"); !ok {
		return 0, errBadHours
	}
	parse := func(x string, h, m *int) error {
		hh, mm, ok := strings.Cut(x, ":")
		if !ok {
			return errBadHours
		}
		*h, *m = atoi(hh), atoi(mm)
		return nil
	}
	if err := parse(a, h1, m1); err != nil {
		return 0, err
	}
	return 4, parse(b, h2, m2)
}

type errString string

func (e errString) Error() string { return string(e) }

const errBadHours = errString("bad hours")

func atoi(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			n = n*10 + int(s[i]-'0')
		}
	}
	return n
}

// Trunk returns live state for a trunk id.
func (e *Engine) Trunk(id string) *TrunkState {
	if e == nil {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.trunks[id]
}

// IsOnNet reports whether a normalised number belongs to this network.
func (e *Engine) IsOnNet(number string) bool {
	for _, p := range e.onNet {
		if p != "" && strings.HasPrefix(number, strings.TrimPrefix(p, "+")) {
			return true
		}
	}
	return false
}

func (c *compiled) matches(q *Request) bool {
	m := &c.r.Match
	if m.Direction != "" && m.Direction != q.Direction {
		return false
	}
	if len(m.Methods) > 0 {
		ok := false
		for _, x := range m.Methods {
			ok = ok || strings.EqualFold(x, q.Method)
		}
		if !ok {
			return false
		}
	}
	if len(m.Prefixes) > 0 {
		ok := false
		for _, p := range m.Prefixes {
			ok = ok || strings.HasPrefix(q.Number, strings.TrimPrefix(p, "+"))
		}
		if !ok {
			return false
		}
	}
	if c.routing != nil && (q.RoutingNumber == "" || !c.routing.MatchString(q.RoutingNumber)) {
		return false
	}
	if c.number != nil && !c.number.MatchString(q.Number) {
		return false
	}
	if c.from != nil && !c.from.MatchString(q.From) {
		return false
	}
	if len(c.sources) > 0 {
		ok := false
		for _, p := range c.sources {
			ok = ok || p.Contains(q.Source)
		}
		if !ok {
			return false
		}
	}
	if m.Trunk != "" && m.Trunk != q.Trunk {
		return false
	}
	if m.Emergency != nil && *m.Emergency != q.Emergency {
		return false
	}
	when := q.When
	if when.IsZero() {
		when = time.Now()
	}
	if c.days != nil && !c.days[when.Weekday()] {
		return false
	}
	if c.hasHours {
		mins := when.Hour()*60 + when.Minute()
		if c.from0 <= c.to0 {
			if mins < c.from0 || mins >= c.to0 {
				return false
			}
		} else if mins < c.from0 && mins >= c.to0 {
			return false
		}
	}
	return true
}

func (e *Engine) hookResult(outcome string, err error) {
	if f := e.HookResult; f != nil {
		f(outcome, err)
	}
}

// Decide returns the routing webhook's decision, or the first matching
// rule's.
func (e *Engine) Decide(q *Request) Decision {
	if h := e.hook; h != nil && !q.Emergency {
		d, ok, err := h.ask(q)
		switch {
		case ok:
			e.hookResult("decided", nil)
			return d
		case err != nil:
			e.hookResult("error", err)
			if h.cfg.OnError == "reject" {
				return Decision{Action: "reject", Code: 503, Reason: "Service Unavailable (routing)", Number: q.Number, Hook: true}
			}
		default:
			e.hookResult("continue", nil)
		}
	}
	for i := range e.rules {
		c := &e.rules[i]
		if !c.matches(q) {
			continue
		}
		return c.decision(q)
	}
	return Decision{Action: "none", Number: q.Number}
}

func (c *compiled) decision(q *Request) Decision {
	d := Decision{Rule: c.r, Action: c.r.Action, Trunks: c.r.Trunks, Number: q.Number, Code: c.r.Code, Reason: c.r.Reason,
		Headers: c.r.Headers, Charge: c.r.Charge, Record: c.r.Record, RoutingNumber: q.RoutingNumber, NPDI: q.NPDI}
	if c.rewrite != nil {
		d.Number = c.rewrite.ReplaceAllString(q.Number, c.r.Rewrite.Replacement)
	}
	return d
}

// EmergencyTrunks are the trunks of every rule that can route an emergency call to
// a number, whoever places it and whenever.
func (e *Engine) EmergencyTrunks(number string) (out []string) {
	for _, c := range e.rules {
		c.from, c.sources, c.days, c.hasHours = nil, nil, nil, false
		if c.r.Action == "route" && c.matches(&Request{Direction: "originating", Method: "INVITE", Number: number, Emergency: true}) {
			out = append(out, c.r.Trunks...)
		}
	}
	return out
}

// Explain evaluates only local rules. Synthetic calls must never contact the
// production routing hook or change its counters.
func (e *Engine) Explain(q *Request) (Decision, []string) {
	if q.When.IsZero() {
		now := *q
		now.When = time.Now()
		q = &now
	}
	var trail []string
	for i := range e.rules {
		c := &e.rules[i]
		if c.matches(q) {
			trail = append(trail, c.r.ID+": matched")
			return c.decision(q), trail
		}
		trail = append(trail, c.r.ID+": no match")
	}
	return Decision{Action: "none", Number: q.Number}, trail
}
