package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/routing"
)

// The draft is the complete ordered rules array, as sent by the rule editor.
// Everything else (number plan, trunks, prefixes) comes from one immutable
// configuration generation. [] is an intentional removal of all rules.
type routeDraft struct {
	InheritHeaders bool          `json:"inherit_headers,omitempty"`
	Rules          []config.Rule `json:"rules"`
	Calls          []routeSample `json:"calls"`
	When           time.Time     `json:"when,omitempty"`
}

type routeSample struct {
	Number        string `json:"number"`
	From          string `json:"from,omitempty"`
	Source        string `json:"source,omitempty"`
	Direction     string `json:"direction,omitempty"`
	Trunk         string `json:"trunk,omitempty"`
	RoutingNumber string `json:"routing_number,omitempty"`
}

// Never return a raw routing.Decision. It embeds header operations, full
// rule definitions and arbitrary free text which may contain credentials.
type previewTrunk struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
	Dialled string `json:"dialled"`
}
type previewDecision struct {
	Rule   string         `json:"rule,omitempty"`
	Action string         `json:"action"`
	Code   int            `json:"code,omitempty"`
	Number string         `json:"number"`
	Trunks []previewTrunk `json:"trunks,omitempty"`
	Trail  []string       `json:"trail,omitempty"`
	Charge *bool          `json:"charge,omitempty"`
	Record bool           `json:"record,omitempty"`
}
type previewRow struct {
	Normalised string          `json:"normalised"`
	Active     previewDecision `json:"active"`
	Candidate  previewDecision `json:"candidate"`
	Changes    []string        `json:"changes"`
}
type routeReplay struct {
	When     time.Time    `json:"when"`
	Warnings []string     `json:"warnings"`
	Results  []previewRow `json:"results"`
	Changed  int          `json:"changed"`
}

const routeDraftBytes = 256 << 10

var sampleDial = regexp.MustCompile("^[+]?[0-9*# ()-]{1,48}$")
var previewDigits = regexp.MustCompile("^[+]?[0-9*#]{1,64}$")

func (c routeSample) request(cfg *config.Config, nums routing.Numbers, when time.Time) (routing.Request, error) {
	q := routing.Request{Direction: c.Direction, Number: nums.E164(c.Number), Method: "INVITE", From: c.From, Trunk: c.Trunk, When: when}
	if q.Direction == "" {
		q.Direction = "originating"
	}
	if !sampleDial.MatchString(c.Number) || q.Number == "" || len(c.From) > 256 || strings.ContainsAny(c.From, "\r\n") {
		return q, errors.New("provide a synthetic dialled number and a single-line caller")
	}
	if c.Source != "" {
		ip, err := netip.ParseAddr(c.Source)
		if err != nil || ip.Zone() != "" {
			return q, errors.New("invalid source address")
		}
		q.Source = ip.Unmap()
	}
	switch q.Direction {
	case "originating":
		if c.Trunk != "" {
			return q, errors.New("an inbound trunk requires inbound direction")
		}
		if c.RoutingNumber != "" {
			q.RoutingNumber, q.NPDI = nums.E164(c.RoutingNumber), true
			if q.RoutingNumber == "" || !sampleDial.MatchString(c.RoutingNumber) {
				return q, errors.New("invalid portability routing number")
			}
		}
	case "inbound":
		if cfg.Trunk(c.Trunk) == nil {
			return q, errors.New("choose an existing inbound trunk")
		}
		if c.RoutingNumber != "" {
			return q, errors.New("portability input is only used on originating calls")
		}
		if c.From != "" && (!sampleDial.MatchString(c.From) || nums.E164(c.From) == "") {
			return q, errors.New("use an inbound caller number")
		}
		q.From = nums.E164(c.From)
	default:
		return q, errors.New("direction must be originating or inbound")
	}
	return q, nil
}

func previewNumber(number string) string {
	if previewDigits.MatchString(number) {
		return number
	}
	return "[hidden]"
}

func routeStep(cfg *config.Config, e *routing.Engine, q *routing.Request) (previewDecision, routing.Decision) {
	if q.Direction == "originating" && e.IsOnNet(q.Number) {
		return previewDecision{Action: "local_prefix", Number: q.Number, Trail: []string{"Home prefix matched before the rules"}}, routing.Decision{}
	}
	d, trail := e.Explain(q)
	step := previewDecision{Action: d.Action, Number: previewNumber(d.Number), Code: d.Code, Trail: trail, Charge: d.Charge, Record: d.Record}
	if d.Rule != nil {
		step.Rule = d.Rule.ID
	}
	if d.Action == "route" {
		for _, id := range d.Trunks {
			if t := cfg.Trunk(id); t != nil {
				dial := previewNumber(e.Nums.Format(d.Number, t.DialFormat))
				if d.NPDI {
					switch t.NumberPortability {
					case "parameters":
						dial += ";npdi;rn=+" + d.RoutingNumber
					case "replace":
						dial = previewNumber(e.Nums.Format(d.RoutingNumber, t.DialFormat))
					}
				}
				step.Trunks = append(step.Trunks, previewTrunk{ID: t.ID, Enabled: t.Enabled, Dialled: dial})
			}
		}
	}
	return step, d
}

// A different path through non-matching rules alone is not a changed
// outcome. Hidden header and rejection-text changes still count.
func changedRoute(a, b previewDecision, x, y routing.Decision) []string {
	changes := []string{}
	if a.Rule != b.Rule {
		changes = append(changes, "matched rule")
	}
	if a.Action != b.Action {
		changes = append(changes, "action")
	}
	if x.Number != y.Number {
		changes = append(changes, "rewrite")
	}
	if !slices.Equal(a.Trunks, b.Trunks) {
		changes = append(changes, "trunk order or dialling")
	}
	if x.Code != y.Code || x.Reason != y.Reason {
		changes = append(changes, "response")
	}
	if !slices.Equal(x.Headers, y.Headers) {
		changes = append(changes, "headers")
	}
	if (x.Charge == nil) != (y.Charge == nil) || x.Charge != nil && y.Charge != nil && *x.Charge != *y.Charge {
		changes = append(changes, "charging")
	}
	if x.Record != y.Record {
		changes = append(changes, "recording")
	}
	return changes
}

func previewWarnings(c *config.Config) []string {
	out := []string{"Static INVITE rules only. No calls, subscriber lookups, carrier probes or live capacity checks."}
	if c.Routing.Hook.URL != "" {
		out = append(out, "The routing hook was skipped. Its response can override these rules.")
	}
	if c.Routing.IMSDirectory {
		out = append(out, "The IMS directory was skipped. Prefixes alone cannot confirm ownership or availability.")
	}
	if c.Routing.ENUM.Enabled {
		out = append(out, "ENUM was skipped. Only supplied portability numbers are used.")
	}
	if c.Routing.FallbackToRules {
		out = append(out, "The home network may retry rules after a 404 or 604. Only the initial decision is shown.")
	}
	return out
}

func (s *Server) routePreview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, routeDraftBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, errors.New("route preview exceeds 256 KiB"))
			return
		}
		fail(w, 400, errors.New("cannot read route preview"))
		return
	}
	var draft routeDraft
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&draft) != nil || dec.Decode(new(any)) != io.EOF {
		fail(w, 400, errors.New("expected one JSON route preview with calls and rules"))
		return
	}
	if draft.Rules == nil || len(draft.Rules) > 256 || len(draft.Calls) == 0 || len(draft.Calls) > 32 {
		fail(w, 422, errors.New("supply a rules array of up to 256 rules and 1 to 32 synthetic calls"))
		return
	}
	for i, rule := range draft.Rules {
		if len(rule.Trunks) > 32 || len(rule.ID) > 128 || rule.Rewrite != nil && len(rule.Rewrite.Replacement) > 128 {
			fail(w, 422, fmt.Errorf("rule %d exceeds preview limits for IDs, trunks or rewrite length", i+1))
			return
		}
	}
	live := s.App.Env.Cfg()
	candidate := live.Clone()
	if draft.InheritHeaders {
		// The console does not edit header operations. Keep these on the
		// node instead of round-tripping their values in synthetic traffic.
		headers := make(map[string][]config.HeaderOp, len(candidate.Routing.Rules))
		for _, rule := range candidate.Routing.Rules {
			headers[rule.ID] = rule.Headers
		}
		for i, rule := range draft.Rules {
			if rule.Headers != nil {
				fail(w, 422, errors.New("omit rule headers when inheriting them"))
				return
			}
			draft.Rules[i].Headers = headers[rule.ID]
		}
	}
	candidate.Routing.Rules = draft.Rules
	candidate.ApplyDefaults()
	if err := candidate.Validate(); err != nil {
		fail(w, 422, errors.New("invalid draft rules. Check IDs, actions, trunk references, patterns and schedules"))
		return
	}
	// Build two independent local evaluators. Neither consults Classify,
	// Decide, live trunk state, carrier registration, ENUM or charging.
	before, after := routing.New(live, nil), routing.New(candidate, nil)
	when := draft.When.Local()
	if when.IsZero() {
		when = time.Now()
	}
	out := routeReplay{When: when, Warnings: previewWarnings(live)}
	for i, c := range draft.Calls {
		if r.Context().Err() != nil {
			return
		}
		q, err := c.request(live, before.Nums, when)
		if err != nil {
			fail(w, 422, fmt.Errorf("sample %d: %w", i+1, err))
			return
		}
		a, x := routeStep(live, before, &q)
		b, y := routeStep(candidate, after, &q)
		changes := changedRoute(a, b, x, y)
		if len(changes) > 0 {
			out.Changed++
		}
		out.Results = append(out.Results, previewRow{Normalised: q.Number, Active: a, Candidate: b, Changes: changes})
	}
	writeJSON(w, 200, out)
}
