package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/app"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

const lookupPattern = "POST /api/v1/operations/lookup"

// Apply the same cache and size limits before forwarding to another node.
// Numbers belong only in the body. Node selection uses X-Hyperion-Node.
func lookupGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		if r.URL.RawQuery != "" {
			fail(w, 400, errors.New("send the telephone number in the JSON body"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		next.ServeHTTP(w, r)
	})
}

// The response is an allowlist. No raw call, event, contact, URI, endpoint,
// account name, trace, error text, configuration or peer identity leaves here.
type lookupReport struct {
	At           time.Time          `json:"at"`
	Node         string             `json:"node"`
	Site         string             `json:"site"`
	Servers      *lookupServers     `json:"servers,omitempty"`
	Registration lookupRegistration `json:"registration"`
	LastCall     *lookupCall        `json:"last_call,omitempty"`
	LastFailure  *lookupFailure     `json:"last_failure,omitempty"`
	Change       lookupChange       `json:"change"`
	Faults       []lookupFault      `json:"faults"`
	Limits       []string           `json:"limits"`
}

type lookupRegistration struct {
	State    string `json:"state"`
	Source   string `json:"source"`
	Contacts *int   `json:"contacts,omitempty"`
	Node     string `json:"node,omitempty"`
	Site     string `json:"site,omitempty"`
}

type lookupChange struct {
	State         string    `json:"state"`
	ID            int       `json:"id,omitempty"`
	At            time.Time `json:"at,omitzero"`
	DuringAttempt bool      `json:"during_attempt,omitempty"`
	PreviousID    int       `json:"previous_id,omitempty"`
	Sections      []string  `json:"sections,omitzero"`
}

type lookupFault struct {
	At      time.Time `json:"at"`
	Step    string    `json:"step"`
	Summary string    `json:"summary"`
	Action  string    `json:"action"`
	Code    int       `json:"code,omitempty"`
}

type lookupFailure struct {
	lookupFault
	Latest  bool      `json:"latest"`
	started time.Time // first matching leg of this failure, even if another call followed
}

func (s *Server) lookupHandler() http.HandlerFunc {
	// Keep an operator search burst from taking many concurrent copies of
	// the node's recent records. Never queue work on a signalling worker.
	slots := make(chan struct{}, 2)
	return func(w http.ResponseWriter, r *http.Request) {
		mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if mediaType != "application/json" {
			fail(w, 415, errors.New("send application/json"))
			return
		}
		number := readLookupNumber(r.Body)
		if number == "" {
			fail(w, 400, errors.New("send one UK or international telephone number"))
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			fail(w, 429, errors.New("other lookups are running, please retry"))
			return
		}
		cfg := s.App.Env.Cfg()
		out := lookupReport{At: time.Now().UTC(), Node: lookupLabel(cfg.Node.Name), Site: lookupLabel(cfg.Node.Site),
			Faults: []lookupFault{}, Limits: []string{"Registration records describe unexpired bindings. They do not prove that a phone is reachable.",
				"Call history covers the latest 5,000 completed legs of each server asked."}}
		out.registration(s.App, number)
		out.calls(s.App, number, out.legs(r.Context(), s.App, number))
		out.correlate(s.App, number, may(r, scopeAdmin))
		writeJSON(w, 200, out)
	}
}

func readLookupNumber(body io.Reader) string {
	// Reject duplicate or unknown keys, non-strings and trailing JSON.
	d := json.NewDecoder(body)
	is := func(want any) bool { v, err := d.Token(); return err == nil && v == want }
	var number string
	if !is(json.Delim('{')) || !is("number") || d.Decode(&number) != nil || !is(json.Delim('}')) {
		return ""
	}
	if _, err := d.Token(); err != io.EOF {
		return ""
	}
	return lookupNumber(number)
}

// Canonicalise a whole number, never a substring or a private SIP login.
func lookupNumber(input string) string {
	if len(input) == 0 || len(input) > 48 {
		return ""
	}
	s := strings.Trim(input, " ")
	s = strings.ReplaceAll(s, " ", "")
	for _, prefix := range []string{"+44", "0044", "44"} {
		if rest, ok := strings.CutPrefix(s, prefix+"(0)"); ok {
			s = prefix + rest
			break
		}
	}
	var digits strings.Builder
	depth := -1
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch >= '0' && ch <= '9':
			digits.WriteByte(ch)
		case ch == '+' && i == 0:
		case ch == '(' && depth < 0:
			depth = digits.Len()
		case ch == ')' && depth >= 0 && digits.Len() > depth:
			depth = -1
		case ch == '-' && i > 0 && i+1 < len(s) && s[i-1] != '-' && s[i-1] != '+':
		default:
			return ""
		}
	}
	if depth >= 0 {
		return ""
	}
	n := digits.String()
	if !strings.HasPrefix(s, "+") {
		switch {
		case strings.HasPrefix(n, "00"):
			n = n[2:]
		case strings.HasPrefix(n, "0"):
			n = "44" + n[1:]
		}
	}
	if len(n) < 8 || len(n) > 15 || n[0] == '0' {
		return ""
	}
	if strings.HasPrefix(n, "44") && (len(n) < 11 || len(n) > 12 || n[2] == '0') {
		return ""
	}
	return "+" + n
}

func lookupIdentity(value string) string {
	if !strings.Contains(value, ":") {
		return lookupNumber(value)
	}
	if len(value) > 512 {
		return ""
	}
	u, err := sip.ParseURI(value)
	if err != nil || u.Password != "" || u.Headers != "" || u.HasParam("phone-context") || strings.Contains(strings.ToLower(u.User), ";phone-context=") ||
		(u.Scheme != "tel" && (!u.IsSIP() || !u.UserIsPhone() && !strings.HasPrefix(u.User, "+"))) {
		return ""
	}
	return lookupNumber(u.Number())
}

func lookupLabel(label string) string {
	if len(label) > 96 || strings.ContainsAny(label, "\r\n\x00") {
		return ""
	}
	return label
}

func (out *lookupReport) registration(a *app.App, n string) {
	cfg := a.Env.Cfg()
	reg := lookupRegistration{State: "unknown", Source: "unknown"}
	count, unknownCount := 0, false
	// A replica's last writer and the node now responsible for its
	// registration can differ after failover.
	add := func(node, source string, contacts int) {
		if reg.State == "registered" {
			if reg.Node != node {
				reg.Node, reg.Site = "", ""
			}
			if reg.Source != source {
				reg.Source = "mixed"
			}
		} else {
			reg.State, reg.Source, reg.Node = "registered", source, lookupLabel(node)
			if node == cfg.Node.Name {
				reg.Site = out.Site
			} else if cl := a.Cluster; cl != nil && node != "" {
				if m, ok := cl.Member(node); ok {
					reg.Site = lookupLabel(m.Site)
				}
			}
		}
		if contacts < 0 {
			unknownCount = true
		} else {
			count += contacts
		}
	}
	if a.S != nil {
		reg.State = "not_registered"
		ids := []string{"tel:" + n, "sip:" + n + "@" + cfg.IMS.Domain}
		if strings.HasPrefix(n, "+44") {
			local := "0" + n[3:]
			ids = append(ids, "tel:"+local, "sip:"+local+"@"+cfg.IMS.Domain+";user=phone")
		}
		for _, id := range ids {
			cs, rec, ok := a.S.Reg.Contacts(id)
			if !ok || rec.State != "registered" || len(cs) == 0 {
				continue
			}
			node, source := cfg.Node.Name, "local"
			if cl := a.Cluster; cl != nil {
				key := registrar.Key(rec)
				it, ok := cl.Get(app.NSReg, key)
				if !ok || it.Del || it.Expired(out.At) {
					node, source = "", "unknown"
				} else {
					node = cl.Owner("scscf", key, it.Node)
					if it.Node != cl.Name() {
						source = "replica"
					}
				}
			}
			add(node, source, len(cs))
			break // implicit identities share the same contact set
		}
	} else if a.P != nil {
		// On a dedicated edge only authenticated public identities can
		// match. Never search a partial Contact or private identity.
		if total, _ := a.P.Count(); total <= 4096 {
			bindings := 0
			for _, ue := range a.P.UEs("") {
				if !ue.Expires.After(out.At) {
					continue
				}
				for _, impu := range ue.IMPUs {
					if lookupIdentity(impu) == n {
						bindings++
						break
					}
				}
			}
			if bindings > 0 {
				add(cfg.Node.Name, "local", bindings)
				out.Limits = append(out.Limits, "The access edge holds this registration. Its serving core is unverified.")
			}
		} else {
			out.Limits = append(out.Limits, "Access registrations were skipped because this edge has more than 4,096 bindings.")
		}
	}
	if a.A != nil {
		if u, ok := a.A.Users.ByNumber(n); ok && u.Enabled {
			if reg.State == "unknown" {
				reg.State = "not_registered"
			}
			if bs := a.A.Bindings(u.Username); len(bs) > 0 {
				add(cfg.Node.Name, "local", len(bs))
			}
			if cl := a.Cluster; cl != nil {
				// RemoteNodes looks up this account only. Never scan every
				// account's contacts or report a dead peer as serving.
				for _, node := range a.A.RemoteNodes(u.Username, cl.Alive) {
					add(node, "replica", -1)
				}
			}
		}
	}
	if !unknownCount && reg.State != "unknown" {
		reg.Contacts = &count
	}
	out.Registration = reg
}

func (out *lookupReport) correlate(a *app.App, n string, admin bool) {
	out.Change = lookupChange{State: "restricted"}
	var ref time.Time
	if out.LastFailure != nil {
		ref = out.LastFailure.At
	} else if out.LastCall != nil {
		ref = out.LastCall.At
	}
	if ref.IsZero() {
		if admin {
			out.Change.State = "unknown"
		}
		return
	}
	// These events carry a public telephone identity but no unique call
	// key. Time proximity is a lead only, never proof of a cause.
	for _, e := range a.Events.Recent(1000, "", "") {
		if e.Time.After(ref) || ref.Sub(e.Time) > 2*time.Minute || lookupIdentity(e.Subject) != n {
			continue
		}
		f := lookupFault{At: e.Time, Step: "registration"}
		switch e.Type {
		case "reg.refused", "reg.reject":
			f.Summary = "A registration attempt was refused."
			f.Action = "Check the public identity, subscriber profile and registration policy."
		case "reg.expire", "reg.terminated", "reg.deregister", "reg.release":
			f.Summary = "A registration expired or was released."
			f.Action = "Check for a later registration on the serving node."
		case "rx.reject":
			f.Step, f.Summary, f.Action = "policy", "Policy control rejected a media request.", "Review the policy decision and requested media."
		case "tas.barred", "tas.cug", "tas.identity":
			f.Step, f.Summary, f.Action = "services", "Subscriber services refused an attempt.", "Review call restrictions and identity permissions."
		default:
			continue
		}
		out.Faults = append(out.Faults, f)
		out.Limits = append(out.Limits, "A matching number event occurred within two minutes before the reference time. It may concern a different attempt.")
		break
	}
	if !admin {
		return
	}
	out.Change.State = "none"
	versions := a.Versions.List()
	if len(versions) == 0 {
		out.Change.State = "unknown"
		return
	}
	selected := -1
	for i, v := range versions {
		if !out.At.IsZero() && v.Time.After(out.At) || v.Time.After(ref) || ref.Sub(v.Time) > 15*time.Minute || v.ID <= 0 || v.Time.IsZero() {
			continue
		}
		if i+1 < len(versions) && v.Hash == versions[i+1].Hash {
			continue
		}
		if selected < 0 || v.Time.After(versions[selected].Time) {
			selected = i
		}
	}
	if selected >= 0 {
		v := versions[selected]
		out.Change = lookupChange{State: "near_call", ID: v.ID, At: v.Time}
		if selected+1 < len(versions) {
			out.Change.compare(a.Versions, versions[selected+1], v)
		}
		if f := out.LastFailure; f != nil {
			out.Change.State = "near_failure"
			out.Change.DuringAttempt = !f.started.IsZero() && v.Time.After(f.started)
		}
		out.Faults = append(out.Faults, lookupFault{At: out.Change.At, Step: "configuration",
			Summary: "A configuration version was saved in the preceding 15 minutes.",
			Action:  "Compare the saved versions. Timing alone cannot establish a cause."})
	}
}

// The selected server saves the new configuration after applying it. Compare
// that save only with its predecessor, never with current settings or another
// server's history. A missing or unverifiable pair leaves the save time intact.
func (c *lookupChange) compare(history *app.Versions, previous, current app.VersionInfo) {
	if previous.ID <= 0 || previous.ID != current.ID-1 || previous.Time.IsZero() || previous.Time.After(current.Time) {
		return
	}
	// Read at most two small snapshots, using the history's checksum check
	// and the same redaction as version review, including on old files.
	const maxSize = app.MaxLookupVersionBytes
	if previous.Size <= 0 || current.Size <= 0 || previous.Size > maxSize || current.Size > maxSize {
		return
	}
	read := func(id int) map[string]json.RawMessage {
		cfg, err := history.LoadForLookup(id)
		if err != nil {
			return nil
		}
		raw, err := json.Marshal(cfg)
		var fields map[string]json.RawMessage
		if err != nil || json.Unmarshal(raw, &fields) != nil {
			return nil
		}
		return fields
	}
	before, after := read(previous.ID), read(current.ID)
	if before == nil || after == nil {
		return
	}
	// Only fixed section names cross the API. Empty means compared but no
	// visible difference among these sections. Nil means unavailable.
	c.PreviousID = previous.ID
	c.Sections = []string{}
	for _, name := range []string{
		"accounts", "admission", "cluster", "diameter", "hosts", "icscf",
		"ims", "listeners", "media", "overload", "pcscf", "performance",
		"routing", "scscf", "sip_guard", "sms", "tas", "timers", "turn",
	} {
		if !bytes.Equal(before[name], after[name]) {
			c.Sections = append(c.Sections, name)
		}
	}
}
