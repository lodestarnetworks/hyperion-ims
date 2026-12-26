package scscf

import (
	"context"
	"strconv"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/ifc"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// SMSType is the body type of SMS over IP (TS 24.341 §7.3).
const SMSType = "application/vnd.3gpp.sms"

// isSMS reports whether a request carries an SMS over IP relay message.
func isSMS(m *sip.Message) bool {
	ct := strings.ToLower(strings.TrimSpace(m.Get(sip.HdrContentType)))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	return ct == SMSType
}

// refuseSMS answers a request carrying an SMS relay message that did not
// come from the network's SMS service. Only a service centre (an SMS
// application server, or the IP-SM-GW of TS 24.341 §5.3.2) sends relay
// messages to handsets: one from anywhere else would reach them with
// whatever sender and content its author chose, past the service
// centre's checks, charging and records. A 415 carries the body types a
// MESSAGE may have instead (RFC 3261 §21.4.13).
func (s *SCSCF) refuseSMS(r *proxy.Request, from string, code int, reason string) {
	s.M.Sessions.With("scscf", "sms", "refused").Inc()
	src := ""
	if r.In.Recv != nil {
		src = r.In.Recv.Src.String()
	}
	s.Log.Debug("SMS relay message refused", "from", from, "source", src, "call_id", r.In.CallID())
	var extra []sip.Header
	if code == 415 {
		extra = []sip.Header{{Name: sip.HdrAccept, Value: "text/plain"}}
	}
	r.Reply(code, reason, extra)
}

// builtinSMS sends a subscriber's SMS (a MESSAGE with an RP message: the
// SMS-SUBMIT, or a report on one delivered to it) to this node's SMS
// application server when it serves every subscriber (sms.attach: all),
// as an iFC evaluated before the HSS ones would be. An unreachable server
// fails the request (default handling: terminate) rather than letting it
// go on towards the service centre address it names.
func (s *SCSCF) builtinSMS(r *proxy.Request, served string) bool {
	cfg := s.Cfg()
	if !cfg.SMS.Enabled || cfg.SMS.Attach != "all" || cfg.SMS.Name == "" || r.In.Method != sip.MethodMessage || !isSMS(r.In) {
		return false
	}
	f := &ifc.IFC{Priority: -1, AS: ifc.AppServer{ServerName: cfg.SMS.Name, DefaultHandling: 1}}
	s.toAS(r, f, iscState{SessionCase: ifc.Originating, ServedUser: served, LastPriority: -1, Registered: true, Builtin: true},
		func(st *iscState) { s.originating(r, st) })
	return true
}

// smsRegister tells this node's SMS application server (sms.attach: all)
// of a registration or its end, as a third-party REGISTER would for an
// iFC, so it can deliver messages waiting for the subscriber.
func (s *SCSCF) smsRegister(rec *registrar.Record, expires int) {
	cfg := s.Cfg()
	if !cfg.SMS.Enabled || cfg.SMS.Attach != "all" || cfg.SMS.Name == "" {
		return
	}
	reg := proxy.NewRequest(sip.MethodRegister, cfg.SMS.Name, "<"+s.selfURI("", "")+">;tag="+sip.NewTag(),
		"<"+rec.IMPU+">", sip.NewCallID(s.selfHostPort()), 1)
	reg.Headers = append(reg.Headers,
		sip.Header{Name: sip.HdrContact, Value: "<sip:" + s.selfHostPort() + ">;expires=" + strconv.Itoa(expires)},
		sip.Header{Name: sip.HdrExpires, Value: strconv.Itoa(expires)})
	// The registered identity is often the IMSI's: the set's numbers tell
	// the server whose messages can now be delivered.
	if len(rec.Implicit) > 0 {
		reg.Headers = append(reg.Headers, sip.Header{Name: sip.HdrPAssociatedURI, Value: "<" + strings.Join(rec.Implicit, ">, <") + ">"})
	}
	timeout := cfg.SCSCF.ISC.Timeout.Duration
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	res, err := s.Node.SendRequestVetted(ctx, reg, "", timeout) // sms.name, configured
	if err == nil && res.StatusCode/100 == 2 {
		s.M.ISC.With("register_ok").Inc()
		return
	}
	s.M.ISC.With("register_failed").Inc()
}

// ---------------------------------------------------------------- caller preferences

// preferred applies a request's caller preferences (RFC 3841) to the
// contacts it may reach: an Accept-Contact predicate with "require" keeps
// the contacts whose feature tags (RFC 3840) match it ("explicit": only
// those that list every tag), and a Reject-Contact predicate removes the
// contacts that match it. SMS over IP asks for +g.3gpp.smsip this way
// (TS 24.341 §5.3.2.4), so a message is not sent to a device that cannot
// take it.
func preferred(m *sip.Message, contacts []registrar.Contact) []registrar.Contact {
	accept := predicates(m.Values(sip.HdrAcceptContact))
	reject := predicates(m.Values(sip.HdrRejectContact))
	if len(accept) == 0 && len(reject) == 0 {
		return contacts
	}
	var out []registrar.Contact
	for _, c := range contacts {
		feats := featureTags(c.Params)
		keep := true
		for _, p := range accept {
			if !p.require {
				continue
			}
			match, explicit := p.matches(feats)
			if !match || p.explicit && !explicit {
				keep = false
				break
			}
		}
		for _, p := range reject {
			if match, explicit := p.matches(feats); match && explicit {
				keep = false
			}
		}
		if keep {
			out = append(out, c)
		}
	}
	return out
}

type predicate struct {
	tags              map[string]string
	require, explicit bool
}

// predicates parses Accept-Contact or Reject-Contact values ("*;tags").
func predicates(values []string) []predicate {
	var out []predicate
	for _, v := range values {
		v = strings.TrimSpace(v)
		if !strings.HasPrefix(v, "*") {
			continue
		}
		p := predicate{tags: map[string]string{}}
		for name, val := range paramMap(v[1:]) {
			switch name {
			case "require":
				p.require = true
			case "explicit":
				p.explicit = true
			case "q":
			default:
				p.tags[name] = val
			}
		}
		if len(p.tags) > 0 {
			out = append(out, p)
		}
	}
	return out
}

// featureTags are a contact's feature parameters (RFC 3840 §9): the
// base tags and the "+" ones.
func featureTags(params string) map[string]string {
	out := map[string]string{}
	for name, val := range paramMap(params) {
		if strings.HasPrefix(name, "+") && name != "+sip.instance" || baseTag(name) {
			out[name] = val
		}
	}
	return out
}

func baseTag(n string) bool {
	switch n {
	case "audio", "video", "text", "data", "control", "application", "automata", "class", "duplex",
		"mobility", "description", "events", "priority", "methods", "schemes", "isfocus", "actor", "language", "type":
		return true
	}
	return false
}

// paramMap splits ";a;b=1;c=\"x,y\"" into lower-case names and values
// (quotes kept).
func paramMap(s string) map[string]string {
	out := map[string]string{}
	var parts []string
	start, quoted := 0, false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			quoted = !quoted
		case ';':
			if !quoted {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		name, val, _ := strings.Cut(p, "=")
		out[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(val)
	}
	return out
}

// matches tells whether a contact's feature set satisfies the predicate,
// and whether it does so explicitly (it lists every tag).
func (p predicate) matches(feats map[string]string) (match, explicit bool) {
	explicit = true
	for name, want := range p.tags {
		have, ok := feats[name]
		if !ok {
			explicit = false
			continue
		}
		if !valueMatches(want, have) {
			return false, false
		}
	}
	return true, explicit
}

// valueMatches compares feature values: booleans (no value means TRUE),
// token lists (any shared token) and strings in <> (exact).
func valueMatches(want, have string) bool {
	norm := func(v string) string {
		v = strings.Trim(strings.TrimSpace(v), `"`)
		if v == "" {
			return "true"
		}
		return v
	}
	want, have = norm(want), norm(have)
	if strings.HasPrefix(want, "<") {
		return want == have
	}
	haveSet := map[string]bool{}
	for _, t := range strings.Split(have, ",") {
		haveSet[strings.ToLower(strings.TrimSpace(t))] = true
	}
	for _, t := range strings.Split(want, ",") {
		t = strings.ToLower(strings.TrimSpace(t))
		if neg, ok := strings.CutPrefix(t, "!"); ok {
			if !haveSet[neg] {
				return true
			}
			continue
		}
		if haveSet[t] {
			return true
		}
	}
	return false
}
