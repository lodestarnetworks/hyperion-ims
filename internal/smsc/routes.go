package smsc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sms"
)

// route is a compiled sms.routes entry.
type route struct {
	config.SMSRoute
	to, from *regexp.Regexp
	fields   [][2]string // name, source
	acks     map[int]bool
}

func compileRoute(rc config.SMSRoute, log *slog.Logger) (*route, error) {
	rt := &route{SMSRoute: rc, acks: map[int]bool{}}
	var err error
	if rc.To != "" {
		if rt.to, err = regexp.Compile(rc.To); err != nil {
			return nil, err
		}
	}
	if rc.From != "" {
		if rt.from, err = regexp.Compile(rc.From); err != nil {
			return nil, err
		}
	}
	fields := rc.Fields
	if len(fields) == 0 {
		fields = config.SMSFormFields
		if rc.Format == "json" {
			fields = []string{"from", "to", "text", "sip_call_id", "rp_reference", "tp_reference", "dcs", "pid",
				"multipart_reference", "multipart_parts", "multipart_part", "status_report"}
		}
	}
	for _, f := range fields {
		name, src, ok := strings.Cut(f, "=")
		if !ok {
			src = name
		}
		rt.fields = append(rt.fields, [2]string{strings.TrimSpace(name), strings.TrimSpace(src)})
	}
	for _, c := range rc.AckCodes {
		rt.acks[c] = true
	}
	return rt, nil
}

// mo is a decoded SMS-SUBMIT from a handset.
type mo struct {
	in  incoming
	rp  *sms.RP
	sub *sms.Submit
	ud  sms.UserData
	to  string
}

func (rt *route) matches(m *mo) bool {
	if rt.to != nil && !rt.to.MatchString(m.to) || rt.from != nil && !rt.from.MatchString(m.in.number) {
		return false
	}
	_, multi := m.ud.Header.Concat()
	if rt.SinglePart && (multi || m.sub.UDHI) {
		return false
	}
	if rt.TextOnly && (m.sub.DCS != 0x00 && m.sub.DCS != 0x08 || m.sub.PID != 0) {
		return false
	}
	if rt.MaxLength > 0 && utf8.RuneCountInString(m.ud.Text) > rt.MaxLength {
		return false
	}
	return true
}

// submit routes an RP-DATA (an SMS-SUBMIT) from a handset.
func (s *SMSC) submit(in incoming, rp *sms.RP) {
	k := s.conf.Load()
	if in.number == "" {
		// Only the identity the network asserts may own a message.
		s.count("mo", "no_identity")
		s.Log.Warn("SMS: a message without one asserted identity was ignored")
		return
	}
	for _, rt := range k.routes {
		if rt.Raw && (rt.from == nil || rt.from.MatchString(in.number)) {
			s.take(k, rt, &mo{in: in, rp: rp})
			return
		}
	}
	sub, err := sms.ParseSubmit(rp.UserData)
	if err != nil {
		s.count("mo", "not_submit")
		s.Log.Warn("SMS: a handset's RP-DATA held no usable SMS-SUBMIT", "err", err)
		return
	}
	ud, err := sub.UserData()
	if err != nil {
		s.count("mo", "malformed")
		s.Log.Warn("SMS: a handset's SMS-SUBMIT has malformed user data")
		return
	}
	m := &mo{in: in, rp: rp, sub: sub, ud: ud, to: strings.TrimPrefix(sub.DA.Value, "+")}
	if sub.DA.TON == sms.TONAlphanumeric || !numberRe.MatchString(m.to) || !numberRe.MatchString(in.number) ||
		len(ud.Text) == 0 && len(ud.Data) == 0 {
		s.count("mo", "invalid")
		s.Log.Warn("SMS: a message with an unusable sender, destination or text was ignored")
		return
	}
	for _, rt := range k.routes {
		if !rt.Raw && rt.matches(m) {
			s.take(k, rt, m)
			return
		}
	}
	s.count("mo", "no_route")
	s.toHandset(in.number, in.uri, sms.Error(rp.Ref, sms.CauseTransferRejected))
}

// take carries out a route's action on a message.
func (s *SMSC) take(k *compiled, rt *route, m *mo) {
	switch rt.Action {
	case "drop":
		s.count("mo", "dropped")
		s.st.route(rt.Name, "dropped")
	case "reject":
		s.count("mo", "rejected")
		s.st.route(rt.Name, "rejected")
		s.toHandset(m.in.number, m.in.uri, sms.Error(m.rp.Ref, byte(rt.Cause)))
	case "deliver":
		if err := s.q.fromSubmit(k, m); err != nil {
			// No acknowledgement: the handset will try again.
			s.count("mo", "queue_failed")
			s.st.route(rt.Name, "failed")
			s.Log.Error("SMS: a message could not be queued", "err", err)
			return
		}
		s.count("mo", "queued")
		s.st.route(rt.Name, "taken")
		s.toHandset(m.in.number, m.in.uri, sms.Ack(m.rp.Ref, time.Now()))
	case "webhook":
		code, err := s.webhook(k, rt, m)
		switch {
		case err == nil && rt.acks[code]:
			s.count("mo", "accepted")
			s.st.route(rt.Name, "taken")
			s.toHandset(m.in.number, m.in.uri, sms.Ack(m.rp.Ref, time.Now()))
		case err == nil && code >= 400 && code < 500 && rt.Cause > 0:
			s.count("mo", "refused")
			s.st.route(rt.Name, "refused")
			s.toHandset(m.in.number, m.in.uri, sms.Error(m.rp.Ref, byte(rt.Cause)))
		default:
			// No acknowledgement on refusal, doubt or failure: the handset
			// tries again, and the service must recognise a repeat.
			s.count("mo", "not_taken")
			s.st.route(rt.Name, "failed")
			why := strconv.Itoa(code)
			if err != nil {
				why = err.Error()
			}
			s.Log.Warn("SMS route did not take a message", "route", rt.Name, "result", why)
		}
	}
}

// values are what a webhook can send about a message.
func (m *mo) values() map[string]string {
	v := map[string]string{
		"from": m.in.number, "sip_call_id": m.in.callID, "cseq": m.in.cseq, "rp_reference": strconv.Itoa(int(m.rp.Ref)),
		"rpdu_hex": hex.EncodeToString(m.in.body), "tpdu_hex": hex.EncodeToString(m.rp.UserData), "served": m.in.uri,
	}
	if m.sub != nil {
		v["to"] = m.to
		v["tp_reference"] = strconv.Itoa(int(m.sub.MR))
		v["dcs"] = strconv.Itoa(int(m.sub.DCS))
		v["pid"] = strconv.Itoa(int(m.sub.PID))
		v["status_report"] = "0"
		if m.sub.StatusReport {
			v["status_report"] = "1"
		}
		payload := []byte(m.ud.Text)
		if sms.ParseDCS(m.sub.DCS).Alphabet == sms.Alphabet8Bit {
			payload = m.ud.Data
		}
		v["text"] = string(payload)
		v["text_b64"] = base64.RawURLEncoding.EncodeToString(payload)
		v["multipart_reference"], v["multipart_parts"], v["multipart_part"] = "", "", ""
		if c, ok := m.ud.Header.Concat(); ok {
			v["multipart_reference"] = strconv.Itoa(int(c.Ref))
			v["multipart_parts"] = strconv.Itoa(c.Parts)
			v["multipart_part"] = strconv.Itoa(c.Seq)
		}
	}
	return v
}

// form is an ordered set of form fields.
type form [][2]string

func (f form) encode() string {
	var b strings.Builder
	for i, kv := range f {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(url.QueryEscape(kv[0]))
		b.WriteByte('=')
		b.WriteString(url.QueryEscape(kv[1]))
	}
	return b.String()
}

// webhook posts a message to a route's service and returns its status.
func (s *SMSC) webhook(k *compiled, rt *route, m *mo) (int, error) {
	vals := m.values()
	var body []byte
	ctype := "application/x-www-form-urlencoded"
	if rt.Format == "json" {
		var b bytes.Buffer
		b.WriteByte('{')
		for i, f := range rt.fields {
			if i > 0 {
				b.WriteByte(',')
			}
			kj, _ := json.Marshal(f[0])
			vj, _ := json.Marshal(vals[f[1]])
			b.Write(kj)
			b.WriteByte(':')
			b.Write(vj)
		}
		b.WriteByte('}')
		body, ctype = b.Bytes(), "application/json"
	} else {
		var f form
		for _, fl := range rt.fields {
			f = append(f, [2]string{fl[0], vals[fl[1]]})
		}
		body = []byte(f.encode())
	}
	token := ""
	if rt.TokenFile != "" {
		token = s.token(rt.TokenFile, "sms.routes "+rt.Name+" token_file")
		if token == "" {
			return 0, errNoToken
		}
	}
	return s.post(rt.URL, ctype, token, body, rt.Timeout.Duration)
}

type errString string

func (e errString) Error() string { return string(e) }

const errNoToken = errString("the route's token file is unreadable")

// post sends one HTTP POST and gives the response status (the body is
// read, at most 4 KiB, and ignored).
func (s *SMSC) post(u, ctype, auth string, body []byte, timeout time.Duration) (int, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", ctype)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	res, err := s.client.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	res.Body.Close()
	return res.StatusCode, nil
}

// result posts one outcome to the dispatching service (one attempt, as
// kamailio-smsc does: the service settles messages whose outcome it
// never hears).
func (s *SMSC) result(f form) bool {
	k := s.conf.Load()
	d := k.cfg.Dispatch
	if d.ResultURL == "" {
		return false
	}
	code, err := s.post(d.ResultURL, "application/x-www-form-urlencoded", k.resultToken, []byte(f.encode()), 3*time.Second)
	if err != nil {
		s.Log.Error("SMS dispatch: result callback failed", "err", err)
		return false
	}
	if code != 200 && code != 204 {
		s.Log.Error("SMS dispatch: result callback refused", "status", code)
		return false
	}
	return true
}
