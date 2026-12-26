package smsc

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sms"
)

// The request grammars of a kamailio-smsc deployment's MT endpoints: the
// fields in this order, nothing else.
const uuid = `[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}`

var (
	durableRe = regexp.MustCompile(`^operation_uuid=(` + uuid + `)&attempt_uuid=(` + uuid + `)&rp_reference=([0-9]{1,2}|1[01][0-9]|12[0-7])` +
		`&from=([0-9]{3,15})&to=([0-9]{3,15})&text_b64=([A-Za-z0-9_-]{1,280})&dcs=(0|8)&pid=([0-9]{1,2}|1[0-9]{2}|2[0-4][0-9]|25[0-5])` +
		`(?:&multipart_reference=([0-9]{1,2}|1[0-9]{2}|2[0-4][0-9]|25[0-5])&multipart_parts=([2-9]|10)&multipart_part=([1-9]|10))?$`)
	pduRe = regexp.MustCompile(`^operation_uuid=(` + uuid + `)&attempt_uuid=(` + uuid + `)&rp_reference=([0-9]{1,2}|1[01][0-9]|12[0-7])` +
		`&to=([0-9]{3,15})&rpdu_hex=(01(?:[0-9a-f]{2}){19,232})$`)
	credentialRe = regexp.MustCompile(`^to=([0-9]{3,15})&text_b64=([A-Za-z0-9_-]{1,90})$`)
)

// Handler serves the message API and, when configured, the endpoints of a
// durable SMS service.
func (s *SMSC) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k := s.conf.Load()
		d := k.cfg.Dispatch
		switch p := r.URL.Path; {
		case p == "/v1/messages" && r.Method == http.MethodPost && k.apiToken != "":
			s.apiSend(w, r, k)
		case strings.HasPrefix(p, "/v1/messages/") && r.Method == http.MethodGet && k.apiToken != "":
			s.apiStatus(w, r, k, strings.TrimPrefix(p, "/v1/messages/"))
		case d.Enabled && k.credToken != "" && p == "/internal/credential-mt/readiness" && r.Method == http.MethodGet:
			s.readiness(w, r, k)
		case d.Enabled && k.credToken != "" && p == "/internal/credential-mt" && r.Method == http.MethodPost:
			s.credential(w, r, k)
		case d.Enabled && k.pduDest != nil && p == "/internal/durable-mt-pdu" && r.Method == http.MethodPost:
			s.durable(w, r, k, true)
		case d.Enabled && p == "/internal/durable-mt" && r.Method == http.MethodPost:
			s.durable(w, r, k, false)
		default:
			plain(w, 404, "Not Found")
		}
	})
}

func plain(w http.ResponseWriter, code int, text string) {
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, text)
}

func loopback(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// bearerIs checks a request carries exactly one Authorization header with
// the expected value.
func bearerIs(r *http.Request, auth string) bool {
	vals := r.Header.Values("Authorization")
	if auth == "" || len(vals) != 1 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(vals[0]), []byte(auth)) == 1
}

// formRequest checks a dispatch request's metadata: from this host, one
// form Content-Type, the token, no query, and a body of 1..max octets.
func formRequest(w http.ResponseWriter, r *http.Request, token string, max int) (string, bool) {
	ct := r.Header.Values("Content-Type")
	if !loopback(r) || len(ct) != 1 || ct[0] != "application/x-www-form-urlencoded" || !bearerIs(r, token) {
		plain(w, 403, "Forbidden")
		return "", false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(max)+1))
	if err != nil || r.URL.RawQuery != "" || len(body) == 0 || len(body) > max {
		plain(w, 400, "Bad Request")
		return "", false
	}
	return string(body), true
}

// durable takes one delivery attempt from a durable SMS service
// (/internal/durable-mt, or /internal/durable-mt-pdu with the relay
// message built): it answers 202 once the MESSAGE is on its way, and
// reports the SIP outcome and then the handset's RP-ACK or RP-ERROR to
// the result URL.
func (s *SMSC) durable(w http.ResponseWriter, r *http.Request, k *compiled, pdu bool) {
	body, ok := formRequest(w, r, k.dispatchToken, 1024)
	if !ok {
		s.count("dispatch", "refused")
		return
	}
	var operation, attempt, to string
	var ref byte
	var rp []byte
	from := k.fromURI()
	if pdu {
		m := pduRe.FindStringSubmatch(body)
		if m == nil || !k.pduDest.MatchString(m[4]) {
			s.count("dispatch", "bad_request")
			plain(w, 400, "Bad Request")
			return
		}
		operation, attempt, to = m[1], m[2], m[4]
		n, _ := strconv.Atoi(m[3])
		ref = byte(n)
		rp, _ = hex.DecodeString(m[5])
		// The service built the relay message; its reference must be the
		// one it leased.
		if len(rp) < 2 || rp[0] != sms.RPDataNet || rp[1] != ref {
			s.count("dispatch", "bad_request")
			plain(w, 400, "Bad Request")
			return
		}
	} else {
		m := durableRe.FindStringSubmatch(body)
		if m == nil || k.dest == nil || !k.dest.MatchString(m[5]) {
			s.count("dispatch", "bad_request")
			plain(w, 400, "Bad Request")
			return
		}
		operation, attempt, to = m[1], m[2], m[5]
		n, _ := strconv.Atoi(m[3])
		ref = byte(n)
		sender := m[4]
		text, err := base64.RawURLEncoding.DecodeString(m[6])
		if err != nil || len(text) == 0 || !utf8.Valid(text) {
			s.count("dispatch", "bad_request")
			plain(w, 400, "Bad Request")
			return
		}
		dcs := byte(0)
		if m[7] == "8" {
			dcs = 8
		}
		pid, _ := strconv.Atoi(m[8])
		var c *sms.Concat
		if m[9] != "" {
			ref8, _ := strconv.Atoi(m[9])
			parts, _ := strconv.Atoi(m[10])
			seq, _ := strconv.Atoi(m[11])
			if seq > parts {
				s.count("dispatch", "bad_request")
				plain(w, 400, "Bad Request")
				return
			}
			c = &sms.Concat{Ref: uint16(ref8), Parts: parts, Seq: seq}
		}
		part, err := sms.EncodePart(string(text), dcs, c)
		if err != nil {
			s.count("dispatch", "bad_request")
			plain(w, 400, "Bad Request")
			return
		}
		deliver := sms.NewDeliver(sms.Number(sender), byte(pid), part, time.Now().UTC())
		rp = sms.DataToMS(ref, k.serviceCentre(sender), deliver.Bytes())
		from = k.senderURI(sender)
	}
	p := &pending{kind: kindDurable, operation: operation, attempt: attempt}
	if pdu {
		p.kind = kindPDU
	}
	key := corrKey(to, ref)
	if !s.corr.claim(key, p) {
		// The service leased the reference; a message still out holds it.
		s.count("dispatch", "busy")
		plain(w, 409, "Busy")
		return
	}
	ruri := k.handsetURI(to)
	msg := s.newMessage(k, ruri, from, ruri, rp)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	dst, err := s.target(ctx, k)
	cancel()
	if err != nil {
		s.corr.drop(key, p)
		s.count("dispatch", "unavailable")
		s.Log.Error("SMS dispatch: no route to the S-CSCF", "err", err)
		plain(w, 503, "Unavailable")
		return
	}
	go func() {
		code, local := s.send(msg, dst)
		evtype := "1"
		if local {
			evtype = "2"
		}
		ok := s.result(form{{"stage", "sip_final"}, {"operation_uuid", operation}, {"attempt_uuid", attempt},
			{"sip_code", strconv.Itoa(code)}, {"event_type", evtype}})
		if !ok {
			s.Log.Error("SMS dispatch: the SIP outcome could not be passed on", "status", code)
			return
		}
		// A proven failure before delivery: the service will try again
		// with the same reference, so free it.
		if code == 404 || code == 480 || code == 486 {
			s.corr.drop(key, p)
		}
	}()
	s.count("dispatch", "accepted")
	plain(w, 202, "Accepted")
}

// credential sends a one-shot message (a temporary password, say) from
// the service number: never resent, and its report only noted.
func (s *SMSC) credential(w http.ResponseWriter, r *http.Request, k *compiled) {
	body, ok := formRequest(w, r, k.credToken, 128)
	if !ok {
		return
	}
	m := credentialRe.FindStringSubmatch(body)
	if m == nil || k.credDest == nil || !k.credDest.MatchString(m[1]) {
		plain(w, 400, "Bad Request")
		return
	}
	to := m[1]
	text, err := base64.RawURLEncoding.DecodeString(m[2])
	if err != nil || len(text) == 0 || len(text) > 70 || k.credPattern == nil || !k.credPattern.Match(text) {
		plain(w, 400, "Bad Request")
		return
	}
	// References 128-255 are this endpoint's; the durable service leases
	// 0-127, so the two never meet, even after a restart.
	ref, ok := s.corr.free(to, 128, 255, 128+int(time.Now().Unix()%128))
	p := &pending{kind: kindCredential}
	if !ok || !s.corr.claim(corrKey(to, ref), p) {
		s.Log.Error("SMS credential message: no free RP reference")
		plain(w, 503, "Unavailable")
		return
	}
	key := corrKey(to, ref)
	sender := k.cfg.Dispatch.Credential.From
	part, err := sms.EncodePart(string(text), 0x08, nil)
	if err != nil {
		s.corr.drop(key, p)
		plain(w, 400, "Bad Request")
		return
	}
	deliver := sms.NewDeliver(sms.Number(sender), 0, part, time.Now().UTC())
	ruri := k.handsetURI(to)
	msg := s.newMessage(k, ruri, k.senderURI(sender), ruri, sms.DataToMS(ref, k.serviceCentre(sender), deliver.Bytes()))
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	dst, err := s.target(ctx, k)
	cancel()
	if err != nil {
		s.corr.drop(key, p)
		s.Log.Error("SMS credential message: no route to the S-CSCF", "err", err)
		plain(w, 503, "Unavailable")
		return
	}
	go func() {
		code, _ := s.send(msg, dst)
		s.Log.Info("SMS credential message: SIP outcome", "status", code)
		if code >= 300 {
			s.corr.drop(key, p)
		}
	}()
	s.count("dispatch", "credential")
	// Sent, not delivered: the caller must never send the same one again.
	plain(w, 200, "OK")
}

// readiness answers the credential sender's check that this endpoint is
// the one it expects.
func (s *SMSC) readiness(w http.ResponseWriter, r *http.Request, k *compiled) {
	if !loopback(r) || !bearerIs(r, k.credToken) {
		plain(w, 403, "Forbidden")
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1))
	if r.URL.RawQuery != "" || len(body) > 0 {
		plain(w, 400, "Bad Request")
		return
	}
	plain(w, 200, k.cfg.Dispatch.Credential.Readiness)
}

// ---------------------------------------------------------------- message API

type apiRequest struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Text     string `json:"text"`
	Callback string `json:"callback"`
}

var alnumSender = regexp.MustCompile(`^[A-Za-z0-9 ._-]{1,11}$`)

// apiSend queues a message for a handset of this network:
// POST /v1/messages {"from","to","text","callback"} answers 202 with the
// message's id and parts.
func (s *SMSC) apiSend(w http.ResponseWriter, r *http.Request, k *compiled) {
	if !bearerIs(r, k.apiToken) {
		jsonReply(w, 401, map[string]string{"error": "unauthorized"})
		return
	}
	var req apiRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		jsonReply(w, 400, map[string]string{"error": "body must be JSON"})
		return
	}
	to := strings.TrimPrefix(strings.TrimSpace(req.To), "+")
	from := strings.TrimSpace(req.From)
	switch {
	case !numberRe.MatchString(to):
		jsonReply(w, 400, map[string]string{"error": "to must be a number"})
		return
	case !numberRe.MatchString(strings.TrimPrefix(from, "+")) && !alnumSender.MatchString(from):
		jsonReply(w, 400, map[string]string{"error": "from must be a number or a name of up to 11 letters and digits"})
		return
	case req.Text == "" || !utf8.ValidString(req.Text):
		jsonReply(w, 400, map[string]string{"error": "text is required"})
		return
	}
	if req.Callback != "" {
		if u, err := url.Parse(req.Callback); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			jsonReply(w, 400, map[string]string{"error": "callback must be an http:// or https:// URL"})
			return
		}
	}
	id, parts, err := s.q.fromAPI(k, strings.TrimPrefix(from, "+"), to, req.Text, req.Callback)
	switch {
	case errors.Is(err, sms.ErrTooLong):
		jsonReply(w, 400, map[string]string{"error": "text is longer than " + strconv.Itoa(k.cfg.Queue.MaxParts) + " parts"})
		return
	case errors.Is(err, errCongested):
		s.count("api", "congested")
		jsonReply(w, 503, map[string]string{"error": "the message queue is full; try again later"})
		return
	case err != nil:
		s.Log.Error("SMS API: a message could not be queued", "err", err)
		jsonReply(w, 503, map[string]string{"error": "could not queue the message"})
		return
	}
	s.count("api", "queued")
	jsonReply(w, 202, map[string]any{"id": id, "parts": parts})
}

// Notice queues a text message from the network itself to a handset (a
// service message: "you have a new voicemail"), delivered like any other:
// now, or when the handset next registers.
func (s *SMSC) Notice(from, to, text string) error {
	to = strings.TrimPrefix(strings.TrimSpace(to), "+")
	from = strings.TrimPrefix(strings.TrimSpace(from), "+")
	switch {
	case !numberRe.MatchString(to):
		return errors.New("sms: the recipient must be a number")
	case !numberRe.MatchString(from) && !alnumSender.MatchString(from):
		return errors.New("sms: the sender must be a number or a name of up to 11 letters and digits")
	case text == "" || !utf8.ValidString(text):
		return errors.New("sms: no text")
	}
	if err := s.q.fromNetwork(s.conf.Load(), from, to, text); err != nil {
		return err
	}
	s.count("api", "queued")
	return nil
}

func (s *SMSC) apiStatus(w http.ResponseWriter, r *http.Request, k *compiled, id string) {
	if !bearerIs(r, k.apiToken) {
		jsonReply(w, 401, map[string]string{"error": "unauthorized"})
		return
	}
	sum, ok := s.q.summary(id)
	if !ok {
		jsonReply(w, 404, map[string]string{"error": "no such message"})
		return
	}
	jsonReply(w, 200, sum)
}

func jsonReply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
