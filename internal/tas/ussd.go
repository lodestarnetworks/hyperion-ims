package tas

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// USSD using IMS (USSI, TS 24.390). A handset sends a USSD string such as
// *#100# in an INVITE (Recv-Info: g.3gpp.ussd, a body of type
// application/vnd.3gpp.ussd+xml); the AS accepts the session, asks for
// more input with INFO requests of the g.3gpp.ussd info package (RFC 6086)
// and ends it with a BYE carrying the final text.

const (
	ussdType    = sip.USSDType
	ussdPackage = sip.USSDPackage
	ussdMaxText = 182 // characters a USSD message holds (GSM 7-bit, TS 23.038)
)

type ussdData struct {
	XMLName  xml.Name `xml:"ussd-data"`
	Language string   `xml:"language,omitempty"`
	String   string   `xml:"ussd-string,omitempty"`
	Error    int      `xml:"error-code,omitempty"`
}

// TS 24.390 section 5.1.3.3. There is no dedicated timeout code.
const ussdErrUnknown = 1

func ussdBody(text string, code int) []byte {
	if len([]rune(text)) > ussdMaxText {
		text = string([]rune(text)[:ussdMaxText])
	}
	b, _ := xml.Marshal(ussdData{Language: "en", String: text, Error: code})
	return append([]byte(xml.Header), b...)
}

// bodyParts returns the parts of a message body by content type (the body
// itself when it is not multipart).
func bodyParts(m *sip.Message) map[string][]byte {
	out := map[string][]byte{}
	mt, params, err := mime.ParseMediaType(m.Get(sip.HdrContentType)) // with its boundary
	if err != nil {
		return out
	}
	if !strings.HasPrefix(mt, "multipart/") {
		out[mt] = m.Body
		return out
	}
	r := multipart.NewReader(bytes.NewReader(m.Body), params["boundary"])
	for {
		p, err := r.NextPart()
		if err != nil {
			return out
		}
		b, _ := io.ReadAll(io.LimitReader(p, 64<<10))
		if t, _, err := mime.ParseMediaType(p.Header.Get("Content-Type")); err == nil {
			out[t] = b
		}
	}
}

// Reject ambiguous or truncated input. In particular a malformed body
// must never turn into a supplementary-service change from the URI.
func ussdInput(m *sip.Message) (string, bool) {
	var body []byte
	found := false
	for _, part := range m.Parts() {
		typ, _, err := mime.ParseMediaType(part.Type)
		if err != nil || typ != ussdType {
			continue
		}
		if found || len(part.Body) > 8192 {
			return "", false
		}
		found, body = true, part.Body
	}
	if !found {
		if m.ContentType() == ussdType || strings.HasPrefix(m.ContentType(), "multipart/") {
			return "", false
		}
		return "", true
	}
	var doc struct {
		XMLName  xml.Name `xml:"ussd-data"`
		Values   []string `xml:"ussd-string"`
		Language []string `xml:"language"`
		Errors   []string `xml:"error-code"`
	}
	dec := xml.NewDecoder(bytes.NewReader(body))
	if dec.Decode(&doc) != nil || len(doc.Values) != 1 || len(doc.Language) > 1 || len(doc.Errors) != 0 {
		return "", false
	}
	for {
		token, err := dec.Token()
		if err == io.EOF {
			break
		}
		text, ok := token.(xml.CharData)
		if err != nil || !ok || len(bytes.TrimSpace(text)) != 0 {
			return "", false
		}
	}
	text := strings.TrimSpace(doc.Values[0])
	return text, text != "" && utf8.RuneCountInString(text) <= ussdMaxText
}

// An empty recognised string is invalid USSI, never a voice invitation.
func ussdOf(m *sip.Message) (string, bool) {
	if !m.USSIInvite() {
		return "", false
	}
	text, valid := ussdInput(m)
	if !valid {
		return "", true
	}
	if text == "" {
		text = dialString(m.RequestURI)
		if !mmiRe.MatchString(text) || utf8.RuneCountInString(text) > ussdMaxText {
			return "", true
		}
	}
	return text, true
}

// ussdSession is one USSI dialog.
type ussdSession struct {
	d              *dialog
	s              served
	ctx            context.Context
	cancel         context.CancelFunc
	in             chan string
	steps          int
	interactive    bool
	waiting        atomic.Bool
	invite         uint32
	fromTag, toTag string
}

// reply sends text: as a question (INFO, waiting for the user's answer)
// or as the final message (BYE). It returns the answer.
func (u *ussdSession) reply(text string, final bool) (string, bool) {
	if final || !u.interactive || u.steps >= 20 {
		u.d.hangupWith("", ussdType, ussdBody(text, 0))
		return "", false
	}
	u.steps++
	u.waiting.Store(true)
	m := u.d.request(sip.MethodInfo)
	m.Add(sip.HdrInfoPackage, ussdPackage)
	m.Add(sip.HdrContentDisposition, "Info-Package")
	m.SetBody(ussdType, ussdBody(text, 0))
	if resp, err := u.d.send(m, 10*time.Second); err != nil || resp.StatusCode/100 != 2 {
		u.d.hangupWith("", ussdType, ussdBody("This service is unavailable.", ussdErrUnknown))
		return "", false
	}
	select {
	case ans := <-u.in:
		return ans, true
	case <-u.ctx.Done():
		return "", false
	case <-time.After(90 * time.Second):
		u.d.hangupWith("", ussdType, ussdBody("Session timed out.", ussdErrUnknown))
		return "", false
	}
}

// Keep remote dialog checks separate from the URI used for dispatch.
func (u *ussdSession) matches(m *sip.Message) bool {
	return u.d.callID == m.CallID() && u.fromTag == m.FromTag() && u.toTag == m.ToTag()
}

func (u *ussdSession) info(r *proxy.Request) {
	if !strings.EqualFold(r.In.Get(sip.HdrInfoPackage), ussdPackage) {
		r.Reply(469, "Bad Info Package", []sip.Header{{Name: sip.HdrRecvInfo, Value: ussdPackage}})
		return
	}
	text, ok := ussdInput(r.In)
	if !ok || text == "" {
		r.Reply(400, "Invalid USSD body", nil)
		return
	}
	if !u.waiting.CompareAndSwap(true, false) {
		r.Reply(491, "Request Pending", nil)
		return
	}
	r.Reply(200, "OK", nil)
	select {
	case u.in <- text:
	case <-u.ctx.Done():
	}
}

// ussdCall accepts a USSI session and runs the service for its string.
func (t *TAS) ussdCall(r *proxy.Request, s served, code string) {
	n, _, valid := r.In.CSeq()
	if !valid || code == "" || r.In.FromTag() == "" {
		r.Reply(400, "Invalid USSD request", nil)
		return
	}
	if !s.reg || s.key == "" {
		r.Reply(403, "Registration required", nil)
		return
	}
	d := t.uasDialog(r, "ussd")
	if d.target == "" {
		r.Reply(400, "Missing Contact", nil)
		return
	}
	sess := &ussdSession{d: d, s: s, in: make(chan string, 1), invite: n, fromTag: r.In.FromTag(), toTag: r.ST.ToTag(), interactive: r.In.HasOption(sip.HdrRecvInfo, ussdPackage)}
	sess.ctx, sess.cancel = context.WithCancel(context.Background())
	d.ussi = sess
	d.whenEnded(func(string) { sess.cancel() })
	t.track(d)
	addr := t.Cfg().TAS.Media.Address
	if a := t.Cfg().TAS.Media.Advertise; a != "" {
		addr = a
	}
	var body []byte
	if offer := r.In.SDP(); len(offer) > 0 {
		body = sdp.RejectMedia(offer, addr)
		if len(body) == 0 {
			d.end("tas")
			r.Reply(488, "Invalid USSD session description", nil)
			return
		}
	}
	t.answer(r, d, body, sip.Header{Name: sip.HdrRecvInfo, Value: ussdPackage}, sip.Header{Name: sip.HdrAccept, Value: ussdType + ", application/sdp, multipart/mixed"})
	safe.Go(t.Log, "tas USSD session", func() { t.serveUSSD(sess, code) })
}

// serveUSSD runs the service for a USSI session's string once the handset
// has confirmed the dialog, then ends the session. A panic in the service
// is logged with its stack and counted (and logged as "USSD service
// panic", as before), and the session still ends.
func (t *TAS) serveUSSD(sess *ussdSession, code string) {
	d := sess.d
	defer func() {
		sess.cancel()
		d.hangup("")
	}()
	defer safe.Handle(t.Log, "tas USSD session", func(any) { t.Log.Error("USSD service panic") })
	// answer owns the INVITE timeout. Do not execute a service or
	// change a setting before the handset confirms this dialog.
	select {
	case <-d.acked:
	case <-sess.ctx.Done():
		return
	}
	if sess.ctx.Err() != nil {
		return
	}
	t.Emit("tas.ussd", "tas", sess.s.key, "USSD session", nil)
	t.runUSSD(sess, code)
}

// runUSSD answers a USSD string: supplementary service codes first, then
// the configured codes.
func (t *TAS) runUSSD(u *ussdSession, code string) {
	if text, ok := t.mmi(u.s, code); ok {
		u.reply(text, true)
		t.ccRelease(u.s.key)
		return
	}
	c, ok := t.ussdCode(code)
	if !ok {
		u.d.hangupWith("", ussdType, ussdBody("This code is not recognised.", ussdErrUnknown))
		return
	}
	switch c.App {
	case "my-number", "voicemail-status", "call-settings":
		u.reply(t.subscriberInfo(u.s, c.App), true)
	case "subscriber-menu":
		t.subscriberMenu(u, c)
	case "text":
		u.reply(c.Text, true)
	case "command":
		text, err := t.ussdCommand(u.ctx, c, u.s, code)
		if err != nil {
			t.Log.Warn("USSD command failed")
			text = "This service is not available. Please try again later."
		}
		u.reply(text, true)
	case "webhook":
		t.ussdWebhook(u, c, code)
	default:
		u.reply("This service is not available.", true)
	}
}

func (t *TAS) ussdCode(code string) (config.USSDCode, bool) {
	for _, c := range t.Cfg().TAS.USSD {
		if re, ok := strings.CutPrefix(c.Code, "re:"); ok {
			v, ok := t.regexps.Load(re)
			if !ok {
				x, err := regexp.Compile(re)
				if err != nil {
					continue
				}
				v, _ = t.regexps.LoadOrStore(re, x)
			}
			if v.(*regexp.Regexp).MatchString(code) {
				return c, true
			}
		} else if c.Code == code {
			return c, true
		}
	}
	return config.USSDCode{}, false
}

// ussdCommand runs a local program ({user}, {code} replaced, no shell) and
// returns its first output line.
func (t *TAS) ussdCommand(ctx context.Context, c config.USSDCode, s served, code string) (string, error) {
	if len(c.Command) == 0 {
		return "", fmt.Errorf("no command")
	}
	rep := strings.NewReplacer("{user}", s.key, "{code}", code)
	args := make([]string, len(c.Command))
	for i, a := range c.Command {
		args[i] = rep.Replace(a)
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, args[0], args[1:]...).Output()
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return line, nil
}

// ussdWebhook runs a menu driven by a web application: each answer is
// {"text": "...", "end": true|false}; the user's replies are POSTed back.
func (t *TAS) ussdWebhook(u *ussdSession, c config.USSDCode, code string) {
	base, err := url.Parse(c.URL)
	if err != nil {
		u.reply("This service is not available.", true)
		return
	}
	ev := map[string]any{"event": "ussd", "session": u.d.callID, "from": "+" + strings.TrimPrefix(u.s.key, "+"), "served_user": u.s.uri, "code": code}
	for step := 0; step < 20; step++ {
		b, _ := json.Marshal(ev)
		ctx, cancel := context.WithTimeout(u.ctx, t.Cfg().TAS.WebhookTimeout.Duration)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base.String(), bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		resp, err := t.client.Do(req)
		var ans struct {
			Text string `json:"text"`
			End  bool   `json:"end"`
		}
		if err == nil {
			err = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&ans)
			resp.Body.Close()
		}
		cancel()
		if err != nil {
			t.Log.Warn("USSD application failed", "url", c.URL, "err", err)
			u.reply("This service is not available. Please try again later.", true)
			return
		}
		reply, more := u.reply(ans.Text, ans.End)
		if !more {
			return
		}
		ev = map[string]any{"event": "ussd-reply", "session": u.d.callID, "from": ev["from"], "served_user": u.s.uri, "code": code, "text": reply}
	}
	u.reply("Goodbye.", true)
}

// ---------------------------------------------------------------- supplementary service codes

// mmiRe matches GSM MMI strings (TS 22.030): *SC#, **SC*SIA*SIB*SIC#,
// #SC#, *#SC#, ##SC#.
var mmiRe = regexp.MustCompile(`^(\*\*|\*#|##|\*|#)(\d{2,3})((?:\*[^*#]*){0,3})#$`)

// mmi applies a supplementary service code to the served user's services
// and says what changed. ok is false when the string is not one of the
// codes handled here.
func (t *TAS) mmi(s served, code string) (string, bool) {
	m := mmiRe.FindStringSubmatch(code)
	if m == nil {
		return "", false
	}
	proc, sc := m[1], m[2]
	var si []string
	if m[3] != "" {
		si = strings.Split(m[3][1:], "*")
	}
	arg := func(i int) string {
		if i < len(si) {
			return si[i]
		}
		return ""
	}
	svc, _ := t.Services(s.key)
	activate := proc == "*" || proc == "**"
	deactivate := proc == "#" || proc == "##"
	query := proc == "*#"
	set := func(text string) (string, bool) {
		// The subscriber's own settings: the operator's barring stays as
		// stored.
		if err := t.saveServices(s.key, svc, false); err != nil {
			return "The setting could not be changed: " + err.Error(), true
		}
		t.Emit("tas.services", "tas", s.key, "Changed by service code", nil)
		return text, true
	}
	switch sc {
	case "37":
		// Call completion (CCBS/CCNR, TS 22.030 Annex B and TS 24.642).
		return t.ccMMI(s, proc), true
	case "21", "67", "61", "62", "002", "004":
		fw := &svc.Forwarding
		name, rules := forwardingRules(sc, fw)
		switch {
		case query:
			return forwardingQuery(name, rules), true
		case deactivate:
			for _, rule := range rules {
				*rule.target = ""
			}
			return set("Call forwarding " + name + " is off.")
		case activate:
			to := arg(0)
			if to == "" {
				// Activation without a number: back to voicemail.
				to = "voicemail"
			} else if !isDialString(to) {
				return "That number is not valid.", true
			}
			if to != "voicemail" && t.forwardRefusal(s.key, svc, t.targetURI(to)) != "" {
				// A number the subscriber may not call (forwarding.go).
				return "Calls cannot be forwarded to that number.", true
			}
			if sc == "61" || sc == "004" || sc == "002" {
				// TS 22.030 Table B.1: SIB is a basic service group,
				// even when SIC is absent. Only SIC changes the timer.
				if secs := arg(2); secs != "" {
					n, err := strconv.Atoi(secs)
					if err != nil || !isDigits(secs) || n < 5 || n > 180 {
						return "The setting could not be changed.", true
					}
					fw.NoReplySeconds = n
				}
			}
			for _, rule := range rules {
				*rule.target = to
			}
			return set("Call forwarding " + name + " is on, to " + speakTarget(to) + ".")
		}
	case "43":
		switch {
		case query:
			return onOff("Call waiting", svc.CallWaiting), true
		default:
			svc.CallWaiting = activate
			return set(onOff("Call waiting", svc.CallWaiting))
		}
	case "31":
		if query {
			if svc.OIR == "permanent" || svc.OIR == "temporary-restricted" {
				return "Your number is withheld.", true
			}
			return "Your number is shown.", true
		}
		_, err := t.Store.update(s.key, Defaults(t.Cfg()), func(v *Services) error {
			if v.OIR == "permanent" {
				return errors.New("your service provider requires your number to be withheld")
			}
			if activate {
				v.OIR = "temporary-restricted"
				v.OIRInactiveRestricted = false
			} else {
				v.OIRInactiveRestricted = v.OIR == "temporary-restricted" || (v.OIR == "off" && v.OIRInactiveRestricted)
				v.OIR = "off"
			}
			return nil
		})
		if err != nil {
			return "The setting could not be changed: " + err.Error(), true
		}
		t.Emit("tas.services", "tas", s.key, "Changed by service code", nil)
		if activate {
			return "Your number is now withheld.", true
		}
		return "Your number is now shown.", true
	case "33", "331", "332", "35":
		var p *bool
		name := map[string]string{"33": "Outgoing calls", "331": "International calls", "332": "International calls outside the home country", "35": "Incoming calls"}[sc]
		switch sc {
		case "33":
			p = &svc.Barring.AllOutgoing
		case "331":
			p = &svc.Barring.International
		case "332":
			p = &svc.Barring.InternationalHome
		default:
			p = &svc.Barring.AllIncoming
		}
		// Barring by the operator is not the subscriber's to lift.
		o := svc.Barring.Operator
		byOperator := o != nil && map[string]bool{"33": o.AllOutgoing, "331": o.International, "332": o.InternationalHome, "35": o.AllIncoming}[sc]
		if query {
			if *p || byOperator {
				return name + " are barred.", true
			}
			return name + " are not barred.", true
		}
		// Changes need the barring password (TS 22.030 §6.5.4): the one the
		// operator issued, or else the voicemail PIN. With neither, whoever
		// holds the phone could lift the subscriber's barring.
		pw := svc.Voicemail.PIN
		if o != nil && o.Password != "" {
			pw = o.Password
		}
		switch {
		case pw == "":
			return "Barring cannot be changed from the phone until a barring password is set.", true
		case subtle.ConstantTimeCompare([]byte(arg(0)), []byte(pw)) != 1:
			return "The barring password is not correct.", true
		case deactivate && byOperator:
			return name + " are barred. The setting could not be changed.", true
		}
		*p = activate
		if activate {
			return set(name + " are now barred.")
		}
		return set(name + " are no longer barred.")
	case "30":
		return onOff("Showing callers' numbers", svc.OIP), true
	}
	return "", false
}

type forwardingRule struct {
	code, name string
	target     *string
}

func forwardingRules(sc string, f *Forwarding) (string, []forwardingRule) {
	all := []forwardingRule{
		{"21", "Always", &f.Unconditional},
		{"67", "When busy", &f.Busy},
		{"61", "When not answered", &f.NoAnswer},
		{"62", "When unreachable", &f.NotReachable},
	}
	switch sc {
	case "002":
		return "all forwarding", all
	case "004":
		return "conditional forwarding", all[1:]
	}
	for _, rule := range all {
		if rule.code == sc {
			return strings.ToLower(rule.name), []forwardingRule{rule}
		}
	}
	return "", nil
}

// Keep the short response for a single service or a uniform group.
// In a mixed group each condition needs its own status and destination.
func forwardingQuery(name string, rules []forwardingRule) string {
	status := func(label, target string) string {
		if target == "" {
			return label + " is off."
		}
		return label + " is on, to " + speakTarget(target) + "."
	}
	first, uniform := *rules[0].target, true
	for _, rule := range rules[1:] {
		if *rule.target != first {
			uniform = false
			break
		}
	}
	if uniform {
		return status("Call forwarding "+name, first)
	}
	lines := []string{"Call forwarding."}
	for _, rule := range rules {
		lines = append(lines, status(rule.name, *rule.target))
	}
	if reply := strings.Join(lines, " "); utf8.RuneCountInString(reply) <= ussdMaxText {
		return reply
	}
	// Four full E.164 numbers (including '+') fit in 180 characters.
	// If longer addresses overflow, give their individual query codes
	// so that USSD truncation cannot hide a later condition.
	for i, rule := range rules {
		if utf8.RuneCountInString(speakTarget(*rule.target)) > 16 {
			lines[i+1] = rule.name + " is on. *#" + rule.code + "#."
		}
	}
	return strings.Join(lines, " ")
}

func onOff(what string, on bool) string {
	if on {
		return what + " is on."
	}
	return what + " is off."
}

func speakTarget(v string) string {
	v = sip.UKIdentity(sip.UKNumber(v))
	return strings.TrimPrefix(strings.TrimPrefix(v, "tel:"), "sip:")
}

// featureCodeApp lets phones without USSD (SIP desk phones) use the same
// codes by dialling them: the result is spoken, then the call ends.
func (t *TAS) featureCodeApp(code string) func(c *Call) {
	return func(c *Call) {
		text, ok := t.mmi(c.Served, code)
		if !ok {
			text = "This code is not recognised."
		}
		defer t.ccRelease(c.Served.key)
		tone := "ok"
		// "When not answered" is a forwarding condition, not a failure.
		if !strings.HasPrefix(text, "Call forwarding") && strings.Contains(text, "not ") &&
			!strings.Contains(text, "is off") && !strings.Contains(text, "not barred") {
			tone = "error"
		}
		src, _ := mrf.Tone(tone)
		_ = c.Play(src)
		_ = c.Say(text)
	}
}

// handledMMI reports whether a dial string is a supplementary service code
// this server handles (without changing anything).
func handledMMI(code string) bool {
	m := mmiRe.FindStringSubmatch(code)
	if m == nil {
		return false
	}
	switch m[2] {
	case "21", "67", "61", "62", "002", "004", "43", "31", "33", "331", "332", "35", "30", "37":
		return true
	}
	return false
}

// dialString is the Request-URI's user part unescaped (*21*0123%23 is
// *21*0123#).
func dialString(ruri string) string {
	u, err := sip.ParseURI(ruri)
	if err != nil {
		return ""
	}
	user, _, _ := strings.Cut(u.User, ";")
	if s, err := url.PathUnescape(user); err == nil {
		return s
	}
	return user
}
