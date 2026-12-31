package tas

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// More of the MMTel services (TS 24.173): malicious call identification,
// closed user group, flexible alerting, customised ringing signal, calling
// name and multi-identity. Each is a subscriber setting (Services) and a
// step in originating or terminating.

// ---------------------------------------------------------------- MCID

const mcidType = "application/vnd.etsi.mcid+xml"

// MCIDRecord is one identified call: who called a subscriber, whether or
// not the number was withheld from the subscriber. It is for the operator
// (and the police), never for the subscriber.
type MCIDRecord struct {
	Time       time.Time `json:"time"`
	Subscriber string    `json:"subscriber"`
	CallID     string    `json:"call_id,omitempty"`
	Caller     string    `json:"caller"` // as the network asserted it
	Withheld   bool      `json:"withheld"`
	// How it was identified: "permanent" (every call is), "request" (the
	// subscriber asked during the call) or "code" (dialled afterwards).
	How string `json:"how"`
}

type mcidLog struct {
	mu     sync.Mutex
	path   string
	recent []MCIDRecord
	// last is each subscriber's latest caller as the network knew them,
	// for the code dialled after a call. It is kept apart from the last
	// caller a subscriber can ask about (1471), which forgets a withheld
	// number, and only in memory.
	last map[string]mcidLast
}

type mcidLast struct {
	caller string
	hidden bool
	callID string
	at     time.Time
}

func (l *mcidLog) noteLast(key string, v mcidLast) {
	l.mu.Lock()
	if l.last == nil {
		l.last = map[string]mcidLast{}
	}
	l.last[key] = v
	l.mu.Unlock()
}

func (l *mcidLog) lastOf(key string) (mcidLast, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	v, ok := l.last[key]
	return v, ok
}

const mcidKept = 1000

func (l *mcidLog) load(path string) {
	l.path = path
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, line := range bytes.Split(b, []byte("\n")) {
		var r MCIDRecord
		if json.Unmarshal(line, &r) == nil && r.Subscriber != "" {
			l.recent = append(l.recent, r)
		}
	}
	if n := len(l.recent); n > mcidKept {
		l.recent = l.recent[n-mcidKept:]
	}
}

func (l *mcidLog) add(r MCIDRecord) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.recent = append(l.recent, r)
	if n := len(l.recent); n > mcidKept {
		l.recent = l.recent[n-mcidKept:]
	}
	if l.path == "" {
		return
	}
	if f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		b, _ := json.Marshal(r)
		_, _ = f.Write(append(b, '\n'))
		_ = f.Close()
	}
}

// MCIDRecords lists identified calls, newest first, of one subscriber or
// (key "") of all.
func (t *TAS) MCIDRecords(key string, limit int) []MCIDRecord {
	t.mcid.mu.Lock()
	defer t.mcid.mu.Unlock()
	var out []MCIDRecord
	for i := len(t.mcid.recent) - 1; i >= 0 && (limit <= 0 || len(out) < limit); i-- {
		if key == "" || t.mcid.recent[i].Subscriber == key {
			out = append(out, t.mcid.recent[i])
		}
	}
	return out
}

func (t *TAS) identify(key, callID, caller string, hidden bool, how string) {
	if caller == "" {
		return
	}
	t.mcid.add(MCIDRecord{Time: time.Now().UTC(), Subscriber: key, CallID: callID, Caller: caller, Withheld: hidden, How: how})
	// The event names the subscriber only: the caller is in the record.
	t.Emit("tas.mcid", "tas", key, "Malicious call identification: a call was recorded ("+how+")", nil)
}

// mcidRequested reports whether a request inside a call asks for the call
// to be identified (TS 24.616 §4.5.2.1: the XML with McidRequestIndicator).
func mcidRequested(m *sip.Message) bool {
	b, ok := m.BodyOf(mcidType)
	if !ok {
		return false
	}
	var doc struct {
		Request struct {
			Indicator string `xml:"McidRequestIndicator"`
		} `xml:"request"`
	}
	if err := xml.Unmarshal(b, &doc); err != nil {
		return false
	}
	v := strings.TrimSpace(doc.Request.Indicator)
	return v == "1" || strings.EqualFold(v, "true")
}

// mcidInCall handles a request inside a proxied call that carries an MCID
// request from the served user. It returns true when the request was
// answered here (it carried nothing else).
func (t *TAS) mcidInCall(r *proxy.Request, pc *proxiedCall) bool {
	if pc.caller || !mcidRequested(r.In) {
		return false
	}
	svc, _ := t.Services(pc.s.key)
	if svc.MCID != "" {
		t.identify(pc.s.key, r.In.CallID(), pc.peer, pc.hidden, "request")
	}
	// The request is for this network: the other party is not told.
	r.Out.DelPart(mcidType)
	if len(r.Out.Body) == 0 && r.In.Method == sip.MethodInfo {
		if svc.MCID == "" {
			r.Reply(403, "Forbidden (malicious call identification is not provided)", nil)
		} else {
			r.Reply(200, "OK", nil)
		}
		return true
	}
	return false
}

// mcidCode handles the code dialled after a call: the last call to the
// subscriber is identified.
func (t *TAS) mcidCode(r *proxy.Request, s served, svc Services) {
	last, ok := t.mcid.lastOf(s.key)
	done := svc.MCID != "" && ok && last.caller != "" && time.Since(last.at) < 24*time.Hour
	if done {
		t.identify(s.key, last.callID, last.caller, last.hidden, "code")
	}
	t.startApp(r, s, "malicious call identification", func(c *Call) {
		if done {
			_ = c.Say("Your last call has been recorded.")
		} else {
			_ = c.Say("This service is not available.")
		}
		c.Hangup()
	})
}

// ---------------------------------------------------------------- CUG

const (
	cugType = "application/vnd.etsi.cug+xml"
	cugNS   = "http://uri.etsi.org/ngn/params/xml/simservs/xcap"
)

// cugInfo is the closed user group information of a call (TS 24.654
// §4.4): from a phone, the group it chose by its own index and whether it
// asks for outgoing access; between networks, the group's interlock code.
type cugInfo struct {
	XMLName xml.Name `xml:"cug"`
	Op      struct {
		OutgoingAccessRequest *bool  `xml:"outgoingAccessRequest"`
		Index                 *int   `xml:"cugIndex"`
		Network               string `xml:"networkIndicator"`
		Interlock             string `xml:"cugInterlockBinaryCode"`
		Indicator             string `xml:"cugCommunicationIndicator"`
	} `xml:"cugCallOperation"`
}

func cugOf(m *sip.Message) (*cugInfo, bool) {
	b, ok := m.BodyOf(cugType)
	if !ok {
		return nil, false
	}
	var c cugInfo
	if err := xml.Unmarshal(b, &c); err != nil {
		return nil, false
	}
	return &c, true
}

// cugNetwork writes the information one network gives the next: the
// group, and whether the caller may also reach users outside it
// (cugCommunicationIndicator: 11 with outgoing access, 10 without).
func cugNetwork(g CUGGroup, outgoingAccess bool) []byte {
	ind := "10"
	if outgoingAccess {
		ind = "11"
	}
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>`+"\n"+
		`<cug xmlns="%s"><cugCallOperation><networkIndicator>%s</networkIndicator>`+
		`<cugInterlockBinaryCode>%04X</cugInterlockBinaryCode><cugCommunicationIndicator>%s</cugCommunicationIndicator>`+
		`</cugCallOperation></cug>`, cugNS, g.Network, g.Interlock, ind))
}

func (c CUG) group(index int) (CUGGroup, bool) {
	for _, g := range c.Groups {
		if g.Index == index {
			return g, true
		}
	}
	return CUGGroup{}, false
}

func (c CUG) byInterlock(network, code string) (CUGGroup, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(code), 16, 32)
	if err != nil {
		return CUGGroup{}, false
	}
	for _, g := range c.Groups {
		if g.Interlock == int(n) && g.Network == strings.TrimSpace(network) {
			return g, true
		}
	}
	return CUGGroup{}, false
}

// cugOriginating applies the caller's closed user groups. local says the
// call stays in this network, where the called user's groups are checked;
// a call that leaves it can only be an ordinary one. It replies and
// returns false when the call is not allowed.
func (t *TAS) cugOriginating(r *proxy.Request, s served, svc Services, local bool) bool {
	asked, has := cugOf(r.In)
	r.Out.DelPart(cugType) // a phone's own choice goes no further
	if !svc.CUG.Active() {
		if has && asked.Op.Index != nil {
			r.Reply(403, "Forbidden (not a member of a closed user group)", nil)
			return false
		}
		return true
	}
	var g CUGGroup
	chosen := false
	wantOA := svc.CUG.OutgoingAccess
	if has {
		if asked.Op.Index != nil {
			if g, chosen = svc.CUG.group(*asked.Op.Index); !chosen {
				r.Reply(403, "Forbidden (unknown closed user group)", nil)
				return false
			}
		}
		if asked.Op.OutgoingAccessRequest != nil && !*asked.Op.OutgoingAccessRequest {
			wantOA = false
		}
	}
	if !chosen && svc.CUG.Preferential != 0 {
		g, chosen = svc.CUG.group(svc.CUG.Preferential)
	}
	switch {
	case !chosen && svc.CUG.OutgoingAccess:
		return true // an ordinary call
	case !chosen:
		t.Emit("tas.cug", "tas", s.key, "Call refused: only calls within the closed user group are allowed", nil)
		r.Reply(403, "Forbidden (calls outside the closed user group are not allowed)", nil)
		return false
	case g.OutgoingBarred:
		t.Emit("tas.cug", "tas", s.key, "Call refused: outgoing calls are barred within the closed user group", nil)
		r.Reply(403, "Forbidden (outgoing calls barred within the closed user group)", nil)
		return false
	case !local && !wantOA:
		t.Emit("tas.cug", "tas", s.key, "Call refused: the number is outside the closed user group's network", nil)
		r.Reply(403, "Forbidden (the closed user group does not reach that number)", nil)
		return false
	case !local:
		return true // leaves as an ordinary call, with outgoing access
	}
	r.Out.SetPart(cugType, cugNetwork(g, wantOA), sip.Header{Name: "Content-Disposition", Value: "signal;handling=optional"})
	return true
}

// cugTerminating checks a call against the called user's closed user
// groups and takes the information out before the call reaches a phone.
func (t *TAS) cugTerminating(r *proxy.Request, s served, svc Services) bool {
	in, has := cugOf(r.In)
	r.Out.DelPart(cugType)
	refuse := func(why string) bool {
		t.Emit("tas.cug", "tas", s.key, "Incoming call refused: "+why, nil)
		r.Reply(403, "Forbidden (closed user group: "+why+")", nil)
		return false
	}
	if !has || in.Op.Interlock == "" {
		// An ordinary call.
		if svc.CUG.Active() && !svc.CUG.IncomingAccess {
			return refuse("calls from outside the group are not allowed")
		}
		return true
	}
	withOA := strings.TrimSpace(in.Op.Indicator) == "11"
	g, member := svc.CUG.byInterlock(in.Op.Network, in.Op.Interlock)
	switch {
	case member && g.IncomingBarred:
		return refuse("incoming calls are barred within the group")
	case member:
		return true
	case withOA && (!svc.CUG.Active() || svc.CUG.IncomingAccess):
		return true // the caller may call outside its group, and this user takes such calls
	}
	return refuse("the caller's group is not one of this user's")
}

// ---------------------------------------------------------------- flexible alerting

// flexAlert rings the members of the group a pilot number stands for (TS
// 24.239): all at once, or one after another. It returns false when the
// number has no usable member (the call goes on as an ordinary one).
func (t *TAS) flexAlert(r *proxy.Request, s served, fa FlexAlert) bool {
	if r.Out.First(sip.HdrRoute) == "" {
		return false // no route back to the S-CSCF (proceed)
	}
	var members []string
	for _, m := range fa.Members {
		uri := t.targetURI(m)
		if t.Key(uri) == s.key {
			continue // the pilot is not its own member
		}
		if !t.plainTarget("fa", s.key, m, uri) {
			continue
		}
		members = append(members, uri)
	}
	if len(members) == 0 {
		return false
	}
	t.Emit("tas.fa", "tas", s.key, fmt.Sprintf("Flexible alerting: ringing %d members", len(members)), nil)
	r.Out.DelFunc(sip.HdrAlertInfo, func(v string) bool { return strings.Contains(v, "call-waiting") })
	t.watchAnswer(r, s)
	target := func(uri string) proxy.Target {
		tg := proxy.Target{URI: uri, RecordRoute: true, RRParams: ";tas=t"}
		if len(members) > 1 {
			tg.Modify = markFork
		}
		return tg
	}
	if !fa.Sequential {
		sent := 0
		for _, uri := range members {
			if _, err := r.Forward(target(uri)); err == nil {
				sent++
			}
		}
		if sent == 0 {
			r.Reply(480, "Temporarily Unavailable", nil)
		}
		return true
	}
	secs := fa.Seconds
	if secs == 0 {
		secs = 20
	}
	next := 0
	var try func() bool
	try = func() bool {
		for next < len(members) {
			tg := target(members[next])
			tg.Ringing = time.Duration(secs) * time.Second
			next++
			if _, err := r.Forward(tg); err == nil {
				return true
			}
		}
		return false
	}
	r.OnFailure = func(best *sip.Message) bool {
		if r.Cancelled() || best.StatusCode/100 == 6 {
			return false
		}
		return try()
	}
	if !try() {
		r.Reply(480, "Temporarily Unavailable", nil)
	}
	return true
}

// markFork tells the S-CSCF that a request is one of several (core.ParamFork),
// on the entry that its odi token is on.
func markFork(m *sip.Message) {
	if a, err := sip.ParseAddr(m.First(sip.HdrRoute)); err == nil && a.URI.HasParam("odi") {
		a.URI.SetParam(core.ParamFork, "")
		m.ReplaceFirst(sip.HdrRoute, a.String())
	}
}

// ---------------------------------------------------------------- ringing signal

// ringingSignal names the sound the called phone should play (TS 24.183,
// the Alert-Info model). The called user's own choice comes last and so
// wins over the caller's.
func ringingSignal(m *sip.Message, u string) {
	if u == "" {
		return
	}
	m.DelFunc(sip.HdrAlertInfo, func(v string) bool {
		v = strings.ToLower(strings.TrimSpace(v))
		return strings.HasPrefix(v, "<http://") || strings.HasPrefix(v, "<https://")
	})
	m.Add(sip.HdrAlertInfo, "<"+u+">")
}

// ---------------------------------------------------------------- calling name

type cnamCache struct {
	mu sync.Mutex
	m  map[string]cnamEntry
}

type cnamEntry struct {
	name string
	at   time.Time
}

// callingName finds a caller's name (TS 24.196): the configured names
// first, then the configured service.
func (t *TAS) callingName(number string) string {
	cfg := t.Cfg().TAS.CNAM
	number = strings.TrimPrefix(number, "+")
	if number == "" {
		return ""
	}
	if n := cfg.Names[number]; n != "" {
		return n
	}
	if cfg.URL == "" {
		return ""
	}
	t.cnam.mu.Lock()
	if e, ok := t.cnam.m[number]; ok && time.Since(e.at) < 10*time.Minute {
		t.cnam.mu.Unlock()
		return e.name
	}
	t.cnam.mu.Unlock()
	timeout := cfg.Timeout.Duration
	if timeout <= 0 {
		timeout = time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	sep := "?"
	if strings.Contains(cfg.URL, "?") {
		sep = "&"
	}
	name := ""
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.URL+sep+"number="+url.QueryEscape(number), nil); err == nil {
		if resp, err := t.client.Do(req); err == nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				var j struct {
					Name string `json:"name"`
				}
				if json.Unmarshal(b, &j) == nil && j.Name != "" {
					name = j.Name
				} else if len(b) > 0 && b[0] != '{' {
					name = string(b)
				}
			}
		}
	}
	name = cleanName(name)
	t.cnam.mu.Lock()
	if t.cnam.m == nil || len(t.cnam.m) > 10000 {
		t.cnam.m = map[string]cnamEntry{}
	}
	t.cnam.m[number] = cnamEntry{name, time.Now()}
	t.cnam.mu.Unlock()
	return name
}

// cleanName keeps what a display name can carry.
func cleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == '"' || r == '\\' || r == '<' || r == '>' || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > 60 {
		s = strings.ToValidUTF8(s[:60], "")
	}
	return s
}

// showName writes the caller's name into the identity the called phone is
// shown, when the number itself is shown.
func (t *TAS) showName(m *sip.Message) {
	v := m.First(sip.HdrPAssertedIdentity)
	if v == "" {
		return
	}
	a, err := sip.ParseAddr(v)
	if err != nil {
		return
	}
	name := t.callingName(t.callerNumber(a.URI.String()))
	if name == "" {
		return
	}
	rest := m.Values(sip.HdrPAssertedIdentity)[1:]
	m.Del(sip.HdrPAssertedIdentity)
	m.Add(sip.HdrPAssertedIdentity, `"`+name+`" <`+a.URI.String()+`>`+a.Params)
	for _, o := range rest {
		m.Add(sip.HdrPAssertedIdentity, o)
	}
}

// ---------------------------------------------------------------- multi-identity

const hdrAdditionalIdentity = "Additional-Identity"

// additionalIdentity lets a subscriber make the call as one of their
// further numbers (TS 24.174, TS 24.229 §7.2.20): the identity the
// network asserts for the call becomes that number. It replies and
// returns false when the number is not one of theirs.
func (t *TAS) additionalIdentity(r *proxy.Request, s served, svc Services) bool {
	v := r.In.Get(hdrAdditionalIdentity)
	if v == "" {
		return true
	}
	r.Out.Del(hdrAdditionalIdentity)
	a, err := sip.ParseAddr(v)
	if err != nil {
		r.Reply(400, "Bad Request (Additional-Identity)", nil)
		return false
	}
	want := t.Key(a.URI.String())
	n := NumberingOf(t.Cfg())
	for _, id := range svc.Identities {
		if k := n.E164(id); k != "" && k == want {
			r.Out.Set(sip.HdrPAssertedIdentity, "<tel:+"+k+">")
			return true
		}
	}
	t.Emit("tas.identity", "tas", s.key, "Call refused: the caller asked for an identity that is not theirs", nil)
	r.Reply(403, "Forbidden (not one of your identities)", nil)
	return false
}

// ---------------------------------------------------------------- alerting tone

// alertingTone resolves a subscriber's alerting tone (TS 24.182): an entry
// of tas.tones (a WAV file, played in a loop, or the name of a built-in
// tone), or a built-in tone by its own name.
func (t *TAS) alertingTone(name string) (mrf.Source, bool) {
	if name == "" {
		return nil, false
	}
	if f := t.Cfg().TAS.Tones[name]; f != "" {
		if src, ok := mrf.Tone(f); ok {
			return src, true
		}
		a, err := mrf.LoadWAV(f)
		if err != nil {
			t.Log.Warn("an alerting tone cannot be read", "tone", name, "err", err)
			return nil, false
		}
		return mrf.Loop(a), true
	}
	return mrf.Tone(name)
}
