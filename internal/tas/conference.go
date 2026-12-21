package tas

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Conferencing (CONF, TS 24.605 with TS 24.147): a handset merging calls
// sends an INVITE to the conference factory URI; the TAS answers as the
// focus (Contact ...;isfocus) and mixes the audio, and the video of the
// parties that send it (each sees the others in a grid, in its own
// codec: H.264, VP8 or H.265). The handset then REFERs
// the focus to each party (Refer-To with Replaces, so the party's existing
// call is replaced by one to the conference), or invites parties with a
// URI list in the factory INVITE (RFC 5366). Parties can watch the
// participants with the conference event package (RFC 4575).

type participant struct {
	d     *dialog
	uri   string
	ep    *mrf.Endpoint
	join  time.Time
	video *mrf.VideoSide // in the video mixer (conference.mu)
}

type conference struct {
	t       *TAS
	id      string
	uri     string // the focus
	owner   served
	creator *participant
	mixer   *mrf.Mixer
	vmix    *mrf.VideoMixer // made with the first party with video
	mu      sync.Mutex
	parts   []*participant
	subs    []*dialog
	version int
	ended   bool
}

// isFactory reports whether a Request-URI is the conference factory.
func (t *TAS) isFactory(ruri string) bool {
	u, err := sip.ParseURI(ruri)
	if err != nil {
		return false
	}
	if f := t.Cfg().TAS.ConferenceFactory; f != "" {
		if fu, err := sip.ParseURI(f); err == nil {
			return strings.EqualFold(u.User, fu.User) && strings.EqualFold(u.Host, fu.Host)
		}
	}
	return strings.EqualFold(u.User, "mmtel") && strings.HasPrefix(strings.ToLower(u.Host), "conf-factory.")
}

// conferenceFor finds the conference a request addresses.
func (t *TAS) conferenceFor(m *sip.Message) *conference {
	if m.First(sip.HdrRoute) != "" {
		return nil
	}
	u, err := sip.ParseURI(m.RequestURI)
	if err != nil || !strings.HasPrefix(u.User, "conf") || !t.Node.IsLocal(&u) {
		return nil
	}
	if v, ok := t.confs.Load(u.User); ok {
		return v.(*conference)
	}
	return nil
}

// createConference answers the factory INVITE and starts the focus.
func (t *TAS) createConference(r *proxy.Request, s served) {
	srv := t.Media()
	if srv == nil {
		r.Reply(503, "Service Unavailable (no media resources)", nil)
		return
	}
	offer := r.In.SDP()
	if !core.HasSDP(r.In) {
		offer = bodyParts(r.In)["application/sdp"]
	}
	ep, err := srv.NewEndpoint()
	if err != nil {
		r.Reply(503, "Service Unavailable (no media ports)", nil)
		return
	}
	ep.EnableVideo()
	answer, err := ep.Answer(offer)
	if err != nil {
		ep.Close()
		r.Reply(488, "Not Acceptable Here", nil)
		return
	}
	c := &conference{t: t, id: "conf" + sip.NewTag(), owner: s, mixer: mrf.NewMixer()}
	l := r.ST.Listener()
	c.uri = l.URI(c.id, false)
	d := t.uasDialog(r, "conf")
	d.ep = ep
	d.contact = "<" + c.uri + ">;isfocus"
	c.creator = &participant{d: d, uri: s.uri, ep: ep, join: time.Now()}
	t.confs.Store(c.id, c)
	t.track(d)
	c.join(c.creator)
	t.answer(r, d, answer, sip.Header{Name: sip.HdrAllow, Value: allow + ", REFER"})
	t.Emit("tas.conference", "tas", s.key, "Conference started", nil)
	// Parties listed in the INVITE (RFC 5366) are invited straight away.
	if list := bodyParts(r.In)["application/resource-lists+xml"]; list != nil {
		for _, uri := range resourceList(list) {
			go c.invite(uri, "", nil)
		}
	}
}

func resourceList(b []byte) []string {
	var doc struct {
		Lists []struct {
			Entries []struct {
				URI string `xml:"uri,attr"`
			} `xml:"entry"`
		} `xml:"list"`
	}
	if xml.Unmarshal(b, &doc) != nil {
		return nil
	}
	var out []string
	for _, l := range doc.Lists {
		for _, e := range l.Entries {
			if e.URI != "" && len(out) < 10 {
				out = append(out, e.URI)
			}
		}
	}
	return out
}

func (c *conference) join(p *participant) {
	c.mu.Lock()
	c.parts = append(c.parts, p)
	c.mu.Unlock()
	c.mixer.Add(p.ep)
	c.syncVideo(p)
	p.d.onMedia = func() { c.syncVideo(p) }
	p.d.whenEnded(func(string) { c.leave(p) })
	c.changed()
}

// syncVideo puts a party's video in the video mixer, or takes it out, as
// its media now is (video added or dropped by a re-INVITE).
func (c *conference) syncVideo(p *participant) {
	v := p.ep.Video()
	c.mu.Lock()
	old := p.video
	if old == v || c.ended {
		c.mu.Unlock()
		return
	}
	p.video = v
	if c.vmix == nil && v != nil {
		c.vmix = mrf.NewVideoMixer()
	}
	vm := c.vmix
	c.mu.Unlock()
	if old != nil {
		vm.Remove(old)
	}
	if v != nil {
		if err := vm.Add(v); err != nil {
			c.t.Log.Warn("conference video not mixed", "party", p.uri, "codec", v.Codec(), "err", err)
		}
	}
}

// hasVideo reports whether any party sends video (parties invited then
// get video offered).
func (c *conference) hasVideo() bool {
	c.mu.Lock()
	vm := c.vmix
	c.mu.Unlock()
	return vm != nil && vm.Count() > 0
}

// leave takes a party out; the conference ends when its creator leaves
// or fewer than two parties remain.
func (c *conference) leave(p *participant) {
	c.mu.Lock()
	keep := c.parts[:0]
	for _, x := range c.parts {
		if x != p {
			keep = append(keep, x)
		}
	}
	c.parts = keep
	end := !c.ended && (p == c.creator || len(c.parts) < 2)
	if end {
		c.ended = true
	}
	rest := append([]*participant(nil), c.parts...)
	vm, pv := c.vmix, p.video
	p.video = nil
	c.mu.Unlock()
	c.mixer.Remove(p.ep)
	if vm != nil && pv != nil {
		vm.Remove(pv)
	}
	if !end {
		c.changed()
		return
	}
	for _, x := range rest {
		go x.d.hangup("")
	}
	c.mixer.Close()
	if vm != nil {
		vm.Close()
	}
	c.t.confs.Delete(c.id)
	c.notifyAll("terminated;reason=noresource")
	c.t.Emit("tas.conference", "tas", c.owner.key, "Conference ended", nil)
}

// request handles requests addressed to the focus.
func (t *TAS) conferenceRequest(r *proxy.Request, c *conference) {
	if !r.IsInDialog() {
		switch r.In.Method {
		case sip.MethodSubscribe:
			c.subscribe(r)
		case sip.MethodInvite:
			c.dialIn(r)
		default:
			r.Reply(405, "Method Not Allowed", nil)
		}
		return
	}
	var p *participant
	c.mu.Lock()
	for _, x := range c.parts {
		if x.d.callID == r.In.CallID() {
			p = x
		}
	}
	c.mu.Unlock()
	if p == nil {
		r.Reply(481, "Call/Transaction Does Not Exist", nil)
		return
	}
	if r.In.Method == sip.MethodRefer {
		c.refer(r, p)
		return
	}
	t.uaRequest(r, p.d)
}

// dialIn admits a party calling the conference URI (after a REFER sent to
// the party's own handset).
func (c *conference) dialIn(r *proxy.Request) {
	t := c.t
	srv := t.Media()
	if srv == nil || !core.HasSDP(r.In) {
		r.Reply(488, "Not Acceptable Here", nil)
		return
	}
	if len(c.parts) >= t.Cfg().TAS.ConferenceMax {
		r.Reply(486, "Busy Here (conference full)", nil)
		return
	}
	ep, err := srv.NewEndpoint()
	if err != nil {
		r.Reply(503, "Service Unavailable", nil)
		return
	}
	ep.EnableVideo()
	answer, err := ep.Answer(r.In.SDP())
	if err != nil {
		ep.Close()
		r.Reply(488, "Not Acceptable Here", nil)
		return
	}
	d := t.uasDialog(r, "conf")
	d.ep = ep
	d.contact = "<" + c.uri + ">;isfocus"
	t.track(d)
	c.join(&participant{d: d, uri: callerURI(r.In), ep: ep, join: time.Now()})
	t.answer(r, d, answer)
}

// refer invites the party a REFER names (TS 24.605 §4.5.2.3).
func (c *conference) refer(r *proxy.Request, p *participant) {
	target, hdrs, method, err := parseReferTo(r.In.Get(sip.HdrReferTo))
	if err != nil {
		r.Reply(400, "Bad Refer-To", nil)
		return
	}
	if method != "" && !strings.EqualFold(method, "INVITE") {
		r.Reply(501, "Not Implemented (only INVITE)", nil)
		return
	}
	var extra []sip.Header
	if rep := hdrs["replaces"]; rep != "" {
		extra = append(extra, sip.Header{Name: sip.HdrReplaces, Value: rep})
	}
	resp := r.Response(202, "Accepted")
	resp.Add(sip.HdrContact, p.d.contact)
	r.Send(resp)
	extra = append(extra, sip.Header{Name: sip.HdrReferredBy, Value: "<" + p.uri + ">"})
	go c.invite(target, p.uri, func(status string) {
		n := p.d.request(sip.MethodNotify)
		n.Add(sip.HdrEvent, "refer")
		state := "active;expires=60"
		if !strings.Contains(status, " 1") {
			state = "terminated;reason=noresource"
		}
		n.Add(sip.HdrSubscriptionState, state)
		n.SetBody("message/sipfrag;version=2.0", []byte(status+"\r\n"))
		_, _ = p.d.send(n, 8*time.Second)
	}, extra...)
}

// invite calls a party into the conference; progress gets sipfrag status
// lines.
func (c *conference) invite(target, referrer string, progress func(status string), extra ...sip.Header) {
	t := c.t
	if progress == nil {
		progress = func(string) {}
	}
	progress("SIP/2.0 100 Trying")
	srv := t.Media()
	if srv == nil {
		progress("SIP/2.0 503 Service Unavailable")
		return
	}
	ep, err := srv.NewEndpoint()
	if err != nil {
		progress("SIP/2.0 503 Service Unavailable")
		return
	}
	if c.hasVideo() {
		ep.EnableVideo()
	}
	leg := t.newDialog("conf")
	leg.ep = ep
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	from := `"Conference" <` + c.uri + `>`
	code, err := t.invite(ctx, leg, from, t.targetURI(target), c.owner.uri, ep.Offer(), nil, extra...)
	if code/100 != 2 {
		leg.end("tas")
		progress(fmt.Sprintf("SIP/2.0 %d %s", code, sip.ReasonPhrase(code)))
		t.Log.Debug("conference invite failed", "target", target, "code", code, "err", err)
		return
	}
	if err := ep.Accept(leg.answer); err != nil {
		leg.hangup("")
		progress("SIP/2.0 488 Not Acceptable Here")
		return
	}
	c.mu.Lock()
	ended := c.ended
	c.mu.Unlock()
	if ended {
		leg.hangup("")
		progress("SIP/2.0 487 Request Terminated")
		return
	}
	c.join(&participant{d: leg, uri: target, ep: ep, join: time.Now()})
	progress("SIP/2.0 200 OK")
}

// ---------------------------------------------------------------- conference event package

func (c *conference) subscribe(r *proxy.Request) {
	t := c.t
	if !strings.EqualFold(eventPackage(r.In), "conference") {
		r.Reply(489, "Bad Event", nil)
		return
	}
	exp := subExpiry(r)
	d := t.uasDialog(r, "mwi")
	d.onSub = func(rr *proxy.Request) {
		e := subExpiry(rr)
		resp := rr.Response(200, "OK")
		resp.Add(sip.HdrExpires, strconv.Itoa(e))
		rr.Send(resp)
		if e == 0 {
			go func() { c.notify(d, "terminated;reason=timeout"); d.end("tas") }()
		}
	}
	t.track(d)
	resp := r.Response(200, "OK")
	for _, rr := range r.In.Values(sip.HdrRecordRoute) {
		resp.Add(sip.HdrRecordRoute, rr)
	}
	resp.Add(sip.HdrContact, d.contact)
	resp.Add(sip.HdrExpires, strconv.Itoa(exp))
	r.Send(resp)
	c.mu.Lock()
	c.subs = append(c.subs, d)
	c.mu.Unlock()
	go c.notify(d, "active;expires="+strconv.Itoa(exp))
}

func (c *conference) changed() {
	c.mu.Lock()
	c.version++
	c.mu.Unlock()
	c.notifyAll("active")
}

func (c *conference) notifyAll(state string) {
	c.mu.Lock()
	subs := append([]*dialog(nil), c.subs...)
	c.mu.Unlock()
	for _, d := range subs {
		if !d.done() {
			go c.notify(d, state)
		}
	}
}

// Info is the RFC 4575 conference-info document (full state).
func (c *conference) Info() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	var b strings.Builder
	b.WriteString(xml.Header)
	fmt.Fprintf(&b, `<conference-info xmlns="urn:ietf:params:xml:ns:conference-info" entity="%s" state="full" version="%d">`, xmlEsc(c.uri), c.version)
	fmt.Fprintf(&b, `<conference-description><maximum-user-count>%d</maximum-user-count></conference-description>`, c.t.Cfg().TAS.ConferenceMax)
	fmt.Fprintf(&b, `<conference-state><user-count>%d</user-count><active>%t</active></conference-state><users>`, len(c.parts), !c.ended)
	for _, p := range c.parts {
		fmt.Fprintf(&b, `<user entity="%s" state="full"><endpoint entity="%s"><status>connected</status><joining-info><when>%s</when></joining-info></endpoint></user>`,
			xmlEsc(p.uri), xmlEsc(p.uri), p.join.UTC().Format(time.RFC3339))
	}
	b.WriteString(`</users></conference-info>`)
	return []byte(b.String())
}

func xmlEsc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func (c *conference) notify(d *dialog, state string) {
	n := d.request(sip.MethodNotify)
	n.Add(sip.HdrEvent, "conference")
	n.Add(sip.HdrSubscriptionState, state)
	n.SetBody("application/conference-info+xml", c.Info())
	_, _ = d.send(n, 8*time.Second)
}

// parseReferTo splits a Refer-To value: the target URI, its embedded
// headers (lower-case names, unescaped) and the method parameter. tel:
// URIs carry headers too in practice (tel:+44...?Replaces=...).
func parseReferTo(v string) (string, map[string]string, string, error) {
	v = strings.TrimSpace(v)
	uri, params := v, ""
	if strings.HasPrefix(v, "<") || strings.Contains(v, "<") {
		open, end := strings.IndexByte(v, '<'), strings.IndexByte(v, '>')
		if open < 0 || end < open {
			return "", nil, "", fmt.Errorf("bad Refer-To")
		}
		uri, params = v[open+1:end], v[end+1:]
	}
	hdrs := map[string]string{}
	if i := strings.IndexByte(uri, '?'); i >= 0 {
		for _, kv := range strings.Split(uri[i+1:], "&") {
			k, val, _ := strings.Cut(kv, "=")
			if uv, err := url.QueryUnescape(val); err == nil {
				hdrs[strings.ToLower(k)] = uv
			}
		}
		uri = uri[:i]
	}
	if _, err := sip.ParseURI(uri); err != nil {
		return "", nil, "", err
	}
	method, _ := sip.ParamValue(params, "method")
	return uri, hdrs, method, nil
}
