// Package tas is Hyperion's telephony application server: the MMTel AS of
// TS 24.173 on the ISC interface, with its own media resource function.
//
// As a proxy in the path of every call it applies the supplementary
// services: originating identity presentation and restriction (TS 24.607),
// terminating identity presentation and restriction (TS 24.608),
// communication diversion with History-Info (TS 24.604), barring and
// anonymous call rejection (TS 24.611), call waiting and network determined
// user busy (TS 24.615). As a user agent it answers calls itself for
// voicemail with message waiting indication (TS 24.606), announcements,
// the speaking clock, last caller, line tests and programmable call flows
// driven by a webhook, and connects callers onwards as a B2BUA.
package tas

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sh"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TAS is the telephony application server.
type TAS struct {
	*core.Env
	Node  *proxy.Node
	Store *Store
	Boxes *Mailboxes
	Faxes *Faxes
	Voice *Voice

	dir      string
	media    atomic.Pointer[mrf.Server]
	mediaMu  sync.Mutex
	mediaSig string
	dialogs  sync.Map // dialog id -> *dialog
	sessions sessionStats
	// ownLegs are the Call-IDs of calls this TAS makes straight to a
	// subscriber's phones (dialOptions.Direct): when the S-CSCF hands
	// one back for the subscriber's incoming services, none apply.
	ownLegs sync.Map
	audio   audioCache // files scripts play
	// TextNotice sends a text message from the network to a handset (the
	// node's SMS server); nil without one.
	TextNotice func(from, to, text string) error
	eventLn    net.Listener
	busy       busyTable
	last       lastCallers
	mwi        mwiTable
	cdiv       cdivTable // diversion notification subscriptions
	mcid       mcidLog   // identified calls
	cnam       cnamCache // callers' names
	aoc        aocTable  // calls with advice of charge
	rating     ratingTable
	proxied    proxiedTable
	ut         utState
	// UtBackend reaches the HSS and registrar for the Ut interface.
	UtBackend UtBackend
	// Sh is the HSS over Sh (nil when not configured).
	Sh       *sh.Client
	utSrv    *http.Server
	utTLSSrv *http.Server
	confs    sync.Map // conference id -> *conference
	client   *http.Client
	stop     chan struct{}
	once     sync.Once
	regexps  sync.Map // pattern -> *regexp.Regexp
	cc       ccTable

	// OnCC is told when a call completion request changes here (nil: it
	// ended), to share it.
	OnCC func(id string, r *CCRequest)
	// CCOwner decides which node acts on a request (in a cluster).
	CCOwner func(id, node string) bool
	// FaxOwner decides which node sends a queued fax (in a cluster).
	FaxOwner func(id, node string) bool

	faxWake    chan struct{}
	faxMu      sync.Mutex
	faxSending map[string]bool
}

// New creates the application server with its data under the data
// directory (tas/).
func New(env *core.Env) (*TAS, error) {
	cfg := env.Cfg()
	dir := filepath.Join(cfg.Data.Dir, "tas")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	store, err := OpenStore(filepath.Join(dir, "services.json"))
	if err != nil {
		return nil, err
	}
	boxes, err := OpenMailboxes(filepath.Join(dir, "voicemail"))
	if err != nil {
		return nil, err
	}
	faxes, err := OpenFaxes(filepath.Join(dir, "fax"))
	if err != nil {
		return nil, err
	}
	t := &TAS{Env: env, Store: store, Boxes: boxes, Faxes: faxes, Voice: NewVoice(filepath.Join(dir, "speech")), dir: dir,
		client: &http.Client{}, stop: make(chan struct{}), faxWake: make(chan struct{}, 1), faxSending: map[string]bool{}}
	t.initRating(cfg.TAS.Rating)
	faxes.OnChange = t.notifyMWI
	t.busy.calls = map[string]busyEntry{}
	t.busy.onChange = func(key string, started bool) {
		t.ccBusyChanged(key, started)
	}
	t.ccInit()
	t.last.load(filepath.Join(dir, "last-callers.json"))
	t.mcid.load(filepath.Join(dir, "mcid.jsonl"))
	t.mwi.subs = map[string]map[string]*mwiSub{}
	t.ut.init()
	boxes.OnChange = t.notifyMWI
	store.OnSet = t.mirrorServices
	t.Reconfigure(cfg)
	return t, nil
}

// Name implements proxy.Function.
func (t *TAS) Name() string { return "tas" }

// NodeConfig derives the proxy settings.
func NodeConfig(c *config.Config) proxy.NodeConfig {
	aliases := append([]string(nil), c.TAS.Aliases...)
	if u, err := sip.ParseURI(c.TAS.Name); err == nil {
		aliases = append(aliases, sip.HostPort(u.Host, u.PortOrDefault()))
	}
	return proxy.NodeConfig{NoResponse: c.Timers.NoResponse.Duration, Ringing: c.Timers.Ringing.Duration, Aliases: aliases, Send100: true}
}

// Reconfigure applies a configuration generation.
func (t *TAS) Reconfigure(c *config.Config) {
	t.Voice.Configure(c.TAS.PromptsDir, c.TAS.TTS)
	t.Voice.SetBuiltin(config.On(c.TAS.BuiltinVoice), c.IMS.CountryCode, c.IMS.NationalPrefix)
	m := c.TAS.Media
	sig := fmt.Sprintf("%s|%s|%d|%d", m.Address, m.Advertise, m.PortMin, m.PortMax)
	t.mediaMu.Lock()
	if sig != t.mediaSig {
		srv, err := mrf.NewServer(m.Address, m.Advertise, m.PortMin, m.PortMax)
		if err != nil {
			t.Log.Error("TAS media unavailable", "err", err)
		} else {
			t.media.Store(srv)
			t.mediaSig = sig
		}
	}
	t.mediaMu.Unlock()
	if srv := t.media.Load(); srv != nil {
		srv.SetCodecs(m.Codecs)
	}
}

// Media returns the media server (nil when its address is unusable).
func (t *TAS) Media() *mrf.Server { return t.media.Load() }

// Start runs housekeeping and the Ut (XCAP and BSF) server.
func (t *TAS) Start() error {
	if err := t.startUtTLS(); err != nil {
		return err
	}
	if addr := t.Cfg().TAS.Ut.Listen; addr != "" {
		t.utSrv = &http.Server{Addr: addr, Handler: t.UtHandler(), ReadHeaderTimeout: 10 * time.Second}
		go func() {
			if err := t.utSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				t.Log.Error("Ut server failed", "addr", addr, "err", err)
				t.Emit("tas.ut", "tas", addr, "Ut (XCAP) server failed: "+err.Error(), nil)
			}
		}()
	}
	t.startRating()
	t.startEventSocket()
	go t.ccLoop()
	go t.faxLoop()
	if t.Voice.Kind() == "built-in" {
		go builtin.load() // ready before the first caller needs it
	}
	go func() {
		tick := time.NewTicker(30 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-t.stop:
				t.last.save()
				return
			case now := <-tick.C:
				t.busy.sweep(now, 6*time.Hour)
				t.proxied.sweep(now, 12*time.Hour)
				t.ut.sweep(now)
				t.last.save()
				t.mwi.sweep(now)
				if now.Minute() == 0 && now.Second() < 30 {
					if n := t.Boxes.Expire(t.Cfg().TAS.Voicemail.RetentionDays); n > 0 {
						t.Log.Info("voicemail retention", "removed", n)
					}
					if n := t.Faxes.Expire(t.Cfg().TAS.Fax.RetentionDays); n > 0 {
						t.Log.Info("fax retention", "removed", n)
					}
				}
			}
		}
	}()
	return nil
}

// Close ends every call the TAS is a party to.
func (t *TAS) Close() {
	t.once.Do(func() {
		close(t.stop)
		defer t.stopRating()
		if t.eventLn != nil {
			_ = t.eventLn.Close()
		}
		for _, srv := range []*http.Server{t.utSrv, t.utTLSSrv} {
			if srv != nil {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				_ = srv.Shutdown(ctx)
				cancel()
			}
		}
		var wg sync.WaitGroup
		t.dialogs.Range(func(_, v any) bool {
			wg.Add(1)
			go func(d *dialog) { defer wg.Done(); d.hangup("") }(v.(*dialog))
			return true
		})
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	})
}

// Status summarises the server for the console.
type Status struct {
	Rating        RatingStatus `json:"rating"`
	Enabled       bool         `json:"enabled"`
	Name          string       `json:"name"`
	Attach        string       `json:"attach"`
	Calls         int          `json:"calls"`         // calls answered or made by the TAS now
	BusyUsers     int          `json:"busy_users"`    // subscribers in a call through the TAS
	Subscriptions int          `json:"subscriptions"` // message-summary subscriptions
	MediaFree     int          `json:"media_free"`    // free media ports
	Codecs        []string     `json:"codecs"`        // usable codecs, preferred first
	Speech        bool         `json:"speech"`        // a synthesiser is configured
	Voice         string       `json:"voice"`         // what speaks: synthesiser, built-in or tones
	Explicit      int          `json:"subscribers"`   // subscribers with their own settings
}

// Status reports current activity.
func (t *TAS) Status() Status {
	cfg := t.Cfg()
	s := Status{Rating: t.RatingStatus(), Enabled: cfg.TAS.Enabled, Name: cfg.TAS.Name, Attach: cfg.TAS.Attach, Speech: t.Voice.CanSpeak(), Voice: t.Voice.Kind(), Explicit: t.Store.Count()}
	t.dialogs.Range(func(_, v any) bool {
		if d := v.(*dialog); d.kind != "mwi" {
			s.Calls++
		}
		return true
	})
	s.BusyUsers = t.busy.users()
	s.Subscriptions = t.mwi.count()
	if m := t.Media(); m != nil {
		s.MediaFree = m.FreePorts()
		for _, c := range m.Codecs() {
			s.Codecs = append(s.Codecs, c.Name)
		}
	}
	return s
}

// Services returns a subscriber's settings (the defaults unless set).
func (t *TAS) Services(key string) (Services, bool) {
	return t.Store.Get(key, Defaults(t.Cfg()))
}

// Key maps an identity to its subscriber key.
func (t *TAS) Key(identity string) string { return NumberingOf(t.Cfg()).Key(identity) }

// ---------------------------------------------------------------- dispatch

// OnRequest implements proxy.Function.
func (t *TAS) OnRequest(r *proxy.Request) {
	t.M.Requests.With("tas", r.In.Method).Inc()
	if r.In.Method == sip.MethodRefer && t.AccountCallForwardingBlocked(r.In.CallID()) {
		r.Reply(403, core.ForwardingUnavailable, nil)
		return
	}
	if c := t.conferenceFor(r.Out); c != nil {
		t.conferenceRequest(r, c)
		return
	}
	if d := t.dialogFor(r.Out); d != nil {
		t.uaRequest(r, d)
		return
	}
	if r.IsInDialog() {
		if t.addressedToUs(r) {
			r.Reply(481, "Call/Transaction Does Not Exist", nil)
			return
		}
		if pc := t.proxied.get(r.In.CallID() + "|" + hopOf(r.PoppedRoutes)); pc != nil {
			if r.In.Method == sip.MethodRefer && t.transfer(r, pc) {
				return
			}
			if pc.taken.Load() {
				// The call has been transferred: the transferor's late
				// requests end here.
				switch r.In.Method {
				case sip.MethodBye, sip.MethodNotify:
					r.Reply(200, "OK", nil)
				default:
					r.Reply(481, "Call/Transaction Does Not Exist", nil)
				}
				return
			}
			pc.pd.Seen(r.In, r.Out)
			if t.mcidInCall(r, pc) {
				return
			}
			if r.In.Method == sip.MethodBye {
				t.aocEnd(r, pc)
			}
		}
		rc := t.ratedDialog(r)
		if r.In.Method == sip.MethodBye {
			if rc != nil {
				t.finishRatedCall(rc)
			}
			t.busy.end(r.In.CallID())
			t.proxied.drop(r.In.CallID())
		}
		r.ForwardOrFail(proxy.Target{})
		return
	}
	if t.legacy(r) {
		return
	}
	switch r.In.Method {
	case sip.MethodInvite:
		s := t.servedOf(r)
		if s.orig {
			t.originating(r, s)
		} else {
			t.terminating(r, s)
		}
	case sip.MethodSubscribe:
		if eventPackage(r.In) == "message-summary" && config.On(t.Cfg().TAS.Voicemail.Enabled) {
			t.subscribe(r)
			return
		}
		if eventPackage(r.In) == cdivEvent {
			t.subscribeCDIV(r)
			return
		}
		t.relay(r)
	case sip.MethodOptions:
		if t.addressedToUs(r) {
			r.Reply(200, "OK", []sip.Header{{Name: sip.HdrAllow, Value: allow}, {Name: sip.HdrAccept, Value: "application/sdp"}})
			return
		}
		t.relay(r)
	default:
		t.relay(r)
	}
}

const allow = "INVITE, ACK, BYE, CANCEL, OPTIONS, UPDATE, INFO, SUBSCRIBE, NOTIFY, PRACK, REFER"

// OnAck implements proxy.Function.
func (t *TAS) OnAck(a *proxy.Ack) {
	if d := t.dialogFor(a.Out); d != nil {
		d.onAck(a.In)
		return
	}
	_ = a.Forward(proxy.Target{})
}

// relay sends a request back along its route (to the S-CSCF).
func (t *TAS) relay(r *proxy.Request) {
	if t.addressedToUs(r) {
		r.Reply(404, "Not Found", nil)
		return
	}
	r.ForwardOrFail(proxy.Target{})
}

func (t *TAS) addressedToUs(r *proxy.Request) bool {
	if r.Out.First(sip.HdrRoute) != "" {
		return false
	}
	u, err := sip.ParseURI(r.Out.RequestURI)
	return err == nil && t.Node.IsLocal(&u)
}

// dialogFor finds the dialog a request addresses (our Contact user part).
func (t *TAS) dialogFor(m *sip.Message) *dialog {
	if m.First(sip.HdrRoute) != "" {
		return nil
	}
	u, err := sip.ParseURI(m.RequestURI)
	if err != nil || !strings.HasPrefix(u.User, "as") || !t.Node.IsLocal(&u) {
		return nil
	}
	if v, ok := t.dialogs.Load(u.User); ok {
		return v.(*dialog)
	}
	return nil
}

func eventPackage(m *sip.Message) string {
	ev, _, _ := strings.Cut(m.Get(sip.HdrEvent), ";")
	return strings.ToLower(strings.TrimSpace(ev))
}

// ---------------------------------------------------------------- served user

// served is the user an ISC request is for.
type served struct {
	uri  string // as the S-CSCF named it
	key  string // subscriber key
	orig bool   // originating session case
	reg  bool   // registered
}

// servedOf reads the served user and session case: P-Served-User (RFC
// 5502, sent by Hyperion's S-CSCF and others), Kamailio's ISC mark Route,
// or the request itself.
func (t *TAS) servedOf(r *proxy.Request) served {
	s := served{reg: true}
	sescase := ""
	if v := r.In.Get(sip.HdrPServedUser); v != "" {
		if a, err := sip.ParseAddr(v); err == nil {
			s.uri = a.URI.String()
			sescase, _ = a.Param("sescase")
			if st, _ := a.Param("regstate"); st == "unreg" {
				s.reg = false
			}
		}
	}
	if sescase == "" {
		for _, rt := range r.Out.Values(sip.HdrRoute) {
			a, err := sip.ParseAddr(rt)
			if err != nil || a.URI.User != "iscmark" {
				continue
			}
			switch v, _ := a.URI.Param("s"); v {
			case "0":
				sescase = "orig"
			case "1":
				sescase = "term"
			case "2":
				sescase, s.reg = "term", false
			case "3":
				sescase, s.reg = "orig", false
			}
			if hx, ok := a.URI.Param("a"); ok && s.uri == "" {
				if b, err := hex.DecodeString(hx); err == nil {
					s.uri = string(b)
				}
			}
			break
		}
	}
	if sescase == "" {
		sescase = "term"
		for _, p := range r.PoppedRoutes {
			if p.URI.HasParam("orig") || p.URI.User == "orig" {
				sescase = "orig"
			}
		}
	}
	s.orig = strings.HasPrefix(sescase, "orig")
	if s.uri == "" {
		if s.orig {
			s.uri = callerURI(r.In)
		} else {
			s.uri = r.Out.RequestURI
		}
	}
	s.key = t.Key(s.uri)
	return s
}

// callerURI is the asserted caller identity, or From.
func callerURI(m *sip.Message) string {
	for _, v := range m.Values(sip.HdrPAssertedIdentity) {
		if a, err := sip.ParseAddr(v); err == nil {
			if a.URI.Scheme == "tel" || a.URI.UserIsPhone() || strings.HasPrefix(a.URI.User, "+") {
				return a.URI.String()
			}
		}
	}
	if v := m.First(sip.HdrPAssertedIdentity); v != "" {
		if a, err := sip.ParseAddr(v); err == nil {
			return a.URI.String()
		}
	}
	if a, err := m.FromAddr(); err == nil {
		return a.URI.String()
	}
	return ""
}

// withheld reports whether the caller restricted their identity.
func withheld(m *sip.Message) bool {
	for _, p := range strings.FieldsFunc(strings.ToLower(m.Get(sip.HdrPrivacy)), func(r rune) bool { return r == ';' || r == ',' || r == ' ' }) {
		if p == "id" || p == "header" || p == "user" {
			return true
		}
	}
	if a, err := m.FromAddr(); err == nil && m.First(sip.HdrPAssertedIdentity) == "" {
		return strings.EqualFold(a.URI.User, "anonymous") || strings.HasSuffix(strings.ToLower(a.URI.Host), "anonymous.invalid")
	}
	return false
}

// callerNumber is how a caller is shown and stored: E.164 with '+', or
// the URI.
// SaveServices stores a subscriber's services, with forwarding numbers
// written in E.164 with their '+'.
func (t *TAS) SaveServices(key string, v Services) error {
	t.normalizeForwarding(&v)
	return t.Store.Set(key, v)
}

func (t *TAS) normalizeForwarding(v *Services) {
	n := NumberingOf(t.Cfg())
	for _, p := range []*string{&v.Forwarding.Unconditional, &v.Forwarding.Busy, &v.Forwarding.NoAnswer, &v.Forwarding.NotReachable} {
		*p = n.PlusTarget(*p)
	}
}

func (t *TAS) callerNumber(uri string) string {
	k := t.Key(uri)
	if isDigits(k) {
		return "+" + k
	}
	return k
}

// ---------------------------------------------------------------- originating

func (t *TAS) originating(r *proxy.Request, s served) {
	cfg := t.Cfg()
	if code, ok := ussdOf(r.In); ok {
		t.ussdCall(r, s, code)
		return
	}
	if t.isFactory(r.Out.RequestURI) {
		t.createConference(r, s)
		return
	}
	if code := dialString(r.Out.RequestURI); handledMMI(code) {
		// A desk phone dialling a service code (*21*number#, #21#, *43#).
		t.startApp(r, s, "service code", t.featureCodeApp(code))
		return
	}
	svc, _ := t.Services(s.key)
	dialled := Dialled(r.Out.RequestURI)

	// One-call presentation prefixes (TS 24.607 temporary mode).
	force := ""
	if r.In.Method == sip.MethodInvite && dialled != "" && (dialled == cfg.TAS.CLIRPrefix || dialled == cfg.TAS.CLIPPrefix) {
		r.Reply(484, "Address Incomplete (dial the number after "+dialled+")", nil)
		return
	}
	for _, p := range []struct{ prefix, mode string }{{cfg.TAS.CLIRPrefix, "restrict"}, {cfg.TAS.CLIPPrefix, "allow"}} {
		if p.prefix != "" && strings.HasPrefix(dialled, p.prefix) && len(dialled) > len(p.prefix)+2 {
			force = p.mode
			dialled = dialled[len(p.prefix):]
			r.Out.RequestURI = rewriteNumber(r.Out.RequestURI, dialled)
			break
		}
	}

	if cfg.TAS.MCIDCode != "" && dialled == cfg.TAS.MCIDCode {
		t.mcidCode(r, s, svc)
		return
	}
	if n, ok := t.serviceNumber(dialled, s.key); ok {
		t.serviceCall(r, s, n, dialled)
		return
	}
	if config.On(cfg.TAS.Voicemail.Enabled) && dialled != "" && t.Key(r.Out.RequestURI) == s.key {
		// Calling one's own number reaches one's mailbox.
		t.startApp(r, s, "voicemail", t.voicemailApp)
		return
	}
	if why := t.outgoingBarred(svc.Barring, r.Out.RequestURI, dialled); why != "" {
		t.Emit("tas.barred", "tas", s.key, "Outgoing call to "+dialled+" barred ("+why+")", nil)
		r.Reply(603, "Decline (outgoing calls barred: "+why+")", nil)
		return
	}
	if !t.additionalIdentity(r, s, svc) {
		return
	}
	restrict := svc.OIR == "permanent" || svc.OIR == "temporary-restricted"
	switch {
	case force == "restrict":
		restrict = true
	case force == "allow" && svc.OIR != "permanent":
		restrict = false
	case svc.OIR == "temporary-restricted" && r.Out.Count(sip.HdrPrivacy) == 1 &&
		strings.EqualFold(strings.TrimSpace(r.Out.Get(sip.HdrPrivacy)), "none"):
		// TS 24.607 §4.5.2.4: an explicit per-call exception. A mixed
		// or repeated Privacy field does not express an unambiguous opt-in.
		restrict = false
	}
	if restrict {
		addPrivacy(r.Out, "id")
	} else if force == "allow" {
		dropPrivacy(r.Out, "id")
	}
	target, class := t.destination(dialled)
	if code, reason := class.Rejection(); code != 0 {
		r.Reply(code, reason, nil)
		return
	}
	if !t.cugOriginating(r, s, svc, class.Local()) {
		return
	}
	ringingSignal(r.Out, svc.CRS.Outgoing)
	t.aocStart(r, s, svc, target)
	if !class.Local() {
		allowed, charge := t.offnetPolicy(s, r.In)
		if !allowed {
			t.Emit("tas.barred", "tas", s.key, "Call to +"+target+" refused: the account may not call outside the network", nil)
			t.refuse(r, s, "destination_barred")
			return
		}
		if charge && !t.authorizeCall(r, s, target) {
			return
		}
	} else if target != "" && t.ccEnabled() {
		if id, _ := ccMark(r.In); id == "" {
			t.ccWatch(r, s, t.Key("tel:+"+target))
		}
	}
	t.watchUnrecognised(r, dialled)
	t.proceed(r, s, nil)
}

// rewriteNumber puts a number back into the user part of a URI.
func rewriteNumber(ruri, number string) string {
	u, err := sip.ParseURI(ruri)
	if err != nil {
		return ruri
	}
	if u.Scheme == "tel" {
		u.User = number
	} else {
		user := number
		if i := strings.IndexByte(u.User, ';'); i >= 0 {
			user += u.User[i:]
		}
		u.User = user
	}
	return u.String()
}

func addPrivacy(m *sip.Message, value string) {
	cur := m.Get(sip.HdrPrivacy)
	for _, p := range strings.Split(cur, ";") {
		if strings.EqualFold(strings.TrimSpace(p), value) {
			return
		}
	}
	vals := []string{}
	for _, p := range strings.Split(cur, ";") {
		if p = strings.TrimSpace(p); p != "" && !strings.EqualFold(p, "none") {
			vals = append(vals, p)
		}
	}
	m.Set(sip.HdrPrivacy, strings.Join(append(vals, value), ";"))
}

func dropPrivacy(m *sip.Message, value string) {
	cur := m.Get(sip.HdrPrivacy)
	if cur == "" {
		return
	}
	var keep []string
	for _, p := range strings.Split(cur, ";") {
		if p = strings.TrimSpace(p); p != "" && !strings.EqualFold(p, value) {
			keep = append(keep, p)
		}
	}
	if len(keep) == 0 {
		m.Del(sip.HdrPrivacy)
		return
	}
	m.Set(sip.HdrPrivacy, strings.Join(keep, ";"))
}

// outgoingBarred applies outgoing barring (TS 24.611) and says why.
func (t *TAS) outgoingBarred(b Barring, ruri, dialled string) string {
	if b.AllOutgoing {
		return "all outgoing calls"
	}
	n := NumberingOf(t.Cfg())
	e164 := ""
	if u, err := sip.ParseURI(ruri); err == nil {
		if num := u.Number(); num != "" {
			e164 = n.E164(num)
		}
	}
	if e164 != "" {
		international := !strings.HasPrefix(e164, n.CountryCode)
		if b.International && international {
			return "international"
		}
		if b.InternationalHome && international {
			return "international"
		}
		if b.Premium && n.CountryCode == "44" && (strings.HasPrefix(e164, "449") || strings.HasPrefix(e164, "4487") || strings.HasPrefix(e164, "44118")) {
			return "premium rate"
		}
	}
	for _, p := range b.Prefixes {
		p = strings.TrimPrefix(p, "+")
		if (e164 != "" && strings.HasPrefix(e164, p)) || strings.HasPrefix(strings.TrimPrefix(dialled, "+"), p) {
			return "number " + p + "…"
		}
	}
	return ""
}

// proceed sends the request back to the S-CSCF, record-routing so the
// call's BYE passes here (call counting for call waiting and busy).
func (t *TAS) proceed(r *proxy.Request, s served, target *proxy.Target) bool {
	tg := proxy.Target{RecordRoute: true, RRParams: ";tas=" + hopName(s)}
	if target != nil {
		tg = *target
	}
	t.watchAnswer(r, s)
	return r.ForwardOrFail(tg)
}

// watchAnswer counts the served user busy once the call is answered.
func (t *TAS) watchAnswer(r *proxy.Request, s served) {
	if r.Data != nil {
		return
	}
	r.Data = s
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if resp.StatusCode/100 == 2 {
			t.busy.start(r.In.CallID(), s.key)
			if r.In.Method == sip.MethodInvite && t.proxied.get(r.In.CallID()+"|"+hopName(s)) == nil {
				t.proxied.put(r.In.CallID()+"|"+hopName(s), &proxiedCall{pd: r.CaptureDialog(b, resp), s: s, caller: s.orig,
					peer: callerURI(r.In), hidden: withheld(r.In), since: time.Now()})
			}
		}
		if prev != nil {
			return prev(b, resp)
		}
		return true
	}
}

func hopName(s served) string {
	if s.orig {
		return "o"
	}
	return "t"
}

// ---------------------------------------------------------------- terminating

func (t *TAS) terminating(r *proxy.Request, s served) {
	cfg := t.Cfg()
	if _, own := t.ownLegs.Load(r.In.CallID()); own {
		// An application of ours ringing the subscriber's phones: none of
		// the subscriber's incoming services take the call.
		t.proceed(r, s, nil)
		return
	}
	svc, _ := t.Services(s.key)
	caller := callerURI(r.In)
	hidden := withheld(r.In)
	t.last.note(s.key, t.callerNumber(caller), hidden)
	if svc.MCID != "" && r.In.Method == sip.MethodInvite {
		t.mcid.noteLast(s.key, mcidLast{caller: caller, hidden: hidden, callID: r.In.CallID(), at: time.Now()})
		if svc.MCID == "permanent" {
			t.identify(s.key, r.In.CallID(), caller, hidden, "permanent")
		}
	}
	// The emergency services calling back after an emergency call reach
	// the phone: no barring, forwarding or do-not-disturb in the callback
	// window.
	if t.EmergencyCallback(s.key) {
		t.Emit("tas.callback", "tas", s.key, "Call within the emergency callback window: no barring or forwarding", nil)
		t.proceed(r, s, nil)
		return
	}
	if t.ccRecallFor(r.In, s.key) {
		// Our call completion recall: it rings the phone itself.
		t.proceed(r, s, nil)
		return
	}
	if t.ccCallTo(r.In, s.key) && t.busy.active(s.key) > 0 {
		// Busy again: the request stays queued (service retention).
		r.Reply(486, "Busy Here", nil)
		return
	}

	b := svc.Barring
	switch {
	case b.AllIncoming:
		r.Reply(603, "Decline", nil)
		return
	case b.Anonymous && hidden:
		// Anonymous communication rejection (RFC 5079).
		t.Emit("tas.acr", "tas", s.key, "Anonymous call rejected", nil)
		r.Reply(433, "Anonymity Disallowed", nil)
		return
	}
	if len(b.Callers) > 0 && !hidden {
		n := NumberingOf(cfg)
		ck := t.Key(caller)
		for _, c := range b.Callers {
			if k := n.E164(c); (k != "" && k == ck) || c == ck {
				t.Emit("tas.barred", "tas", s.key, "Call from "+c+" barred", nil)
				r.Reply(603, "Decline", nil)
				return
			}
		}
	}
	if !t.cugTerminating(r, s, svc) {
		return
	}
	// Presentation: callers' numbers hidden from users without OIP; users
	// with override see withheld numbers (the P-CSCF keeps the identity
	// when Privacy no longer asks for it).
	if !svc.OIP {
		r.Out.Del(sip.HdrPAssertedIdentity)
		addPrivacy(r.Out, "id")
	} else if svc.OIROverride && hidden {
		dropPrivacy(r.Out, "id")
	}
	if svc.CNAM && svc.OIP && (!hidden || svc.OIROverride) {
		t.showName(r.Out)
	}

	if n, ok := t.incomingService(s.key); ok && r.In.Method == sip.MethodInvite {
		// The subscriber's calls are taken by an application first (a
		// welcome and queue), which rings the phones itself.
		t.serviceCall(r, s, n, s.key)
		return
	}
	if svc.Fax.Receive && t.faxEnabled() {
		// A fax number: every call is a fax for the subscriber's fax box.
		box := s.key
		t.startAppWith(r, s, "fax", t.faxCodecs(), func(c *Call) { t.faxReceive(c, box) })
		return
	}
	if len(svc.Alerting.Members) > 0 && r.In.Method == sip.MethodInvite && t.flexAlert(r, s, svc.Alerting) {
		return
	}
	restricted := t.RatedForwardingBlocked(s.key) || t.RatedForwardingBlocked(t.VerifyAccount(r.In)) || t.AccountCallForwardingBlocked(r.In.CallID())
	f := svc.Forwarding
	if restricted {
		core.BlockAccountRedirects(r)
		// Ignore external profile destinations but retain the subscriber's
		// choices for depositing calls in the built-in mailbox.
		f = mailboxForwarding(f)
	}
	if f.Unconditional != "" && t.divert(r, s, f.Unconditional, 302) {
		return
	}
	if !s.reg {
		if f.NotReachable != "" && t.divert(r, s, f.NotReachable, 503) {
			return
		}
		t.proceed(r, s, nil)
		return
	}
	if svc.DND || (t.busy.active(s.key) > 0 && !svc.CallWaiting) {
		// User determined or network determined user busy.
		if f.Busy != "" && t.divert(r, s, f.Busy, 486) {
			return
		}
		r.Reply(486, "Busy Here", nil)
		return
	}
	if t.busy.active(s.key) > 0 {
		r.Out.Add(sip.HdrAlertInfo, "<urn:alert:service:call-waiting>")
	}
	ringingSignal(r.Out, svc.CRS.Incoming)
	tg := proxy.Target{RecordRoute: true, RRParams: ";tas=t"}
	t.earlyRingback(r, s)
	if f.NoAnswer != "" {
		secs := f.NoReplySeconds
		if secs == 0 {
			secs = int(cfg.TAS.Defaults.NoReply.Seconds())
		}
		tg.Ringing = time.Duration(secs) * time.Second
	}
	if svc.TIR {
		prev := r.OnReply
		r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
			if resp.StatusCode >= 180 && resp.StatusCode < 300 {
				addPrivacy(resp, "id")
			}
			if prev != nil {
				return prev(b, resp)
			}
			return true
		}
	}
	r.OnFailure = func(best *sip.Message) bool {
		if r.Cancelled() {
			return false
		}
		code := best.StatusCode
		switch {
		case code >= 300 && code < 400 && best.First(sip.HdrContact) != "":
			// Deflection by the handset (CD, TS 24.604 §4.5.2.6.5).
			if a, err := sip.ParseAddr(best.First(sip.HdrContact)); err == nil {
				return t.divert(r, s, a.URI.String(), 480)
			}
		case (code == 486 || code == 600) && f.Busy != "":
			return t.divert(r, s, f.Busy, 486)
		case (code == 408 || code == 480 || code == 487) && f.NoAnswer != "":
			return t.divert(r, s, f.NoAnswer, 408)
		case code >= 500 && f.NotReachable != "":
			return t.divert(r, s, f.NotReachable, 503)
		}
		return false
	}
	t.proceed(r, s, &tg)
}

// mailboxForwarding keeps only destinations served by the built-in mailbox.
func mailboxForwarding(f Forwarding) Forwarding {
	for _, target := range []*string{&f.Unconditional, &f.Busy, &f.NoAnswer, &f.NotReachable} {
		if *target != "voicemail" {
			*target = ""
		}
	}
	return f
}

// divert forwards the call to target (a number, URI or "voicemail") with
// the TS 24.604 History-Info entries and cause (RFC 4458). The request
// goes back to the S-CSCF with a new Request-URI, which routes it as
// originating for the diverting user. It reports whether it replied or
// forwarded.
func (t *TAS) divert(r *proxy.Request, s served, target string, cause int) bool {
	cfg := t.Cfg()
	if target == "voicemail" {
		if !config.On(cfg.TAS.Voicemail.Enabled) {
			return false
		}
		reason := map[int]string{302: "unconditional", 486: "busy", 408: "no-answer", 503: "not-reachable", 480: "deflection"}[cause]
		box := s.key
		return t.startApp(r, s, "voicemail-deposit", func(c *Call) { t.depositApp(c, box, reason) })
	}
	if diversions(r.Out) >= cfg.TAS.MaxDiversions {
		t.Emit("tas.cdiv", "tas", s.key, "Forwarding stopped: too many diversions", nil)
		r.Reply(480, "Temporarily Unavailable (too many diversions)", nil)
		return true
	}
	to := t.targetURI(target)
	orig := r.Out.RequestURI
	t.Emit("tas.cdiv", "tas", s.key, fmt.Sprintf("Call forwarded (%s) to %s", causeName(cause), target), nil)
	dv := diversion{from: orig, to: to, cause: cause, at: time.Now()}
	if !withheld(r.In) {
		dv.caller = callerURI(r.In)
	}
	t.notifyCDIV(s.key, dv)
	m := r.Out
	addHistory(m, orig, to, cause)
	if config.On(cfg.TAS.DiversionHeader) {
		m.Prepend(sip.HdrDiversion, "<"+orig+">;reason="+diversionReason(cause)+";counter=1")
	}
	m.DelFunc(sip.HdrAlertInfo, func(v string) bool { return strings.Contains(v, "call-waiting") })
	if config.On(cfg.TAS.NotifyForwarding) && r.Replied() == 0 {
		resp := r.Response(181, "Call Is Being Forwarded")
		for _, h := range m.GetAll(sip.HdrHistoryInfo) {
			resp.Add(sip.HdrHistoryInfo, h)
		}
		r.Send(resp)
	}
	r.OnFailure = nil
	tg := proxy.Target{URI: to, RecordRoute: true, RRParams: ";tas=t"}
	return t.proceed(r, s, &tg)
}

// targetURI turns a forwarding target into a Request-URI.
func (t *TAS) targetURI(target string) string {
	if strings.HasPrefix(target, "sip:") || strings.HasPrefix(target, "sips:") || strings.HasPrefix(target, "tel:") {
		return sip.UKIdentity(target)
	}
	cfg := t.Cfg()
	if e := NumberingOf(cfg).E164(target); e != "" {
		return "tel:+" + e
	}
	return "sip:" + target + "@" + cfg.IMS.Domain + ";user=phone"
}

func diversions(m *sip.Message) int {
	n := 0
	for _, v := range m.Values(sip.HdrHistoryInfo) {
		if a, err := sip.ParseAddr(v); err == nil && a.URI.HasParam("cause") {
			n++
		}
	}
	if d := len(m.Values(sip.HdrDiversion)); d > n {
		n = d
	}
	return n
}

// addHistory records the retargeting in History-Info (RFC 7044): the
// entry for the old target gets the Reason, the new target a cause and an
// index one level down.
func addHistory(m *sip.Message, orig, to string, cause int) {
	entries := m.Values(sip.HdrHistoryInfo)
	m.Del(sip.HdrHistoryInfo)
	reason := "Reason=SIP%3Bcause%3D" + strconv.Itoa(cause)
	last := "1"
	if len(entries) == 0 {
		entries = append(entries, "<"+orig+"?"+reason+">;index=1")
	} else {
		i := len(entries) - 1
		if a, err := sip.ParseAddr(entries[i]); err == nil {
			if idx, ok := a.Param("index"); ok && idx != "" {
				last = idx
			}
		}
		// The Reason goes into the entry's URI as an escaped header (also for
		// tel: URIs, as History-Info carries it).
		if e := entries[i]; !strings.Contains(e, "Reason=") {
			if open, end := strings.IndexByte(e, '<'), strings.IndexByte(e, '>'); open >= 0 && end > open {
				sep := "?"
				if strings.Contains(e[open:end], "?") {
					sep = "&"
				}
				entries[i] = e[:end] + sep + reason + e[end:]
			}
		}
	}
	target := to
	if u, err := sip.ParseURI(to); err == nil {
		u.SetParam("cause", strconv.Itoa(cause))
		target = u.String()
	}
	entries = append(entries, "<"+target+">;index="+last+".1;mp="+last)
	for _, e := range entries {
		m.Add(sip.HdrHistoryInfo, e)
	}
}

func causeName(cause int) string {
	switch cause {
	case 302:
		return "unconditional"
	case 486:
		return "busy"
	case 408:
		return "no answer"
	case 503:
		return "not reachable"
	case 480:
		return "deflection"
	}
	return strconv.Itoa(cause)
}

func diversionReason(cause int) string {
	switch cause {
	case 302:
		return "unconditional"
	case 486:
		return "user-busy"
	case 408:
		return "no-answer"
	case 503:
		return "unavailable"
	}
	return "deflection"
}

// ---------------------------------------------------------------- service numbers

// matchRe reports whether an expression (compiled once) matches.
func (t *TAS) matchRe(re, s string) bool {
	v, ok := t.regexps.Load(re)
	if !ok {
		c, err := regexp.Compile(re)
		if err != nil {
			return false
		}
		v, _ = t.regexps.LoadOrStore(re, c)
	}
	return v.(*regexp.Regexp).MatchString(s)
}

// serviceNumber finds the application answering a dialled string for a
// caller (their number in digits; entries with "from" look at it).
func (t *TAS) serviceNumber(dialled string, caller ...string) (config.ServiceNumber, bool) {
	if dialled == "" {
		return config.ServiceNumber{}, false
	}
	who := ""
	if len(caller) > 0 {
		who = strings.TrimPrefix(caller[0], "+")
	}
	for _, n := range t.Cfg().TAS.Numbers {
		if n.Incoming {
			continue // a subscriber's own number, not a service to dial
		}
		if n.From != "" && !t.matchRe(n.From, who) {
			continue
		}
		if re, ok := strings.CutPrefix(n.Number, "re:"); ok {
			v, ok := t.regexps.Load(re)
			if !ok {
				c, err := regexp.Compile(re)
				if err != nil {
					continue
				}
				v, _ = t.regexps.LoadOrStore(re, c)
			}
			if v.(*regexp.Regexp).MatchString(dialled) {
				return n, true
			}
		} else if n.Number == dialled || strings.TrimPrefix(n.Number, "+") == strings.TrimPrefix(dialled, "+") {
			return n, true
		}
	}
	return config.ServiceNumber{}, false
}

// incomingService finds the application that takes the calls made to a
// subscriber (a number entry with incoming: true).
func (t *TAS) incomingService(key string) (config.ServiceNumber, bool) {
	for _, n := range t.Cfg().TAS.Numbers {
		if n.Incoming && strings.TrimPrefix(n.Number, "+") == key {
			return n, true
		}
	}
	return config.ServiceNumber{}, false
}

// serviceCall answers a call to a service number with its application.
func (t *TAS) serviceCall(r *proxy.Request, s served, n config.ServiceNumber, dialled string) {
	switch n.App {
	case "webhook":
		t.webhookCall(r, s, n, dialled)
		return
	case "script":
		t.scriptCall(r, s, n, dialled)
		return
	case "reject":
		// A test line: the call is refused with the configured status, or
		// the one the dialled digits name ("$1").
		code := n.Code
		if re, ok := strings.CutPrefix(n.Number, "re:"); ok && strings.Contains(code, "$") {
			if v, ok := t.regexps.Load(re); ok {
				rx := v.(*regexp.Regexp)
				if m := rx.FindStringSubmatchIndex(dialled); m != nil {
					code = string(rx.ExpandString(nil, code, dialled, m))
				}
			}
		}
		status, _ := strconv.Atoi(code)
		if status < 400 || status > 699 {
			status = 603
		}
		t.Emit("tas.app", "tas", s.key, "Call to "+dialled+" refused with "+strconv.Itoa(status)+" (test line)", nil)
		r.Reply(status, "", nil)
		return
	case "voicemail":
		t.startApp(r, s, "voicemail", t.voicemailApp)
		return
	}
	name := n.App
	if n.Name != "" {
		name = n.Name
	}
	t.startApp(r, s, name, t.builtin(n))
}

var _ = mrf.ErrNoCodec

// ---------------------------------------------------------------- busy users

type busyEntry struct {
	key   string
	since time.Time
	node  string // the node the call goes through ("": this one)
}

// busyTable counts the calls each subscriber is in: through this TAS, and
// through the other nodes of a cluster.
type busyTable struct {
	mu       sync.Mutex
	calls    map[string]busyEntry // call-id|key
	byUser   map[string]int       // active legs, both local and replicated
	byCall   map[string][]string  // exact local Call-ID -> entry ids
	onChange func(key string, started bool)
	onLocal  func(id, key string, started bool)
}

// Keep the subscriber and local call indexes in the same critical section
// as the primary records. Never scan an entire switch on an INVITE or BYE.
func (b *busyTable) addLocked(id, callID string, e busyEntry) {
	if b.byUser == nil {
		b.byUser = make(map[string]int)
		b.byCall = make(map[string][]string)
	}
	b.calls[id] = e
	b.byUser[e.key]++
	if e.node == "" {
		b.byCall[callID] = append(b.byCall[callID], id)
	}
}

func (b *busyTable) removeLocked(id string, e busyEntry) {
	delete(b.calls, id)
	if b.byUser[e.key] <= 1 {
		delete(b.byUser, e.key)
	} else {
		b.byUser[e.key]--
	}
	if e.node != "" {
		return
	}
	callID := strings.TrimSuffix(id, "|"+e.key)
	ids := b.byCall[callID]
	for i, x := range ids {
		if id == x {
			ids[i] = ids[len(ids)-1]
			ids = ids[:len(ids)-1]
			if len(ids) == 0 {
				delete(b.byCall, callID)
			} else {
				b.byCall[callID] = ids
			}
			return
		}
	}
}

func (b *busyTable) start(callID, key string) {
	id := callID + "|" + key
	b.mu.Lock()
	old, had := b.calls[id]
	e := busyEntry{key: key, since: time.Now()}
	if had && old.node == "" {
		b.calls[id] = e // retransmitted 2xx; refresh the age only
	} else {
		if had {
			b.removeLocked(id, old)
		}
		b.addLocked(id, callID, e)
	}
	local, change := b.onLocal, b.onChange
	b.mu.Unlock()
	if had {
		return
	}
	if local != nil {
		local(id, key, true)
	}
	if change != nil {
		change(key, true)
	}
}

func (b *busyTable) end(callID string) {
	b.mu.Lock()
	ids := b.byCall[callID]
	delete(b.byCall, callID)
	for _, id := range ids {
		b.removeLocked(id, b.calls[id])
	}
	local, change := b.onLocal, b.onChange
	b.mu.Unlock()
	for _, id := range ids {
		key := id[len(callID)+1:]
		if local != nil {
			local(id, key, false)
		}
		if change != nil {
			change(key, false)
		}
	}
}

// remote records a call through another node (started false: it ended).
func (b *busyTable) remote(id, key, node string, started bool) {
	b.mu.Lock()
	cur, had := b.calls[id]
	notify := ""
	switch {
	case started && !had && key != "" && node != "":
		b.addLocked(id, "", busyEntry{key: key, since: time.Now(), node: node})
		notify = key
	case !started && had && cur.node != "" && cur.node == node:
		b.removeLocked(id, cur)
		notify = cur.key
	}
	change := b.onChange
	b.mu.Unlock()
	if change != nil && notify != "" {
		change(notify, started)
	}
}

// dropNode forgets the calls through a node that has failed.
func (b *busyTable) dropNode(node string) {
	var keys []string
	b.mu.Lock()
	for k, e := range b.calls {
		if e.node == node {
			b.removeLocked(k, e)
			keys = append(keys, e.key)
		}
	}
	change := b.onChange
	b.mu.Unlock()
	for _, k := range keys {
		if change != nil {
			change(k, false)
		}
	}
}

func (b *busyTable) active(key string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.byUser[key]
}

func (b *busyTable) users() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.byUser)
}

func (b *busyTable) sweep(now time.Time, max time.Duration) {
	var gone []busyEntry
	var ids []string
	b.mu.Lock()
	for k, e := range b.calls {
		if now.Sub(e.since) > max {
			b.removeLocked(k, e)
			gone = append(gone, e)
			ids = append(ids, k)
		}
	}
	local, change := b.onLocal, b.onChange
	b.mu.Unlock()
	for i, e := range gone {
		if local != nil && e.node == "" {
			local(ids[i], e.key, false)
		}
		if change != nil {
			change(e.key, false)
		}
	}
}

// BusyRemote records a subscriber's call through another node (id is
// call-id|key; started false when it ended).
func (t *TAS) BusyRemote(id, key, node string, started bool) { t.busy.remote(id, key, node, started) }

// BusyDropNode forgets the calls through a node that has failed.
func (t *TAS) BusyDropNode(node string) { t.busy.dropNode(node) }

// ShareBusy starts telling f about this node's calls (cluster
// replication); it returns the calls in progress.
func (t *TAS) ShareBusy(f func(id, key string, started bool)) map[string]string {
	t.busy.mu.Lock()
	defer t.busy.mu.Unlock()
	t.busy.onLocal = f
	out := map[string]string{}
	for id, e := range t.busy.calls {
		if e.node == "" {
			out[id] = e.key
		}
	}
	return out
}

// ---------------------------------------------------------------- last caller

// LastCall is the most recent call a subscriber received.
type LastCall struct {
	Number   string    `json:"number"`
	Withheld bool      `json:"withheld"`
	At       time.Time `json:"at"`
}

type lastCallers struct {
	mu    sync.Mutex
	path  string
	m     map[string]LastCall
	dirty bool
}

func (l *lastCallers) load(path string) {
	l.path, l.m = path, map[string]LastCall{}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &l.m)
	}
}

func (l *lastCallers) note(key, number string, hidden bool) {
	l.mu.Lock()
	if hidden {
		number = ""
	}
	l.m[key] = LastCall{Number: number, Withheld: hidden, At: time.Now()}
	l.dirty = true
	l.mu.Unlock()
}

func (l *lastCallers) get(key string) (LastCall, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	c, ok := l.m[key]
	return c, ok
}

func (l *lastCallers) save() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.dirty {
		return
	}
	b, _ := json.Marshal(l.m)
	if os.WriteFile(l.path+".tmp", b, 0o640) == nil && os.Rename(l.path+".tmp", l.path) == nil {
		l.dirty = false
	}
}

// LastCaller returns a subscriber's last caller.
func (t *TAS) LastCaller(key string) (LastCall, bool) { return t.last.get(key) }

var _ = context.Background

// mirrorServices keeps a copy of a subscriber's services in the HSS as Sh
// repository data (service indication hyperion-mmtel), so other
// application servers and the operator's tools see them.
func (t *TAS) mirrorServices(key string, v Services) {
	if t.Sh == nil || !t.Cfg().TAS.Sh.StoreServices {
		return
	}
	impu := key
	if isDigits(key) {
		impu = "tel:+" + key
	}
	b, _ := json.Marshal(v)
	var esc strings.Builder
	_ = xml.EscapeText(&esc, b)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	seq := 1
	if x, err := t.Sh.UDR(ctx, impu, []uint32{sh.RepositoryData}, "hyperion-mmtel"); err == nil {
		if _, n, ok := x.RepositoryFor("hyperion-mmtel"); ok {
			seq = n%65535 + 1
		}
	}
	if err := t.Sh.PUR(ctx, impu, "hyperion-mmtel", seq, esc.String()); err != nil {
		t.Log.Warn("services not copied to the HSS", "subscriber", key, "err", err)
	}
}
