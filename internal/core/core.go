// Package core holds what every IMS function shares at run time: the live
// configuration, logging, metrics, activity feed, call table, routing and
// media anchors.
package core

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/metrics"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/routing"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Metrics are the counters the functions update.
type Metrics struct {
	Reg            *metrics.Registry
	Requests       *metrics.Vec // function, method
	Replies        *metrics.Vec // function, method, class
	Registrations  *metrics.Vec // function, result
	AccessSecurity *metrics.Vec // successful contact grants and renewals
	Auth           *metrics.Vec // result
	Sessions       *metrics.Vec // function, leg, result
	Diameter       *metrics.Vec // app, command, result
	DiameterTime   *metrics.Histogram
	ISC            *metrics.Vec // result
	Rx             *metrics.Vec // command, result
	Ro             *metrics.Vec // type, result
	Emergency      *metrics.Vec // result
	RouteHook      *metrics.Vec // result
	Rf             *metrics.Vec // record, result
	SMS            *metrics.Vec // kind, result
	SetupTime      *metrics.Histogram
	Responses      *metrics.Vec       // function, method, class
	CallLegs       *metrics.Vec       // function, leg, event
	PostDial       *metrics.Histogram // function, leg
	Unanchored     *metrics.Vec       // function, reason (MediaLeg.Unanchored)
}

// NewMetrics registers the standard metrics.
func NewMetrics() *Metrics {
	r := metrics.NewRegistry()
	return &Metrics{
		Reg:            r,
		Requests:       r.Vec("ims_sip_requests_total", "SIP requests received by function and method", "function", "method"),
		Replies:        r.Vec("ims_sip_final_replies_total", "Final responses sent upstream by function, method and class", "function", "method", "class"),
		Registrations:  r.Vec("ims_registrations_total", "Registration outcomes", "function", "result"),
		AccessSecurity: r.Vec("ims_pcscf_contact_security_total", "Contact grants and renewals by observed protection on the accepted REGISTER", "protection"),
		Auth:           r.Vec("ims_auth_total", "S-CSCF authentication outcomes", "result"),
		Sessions:       r.Vec("ims_sessions_total", "Call outcomes by function and leg", "function", "leg", "result"),
		Diameter:       r.Vec("ims_diameter_requests_total", "Diameter requests sent", "app", "command", "result"),
		DiameterTime:   r.Histogram("ims_diameter_request_duration_seconds", "Diameter round trip time", "app", "command"),
		ISC:            r.Vec("ims_isc_total", "Application server routing outcomes", "result"),
		Rx:             r.Vec("ims_rx_total", "Rx requests by command and result", "command", "result"),
		Ro:             r.Vec("ims_ro_total", "Ro credit control by type and result", "type", "result"),
		Emergency:      r.Vec("ims_emergency_calls_total", "Emergency calls by outcome (answered, failed, no_route)", "result"),
		RouteHook:      r.Vec("ims_routing_hook_total", "Routing webhook outcomes (decided, continue, error)", "result"),
		Rf:             r.Vec("ims_rf_records_total", "Rf accounting records by type and outcome", "record", "result"),
		SMS:            r.Vec("ims_sms_total", "SMS server outcomes by kind (mo, mt, report, dispatch, api) and result", "kind", "result"),
		SetupTime:      r.Histogram("ims_call_setup_seconds", "INVITE to final response", "function"),
		Responses:      r.Vec("ims_sip_responses_total", "Responses received from the next hop by function, method and class", "function", "method", "class"),
		CallLegs:       r.Vec("ims_call_legs_total", "Call legs by function, leg and what happened (started, ringing, answered, ended after an answer, failed without one)", "function", "leg", "event"),
		PostDial: r.HistogramOf("ims_call_post_dial_delay_seconds", "INVITE to the first ringing (180 or 183)",
			[]float64{.25, .5, 1, 1.5, 2, 3, 4, 5, 6, 8, 10, 15, 20, 30}, "function", "leg"),
		Unanchored: r.Vec("ims_media_unanchored_total", "Call legs whose media went on without the relay because anchoring failed (no_ports, sdp, error)", "function", "reason"),
	}
}

// ResponseClass names a status code's class as metrics label it: "2xx".
func ResponseClass(code int) string {
	if code < 100 || code > 699 {
		return "other"
	}
	return string(rune('0'+code/100)) + "xx"
}

// ObserveCalls counts every leg the call table sees and times how long
// callers wait to hear ringing: the post-dial delay, taken when a leg
// first rings. A leg answered without ringing (an announcement) has none.
func (m *Metrics) ObserveCalls(t *calls.Table) {
	t.Observe = func(event string, c calls.Call) {
		m.CallLegs.With(c.Function, c.Leg, event).Inc()
		if event == "ringing" {
			m.PostDial.Observe(time.Since(c.Created), c.Function, c.Leg)
		}
	}
}

// ObserveSIP counts what each function's node answers and hears.
func (m *Metrics) ObserveSIP(e *proxy.Engine) {
	e.Observe = func(n *proxy.Node, r *proxy.Request, final *sip.Message) {
		if final != nil {
			m.Replies.With(n.Fn.Name(), r.In.Method, ResponseClass(final.StatusCode)).Inc()
		}
	}
	e.Received = func(n *proxy.Node, r *proxy.Request, resp *sip.Message) {
		m.Responses.With(n.Fn.Name(), r.In.Method, ResponseClass(resp.StatusCode)).Inc()
	}
	refused := m.Reg.Vec("ims_sip_egress_refused_total",
		"Destinations a relayed request was not sent to, by function and reason (no_server, loopback, own_address)", "function", "reason")
	e.Refused = func(n *proxy.Node, reason string) { refused.With(n.Fn.Name(), reason).Inc() }
	normalised := m.Reg.Vec("ims_sip_route_normalised_total",
		"Requests and ACKs whose Route header had empty elements, removed before routing, by function", "function")
	e.RoutesNormalised = func(n *proxy.Node) { normalised.With(n.Fn.Name()).Inc() }
}

// Env is the shared runtime.
type Env struct {
	cfg      atomic.Pointer[config.Config]
	routing  atomic.Pointer[routing.Engine]
	Log      *slog.Logger
	M        *Metrics
	Events   *events.Bus
	Calls    *calls.Table
	Engine   *proxy.Engine
	anchors  atomic.Pointer[map[string]media.Anchor]
	Started  time.Time
	accounts atomic.Pointer[Accounts]
	secret   atomic.Pointer[[32]byte]
	// recordingCalls: Call-ID -> the leg recording it.
	recordingCalls sync.Map
	// anchorings: the latest anchoring of each anchor's session by call
	// leg key (AnchorLeg), until its leg's release.
	anchorMu   sync.Mutex
	anchorings map[string]*anchoring
	// AccountRoute, when set, names the node holding an account's phones
	// (a cluster): the URI to send its calls to, "" for this node.
	AccountRoute atomic.Pointer[func(number string) string]

	emergencyMu sync.Mutex
	emergencyAt map[string]time.Time // caller (E.164 digits) -> last emergency call
}

// NoEmergencyType and NoEmergencyBody make a 380 (Alternative Service)
// telling a handset that emergency calls are not offered on this network
// (3GPP IM CN subsystem XML, TS 24.229 §7.6): with no action asking for
// emergency registration here, the phone places the call on another
// network.
const (
	NoEmergencyType = "application/3gpp-ims+xml"
	NoEmergencyBody = `<?xml version="1.0" encoding="UTF-8"?>` +
		`<ims-3gpp version="1"><alternative-service><type>emergency</type>` +
		`<reason>Emergency calls are not offered on this network</reason></alternative-service></ims-3gpp>`
)

// NoteEmergency records an emergency call from a number (E.164 digits),
// which opens its callback window.
func (e *Env) NoteEmergency(number string) {
	number = strings.TrimPrefix(number, "+")
	if number == "" {
		return
	}
	e.emergencyMu.Lock()
	defer e.emergencyMu.Unlock()
	if e.emergencyAt == nil {
		e.emergencyAt = map[string]time.Time{}
	}
	now := time.Now()
	for k, t := range e.emergencyAt {
		if now.Sub(t) > 24*time.Hour {
			delete(e.emergencyAt, k)
		}
	}
	e.emergencyAt[number] = now
}

// EmergencyCallback reports whether a number made an emergency call
// within the callback window (emergency.callback_window): calls to it
// then skip barring, forwarding and do-not-disturb.
func (e *Env) EmergencyCallback(number string) bool {
	w := e.Cfg().Emergency.CallbackWindow.Duration
	number = strings.TrimPrefix(number, "+")
	if w <= 0 || number == "" {
		return false
	}
	e.emergencyMu.Lock()
	t, ok := e.emergencyAt[number]
	e.emergencyMu.Unlock()
	return ok && time.Since(t) <= w
}

// NewEnv creates the runtime.
func NewEnv(c *config.Config, log *slog.Logger, eng *proxy.Engine, ev *events.Bus, ct *calls.Table) *Env {
	e := &Env{Log: log, M: NewMetrics(), Events: ev, Calls: ct, Engine: eng, Started: time.Now()}
	if ct != nil {
		e.M.ObserveCalls(ct)
	}
	if eng != nil {
		e.M.ObserveSIP(eng)
	}
	var k [32]byte
	_, _ = rand.Read(k[:])
	e.secret.Store(&k)
	e.SetConfig(c)
	empty := map[string]media.Anchor{}
	e.anchors.Store(&empty)
	return e
}

// Cfg returns the live configuration.
func (e *Env) Cfg() *config.Config { return e.cfg.Load() }

// Open5GS280Domain reads the Cx compatibility setting and home domain from
// the same configuration generation, including after a reload.
func (e *Env) Open5GS280Domain() string {
	if c := e.Cfg(); c.Diameter.Open5GS280IMSIOnly {
		return c.IMS.Domain
	}
	return ""
}

// SetConfig swaps the configuration and recompiles routing.
func (e *Env) SetConfig(c *config.Config) {
	e.cfg.Store(c)
	rt := routing.New(c, e.routing.Load())
	rt.HookResult = func(outcome string, err error) {
		e.M.RouteHook.With(outcome).Inc()
		if err != nil {
			e.Log.Warn("routing webhook", "err", err)
		}
	}
	e.routing.Store(rt)
}

// Routing returns the compiled routing engine.
func (e *Env) Routing() *routing.Engine { return e.routing.Load() }

// SetAnchors installs the media anchors ("builtin", "rtpengine").
func (e *Env) SetAnchors(m map[string]media.Anchor) { e.anchors.Store(&m) }

// Anchor returns a media anchor by kind, or nil.
func (e *Env) Anchor(kind string) media.Anchor {
	if kind == "" || kind == "none" {
		return nil
	}
	return (*e.anchors.Load())[kind]
}

// Anchors lists the configured anchors.
func (e *Env) Anchors() map[string]media.Anchor { return *e.anchors.Load() }

// Emit records an activity event.
func (e *Env) Emit(typ, function, subject, text string, data map[string]any) {
	e.Events.Emit(events.Event{Type: typ, Function: function, Subject: subject, Text: text, Data: data})
	e.M.Reg.Series.Add(typ, 1)
}

// DiameterDone records a Diameter round trip.
func (e *Env) DiameterDone(app, cmd string, start time.Time, result string) {
	e.M.Diameter.With(app, cmd, result).Inc()
	e.M.DiameterTime.Observe(time.Since(start), app, cmd)
}

// Ctx returns a context bounded by the Diameter request timeout.
func (e *Env) Ctx(parent context.Context) (context.Context, context.CancelFunc) {
	d := e.Cfg().Diameter.RequestTimeout.Duration
	if d <= 0 {
		d = 4 * time.Second
	}
	return context.WithTimeout(parent, d)
}

// ---------------------------------------------------------------- ending calls

// Release says why the network ends a call.
type Release struct {
	Reason string // Reason header value sent with the BYEs (RFC 3326)
	Text   string // recorded on the call
	By     string // who ended it: operator, ocs, pcrf
}

// KeepDialog stores the dialog an answered call leg established so the
// network can end the call later. Call it from OnReply with the 2xx as it
// arrived; adjust may change how a side is reached. With forking, the
// first 2xx wins.
func (e *Env) KeepDialog(key string, r *proxy.Request, b *proxy.Branch, resp *sip.Message, adjust func(d *proxy.Dialog)) {
	if e.Calls.Value(key, "dialog") != nil {
		return
	}
	d := r.CaptureDialog(b, resp)
	if adjust != nil {
		adjust(d)
	}
	e.Calls.Update(key, func(c *calls.Call) {
		if c.Data["dialog"] != nil {
			return
		}
		// Requests of the early dialog (PRACK, UPDATE) moved the CSeq on.
		if n, _ := c.Data[cseqToCallee].(uint32); n > 0 {
			d.Raise(true, n)
		}
		if n, _ := c.Data[cseqToCaller].(uint32); n > 0 {
			d.Raise(false, n)
		}
		c.Data["dialog"] = d
	})
}

// Highest CSeq seen in each direction before a call is answered.
const (
	cseqToCallee = "cseq_to_callee"
	cseqToCaller = "cseq_to_caller"
)

// DialogSeen notes a subsequent request (as received and as forwarded) on
// the call legs it belongs to, so a BYE the network sends later is never
// out of order. Before the call is answered (PRACK, UPDATE of an early
// dialog) the highest CSeq in each direction is kept on the leg.
func (e *Env) DialogSeen(keys []string, in, out *sip.Message) {
	n, _, ok := out.CSeq()
	if !ok {
		return
	}
	for _, k := range keys {
		e.Calls.Update(k, func(c *calls.Call) {
			if d, _ := c.Data["dialog"].(*proxy.Dialog); d != nil {
				d.Seen(in, out)
				return
			}
			name := cseqToCallee
			if in.FromTag() != c.FromTag {
				name = cseqToCaller
			}
			if prev, _ := c.Data[name].(uint32); n > prev {
				c.Data[name] = n
			}
		})
	}
}

// EndCallFrom cuts an answered call off from node n: the leg is recorded as
// ended (releasing what it holds) and both parties get a BYE along the
// leg's route set, so every hop, including the other functions in this
// process, releases its media, QoS and charging too. It waits up to wait
// for the answers and returns each party's final status (0: none yet). ok
// is false when the leg is not live or was never answered.
func (e *Env) EndCallFrom(n *proxy.Node, key string, rel Release, wait time.Duration) (caller, callee int, ok bool) {
	d, _ := e.Calls.Value(key, "dialog").(*proxy.Dialog)
	if d == nil || !d.Claim() {
		return 0, 0, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait+5*time.Second)
	defer cancel()
	type answers struct{ caller, callee int }
	got := make(chan answers, 1)
	go func() {
		a, b := n.Terminate(ctx, d, rel.Reason, wait)
		got <- answers{a, b}
	}()
	// The BYEs are on their way; release what the leg holds (media, QoS,
	// CCR-T) without holding them up.
	e.Calls.End(key, 200, rel.Text, rel.By)
	r := <-got
	e.Log.Info("call ended by the network", "call", key, "why", rel.Text, "by", rel.By, "caller_answer", r.caller, "callee_answer", r.callee)
	return r.caller, r.callee, true
}

// ---------------------------------------------------------------- media anchoring

// MediaLeg is the media anchoring of one call leg. Every SDP of the leg's
// dialog passes through it: the initial offer and answer, and later offers
// and answers from either party (re-INVITE, UPDATE, PRACK, ACK).
type MediaLeg struct {
	anchor      media.Anchor
	reoffer     *media.Reoffer // scoped to a single in-dialog request
	key, callID string
	o           MediaOptions

	mu                   sync.Mutex
	callerTag, calleeTag string
	pending              int    // party with an unanswered offer: 0 none, 1 caller, 2 callee
	recording            string // the recording's file, once started
	// byCall keeps one recording per call when several legs are anchored
	// here (Call-ID -> the recording leg).
	byCall *sync.Map
	// env counts and logs media that goes on unanchored (Unanchored);
	// unanchored, shared with the leg's in-dialog copies, makes that once
	// per call leg.
	env        *Env
	unanchored *atomic.Bool
}

// SDP kinds for MediaLeg.Pass.
const (
	SDPOffer  = 1
	SDPAnswer = 2
	// SDPAuto is for subsequent requests and their responses: an answer
	// when the other party has an offer outstanding, otherwise an offer.
	SDPAuto = 3
	// SDPProvisional is added to a kind for SDP in a provisional response
	// (early media).
	SDPProvisional = 8
)

// KindOf adds SDPProvisional to a kind for a provisional response.
func KindOf(kind int, resp *sip.Message) int {
	if !resp.IsRequest() && resp.StatusCode < 200 {
		return kind | SDPProvisional
	}
	return kind
}

// MediaOptions are a media leg's relay settings.
type MediaOptions struct {
	CallerIface, CalleeIface   string // relay interfaces facing each party
	Transcode                  bool   // translate for parties with no codec in common
	CallerCodecs, CalleeCodecs []string
	// CallerTakes and CalleeTakes: the codecs that party's kind of phone
	// takes (HandsetCodecs, PhoneCodecs). An offer that reaches it with
	// none of them gets them added, translated by the built-in relay.
	CallerTakes, CalleeTakes []string
	// The relay speaks SRTP (SDES) with a marked party when it uses it;
	// the other party gets plain RTP.
	CallerSRTP, CalleeSRTP bool
	// When a marked party holds the other, the relay plays the hold
	// announcement to the held party.
	CallerHold, CalleeHold bool
	// EarlyRingback plays ringback to the caller while the callee's early
	// media is silent.
	EarlyRingback bool
	// Record records the leg's audio (media.recording).
	Record bool
	// CallerWebRTC and CalleeWebRTC mark WebRTC parties (browsers): the
	// relay speaks DTLS-SRTP and ICE-lite with them.
	CallerWebRTC, CalleeWebRTC bool
}

// What each kind of phone takes, for MediaOptions' CallerTakes and
// CalleeTakes. A VoLTE handset: the codecs of GSMA IR.92, and EVS where
// it has it (the relay adds EVS only with a licensed plug-in), in the
// order a handset is offered them when a transcoding trunk rings it. A
// SIP desk phone, adapter or softphone: G.711, which they all have, and
// G.722 first for the ones that have it, so a wideband call stays
// wideband.
var (
	HandsetCodecs = []string{"AMR-WB", "EVS", "AMR"}
	PhoneCodecs   = []string{"G722", "PCMA", "PCMU"}
)

// Takes returns the list for a party when the built-in relay's codec
// fallback is on (media.builtin.codec_fallback), nil otherwise.
func (e *Env) Takes(codecs []string) []string {
	if !config.On(e.Cfg().Media.Builtin.CodecFallback) {
		return nil
	}
	return codecs
}

// AnchorLeg starts anchoring a live call leg's media with the anchor of the
// given kind ("builtin" or "rtpengine"); nil when the kind is none, the
// anchor is not available or the leg has ended. Releasing the leg deletes
// the anchoring and records what it relayed on the call; a leg started
// again with the same key never shares the session of the one before it
// (anchoring).
func (e *Env) AnchorLeg(kind, key, callID, callerTag string, o MediaOptions) *MediaLeg {
	a := e.Anchor(kind)
	if a == nil {
		return nil
	}
	if cfg := e.Cfg(); cfg.Media.Recording.Enabled && cfg.Media.Recording.All {
		o.Record = true
	}
	owner, ok := e.Calls.Get(key)
	if !ok {
		return nil
	}
	h := e.anchoringOf(a, key, owner)
	if h == nil {
		return nil
	}
	ml := &MediaLeg{anchor: a, key: key, callID: callID, callerTag: callerTag, o: o, byCall: &e.recordingCalls, env: e, unanchored: new(atomic.Bool)}
	release := func(c *calls.Call) {
		e.recordingCalls.CompareAndDelete(callID, ml)
		if st, err := e.releaseAnchoring(h); err == nil && c != nil && st.FromCaller.Packets+st.FromCallee.Packets > 0 {
			c.MediaStats = &st
		}
	}
	if !e.Calls.AttachResource(key, owner, func(c *calls.Call) {
		c.Media = a.Name()
		c.Data["media"] = ml
	}, release) {
		release(nil)
		return nil
	}
	return ml
}

// anchoring is a call leg's session on a media anchor, which keys its
// sessions by the leg's key alone. A leg's key comes back when a request
// with the same Call-ID starts the leg again just as it ends (an INVITE
// sent again with credentials after a 407, a carrier's retry): the leg
// that ended still holds the session until its release, which runs after
// it has left the call table. Each anchoring releases its own session
// once; a new leg's anchoring releases the one before it first, so that
// the new leg gets a session of its own, and the release of the ended leg
// never deletes the session of the new one.
type anchoring struct {
	anchor media.Anchor
	key    string
	owner  *calls.Call   // the leg anchored
	ready  chan struct{} // closed once the session before it is released
	once   sync.Once
	stats  media.Stats
	err    error
}

// release deletes the anchoring's session, once; later calls return what
// the first got.
func (h *anchoring) release() (media.Stats, error) {
	h.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		h.stats, h.err = h.anchor.Delete(ctx, h.key)
	})
	return h.stats, h.err
}

// anchoringOf is a live leg's anchoring on an anchor: the leg's own when
// it was anchored there before, else a new one, which first releases the
// session of an earlier leg with the same key whose release has not run.
// It is nil for a leg (owner) that has left the call table since its
// caller found it: the key may be a new leg's by now, whose session such
// a stale call must leave alone.
func (e *Env) anchoringOf(a media.Anchor, key string, owner *calls.Call) *anchoring {
	id := a.Name() + "|" + key
	e.anchorMu.Lock()
	prev := e.anchorings[id]
	if prev != nil && prev.owner == owner {
		e.anchorMu.Unlock()
		<-prev.ready
		return prev
	}
	if live, ok := e.Calls.Get(key); !ok || live != owner {
		e.anchorMu.Unlock()
		return nil
	}
	h := &anchoring{anchor: a, key: key, owner: owner, ready: make(chan struct{})}
	if e.anchorings == nil {
		e.anchorings = map[string]*anchoring{}
	}
	e.anchorings[id] = h
	e.anchorMu.Unlock()
	defer close(h.ready)
	if prev != nil {
		_, _ = prev.release()
	}
	return h
}

// releaseAnchoring releases an anchoring's session (once) and forgets it.
func (e *Env) releaseAnchoring(h *anchoring) (media.Stats, error) {
	st, err := h.release()
	id := h.anchor.Name() + "|" + h.key
	e.anchorMu.Lock()
	if e.anchorings[id] == h {
		delete(e.anchorings, id)
	}
	e.anchorMu.Unlock()
	return st, err
}

// MediaLegOf returns the media anchoring of a live call leg, or nil.
func (e *Env) MediaLegOf(key string) *MediaLeg {
	ml, _ := e.Calls.Value(key, "media").(*MediaLeg)
	return ml
}

// ForDialog gives an in-dialog offer its own negotiation state. An offer
// in a re-INVITE or UPDATE is answered in that transaction. A refusal must
// never make a later offer from the other side look like its answer.
// Offerless requests, PRACK and ACK keep the dialog's normal SDP state.
func (ml *MediaLeg) ForDialog(r *proxy.Request) *MediaLeg {
	if ml == nil || (r.In.Method != sip.MethodInvite && r.In.Method != sip.MethodUpdate) || !HasSDP(r.Out) {
		return ml
	}
	if _, ok := ml.anchor.(*media.Relay); !ok {
		return ml
	}
	ml.mu.Lock()
	tx := &MediaLeg{anchor: ml.anchor, key: ml.key, callID: ml.callID, o: ml.o, callerTag: ml.callerTag, calleeTag: ml.calleeTag, reoffer: new(media.Reoffer),
		env: ml.env, unanchored: ml.unanchored}
	ml.mu.Unlock()
	// The established leg owns recording and the call cleanup hook.
	tx.o.Record = false
	finish := func(final *sip.Message) {
		tx.mu.Lock()
		defer tx.mu.Unlock()
		tx.reoffer.Finish(final != nil && final.StatusCode/100 == 2)
	}
	// The response handler installed by the function runs first to
	// process the answer. Commit before the final response goes upstream.
	reply, done := r.OnReply, r.OnDone
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if reply != nil && !reply(b, resp) {
			return false
		}
		if resp.StatusCode >= 200 {
			finish(resp)
		}
		return true
	}
	// Includes local failures before forwarding, CANCEL and timeouts.
	r.OnDone = func(final *sip.Message) {
		finish(final)
		if done != nil {
			done(final)
		}
	}
	return tx
}

// RefuseFailedChange stops an unanchored update from reaching either party.
// A provisional answer can be dropped while waiting for the final answer.
func (ml *MediaLeg) RefuseFailedChange(r *proxy.Request, m *sip.Message) bool {
	if ml.reoffer == nil {
		return false
	}
	if m.IsRequest() || m.StatusCode >= 200 {
		r.Reply(488, "Media negotiation failed", nil)
	}
	return true
}

// Pass sends one SDP body through the anchor: fromCaller tells which party
// sent it and tag is that party's dialog tag ("" when unknown). It returns
// the body to forward, which is the original when anchoring fails. Where
// the message carrying the SDP came from is not known (PassFrom).
func (ml *MediaLeg) Pass(ctx context.Context, kind int, fromCaller bool, tag string, body []byte) ([]byte, error) {
	return ml.PassFrom(ctx, kind, fromCaller, tag, body, netip.Addr{})
}

// PassFrom is Pass for an SDP whose sender signals from signal (SignalOf
// of the message that carried it; the zero address when that says nothing
// about where the sender is). Until the leg has learnt the party from its
// packets, the relay takes the party's media from that address as well as
// from the one its SDP gives: a phone behind NAT writes its private
// address in its SDP and sends from its router's, as its SIP does.
func (ml *MediaLeg) PassFrom(ctx context.Context, kind int, fromCaller bool, tag string, body []byte, signal netip.Addr) ([]byte, error) {
	if len(body) == 0 {
		return body, nil
	}
	provisional := kind&SDPProvisional != 0
	kind &^= SDPProvisional
	// The leg's lock is let go by a deferred call: a panic in the anchor
	// (a description it cannot take) ends the request that carried it,
	// and must not leave the leg locked for the rest of the call.
	var o MediaOptions
	out, err := func() ([]byte, error) {
		ml.mu.Lock()
		defer ml.mu.Unlock()
		if tag != "" {
			if fromCaller {
				ml.callerTag = tag
			} else if ml.calleeTag == "" {
				ml.calleeTag = tag
			}
		}
		me, other := 1, 2
		if !fromCaller {
			me, other = 2, 1
		}
		offer := kind == SDPOffer || kind == SDPAuto && ml.pending != other
		o = ml.o
		d := media.SDP{Reoffer: ml.reoffer, Key: ml.key, CallID: ml.callID, FromCaller: fromCaller, CallerTag: ml.callerTag, CalleeTag: ml.calleeTag,
			CallerIface: o.CallerIface, CalleeIface: o.CalleeIface, Transcode: o.Transcode, CallerCodecs: o.CallerCodecs, CalleeCodecs: o.CalleeCodecs,
			CallerTakes: o.CallerTakes, CalleeTakes: o.CalleeTakes,
			CallerSRTP: o.CallerSRTP, CalleeSRTP: o.CalleeSRTP, CallerHold: o.CallerHold, CalleeHold: o.CalleeHold,
			EarlyRingback: o.EarlyRingback, Provisional: provisional, Body: body, CallerWebRTC: o.CallerWebRTC, CalleeWebRTC: o.CalleeWebRTC,
			Signal: signal}
		var out []byte
		var err error
		if offer {
			out, err = ml.anchor.Offer(ctx, d)
		} else {
			out, err = ml.anchor.Answer(ctx, d)
		}
		// The next request still uses the previous negotiation if this offer was refused.
		if err == nil {
			if offer {
				ml.pending = me
			} else if ml.reoffer == nil || !provisional {
				ml.pending = 0
			}
		}
		return out, err
	}()
	if err != nil {
		return body, err
	}
	if o.Record {
		_, _ = ml.Record()
	}
	return out, nil
}

// SignalOf is where the party that wrote the SDP of m signals from, for
// PassFrom: the source address of m when m came straight from that party
// (a handset, a SIP account's phone, a carrier). A message this node
// built, or one another function of the core handed over (built here, in
// memory or from one of the network's own nodes: proxy.Engine.FromCore),
// says nothing about where the party is, and gives the zero address.
func (e *Env) SignalOf(m *sip.Message) netip.Addr {
	if m == nil || m.Recv == nil || m.Recv.Loopback || e.Engine == nil || e.Engine.FromCore(m) {
		return netip.Addr{}
	}
	return m.Recv.Src.Addr().Unmap()
}

// TooLargeReason is the reason phrase of the 488 for an offer TooLarge
// refuses.
const TooLargeReason = "Not Acceptable Here (session description too large)"

// TooLarge reports whether the anchor refused an SDP for asking more than
// any call does: more media streams than the relay carries for one call
// (media.ErrTooManyStreams), or a description beyond the parser's limits
// (sdp.ErrLimit). An offer in a request refused so is answered 488 Not
// Acceptable Here (RFC 3261 §21.4.26) rather than passed on unanchored:
// otherwise any party could switch anchoring off for its call by writing
// a longer SDP.
func TooLarge(err error) bool {
	return errors.Is(err, media.ErrTooManyStreams) || errors.Is(err, sdp.ErrLimit)
}

// Unanchored notes an SDP that goes on as its sender wrote it because the
// anchor failed with err (no free relay ports, an anchor that does not
// answer): the call carries on without the relay, as it always has when
// the relay itself fails. It is counted (ims_media_unanchored_total) and
// logged once per call leg; the rest of a leg whose offer could not be
// anchored usually fails the same way.
func (ml *MediaLeg) Unanchored(err error) {
	if ml == nil || err == nil || ml.env == nil || ml.unanchored == nil || ml.unanchored.Swap(true) {
		return
	}
	reason := "error"
	switch {
	case errors.Is(err, media.ErrNoPorts):
		reason = "no_ports"
	case errors.Is(err, sdp.ErrSDP):
		reason = "sdp"
	}
	function, _, _ := strings.Cut(ml.key, "|")
	if m := ml.env.M; m != nil && m.Unanchored != nil {
		m.Unanchored.With(function, reason).Inc()
	}
	if log := ml.env.Log; log != nil {
		log.Warn("media anchoring failed: the call carries on without the relay", "call", ml.key, "reason", reason, "err", err)
	}
}

// Record starts recording the leg's audio (once); it returns the file. A
// call anchored here on several legs is recorded once.
func (ml *MediaLeg) Record() (string, error) {
	if ml.byCall != nil {
		if other, loaded := ml.byCall.LoadOrStore(ml.callID, ml); loaded && other.(*MediaLeg) != ml {
			return other.(*MediaLeg).Record()
		}
	}
	ml.mu.Lock()
	if ml.recording != "" {
		p := ml.recording
		ml.mu.Unlock()
		return p, nil
	}
	ml.mu.Unlock()
	rec, ok := ml.anchor.(interface {
		StartRecording(key string) (string, error)
	})
	if !ok {
		return "", errors.New("this call's media anchor cannot record")
	}
	p, err := rec.StartRecording(ml.key)
	if err != nil {
		return "", err
	}
	ml.mu.Lock()
	ml.recording = p
	ml.mu.Unlock()
	return p, nil
}

// SecureOffer turns an offer passed to a party into an SDES (SRTP) offer,
// for parties the leg speaks SRTP with; other anchors leave it as it is.
func (ml *MediaLeg) SecureOffer(toCaller bool, body []byte) ([]byte, error) {
	if s, ok := ml.anchor.(interface {
		SecureOffer(key string, toCaller bool, body []byte) ([]byte, error)
	}); ok && len(body) > 0 {
		return s.SecureOffer(ml.key, toCaller, body)
	}
	return body, nil
}

// Answered tells the anchor the call was answered (ringback for silent
// early media stops).
func (ml *MediaLeg) Answered() {
	if a, ok := ml.anchor.(interface{ Answered(key string) }); ok {
		a.Answered(ml.key)
	}
}

// FromCaller tells whether a message of a call leg's dialog was sent by
// the caller: a request carrying the caller's From tag, or a response to
// a request the callee sent.
func FromCaller(m *sip.Message, callerTag string) bool {
	if m.IsRequest() {
		return m.FromTag() == callerTag
	}
	return m.FromTag() != callerTag
}

// SenderTag is the dialog tag of a message's sender (From for requests,
// To for responses).
func SenderTag(m *sip.Message) string {
	if m.IsRequest() {
		return m.FromTag()
	}
	return m.ToTag()
}

// HasSDP reports whether a message carries a session description.
func HasSDP(m *sip.Message) bool {
	if len(m.Body) == 0 {
		return false
	}
	ct := strings.ToLower(m.ContentType())
	if strings.Contains(ct, "application/sdp") {
		return true
	}
	// Beside the XML of a supplementary service (multipart/mixed).
	return strings.HasPrefix(ct, "multipart/") && len(m.SDP()) > 0
}

// ---------------------------------------------------------------- SIP accounts

// Accounts is the directory of SIP accounts (desk phones and softphones
// registering with a password) this node serves, keyed by their number in
// E.164 without '+'.
type Accounts interface {
	Has(number string) bool
	// PSTN reports whether the account may call off-net numbers.
	PSTN(number string) bool
	Registered(number string) bool
	// URI is where terminating requests for the accounts are sent.
	URI() string
}

// SetAccounts installs the accounts directory.
func (e *Env) SetAccounts(a Accounts) { e.accounts.Store(&a) }

// Accounts returns the accounts directory, or nil.
func (e *Env) Accounts() Accounts {
	if p := e.accounts.Load(); p != nil {
		return *p
	}
	return nil
}

// AccountNumber is the account a number belongs to, or "".
func (e *Env) AccountNumber(number string) string {
	number = strings.TrimPrefix(number, "+")
	if a := e.Accounts(); a != nil && number != "" && a.Has(number) {
		return number
	}
	return ""
}

// SetSecret makes account identities verifiable across a cluster: every
// node signs with a key derived from the cluster's shared secret.
func (e *Env) SetSecret(b []byte) {
	k := sha256.Sum256(append([]byte("hyperion-account-signature|"), b...))
	e.secret.Store(&k)
}

// AccountURI is where to send a call for an account: the node holding its
// phones when a cluster says so, otherwise this node's accounts function.
func (e *Env) AccountURI(number string) string {
	if f := e.AccountRoute.Load(); f != nil {
		if u := (*f)(number); u != "" {
			return u
		}
	}
	if a := e.Accounts(); a != nil {
		return a.URI()
	}
	return ""
}

// HdrAccount carries an account identity between this node's functions,
// signed so nothing outside the process can assert it.
const HdrAccount = "X-Hyperion-Account"

// SignAccount returns the header value asserting number for a request.
func (e *Env) SignAccount(number, callID string) string {
	k := e.secret.Load()
	m := hmac.New(sha256.New, k[:])
	m.Write([]byte(number + "|" + callID))
	return number + ";sig=" + hex.EncodeToString(m.Sum(nil)[:16])
}

// VerifyAccount checks a request's account assertion and returns the
// number ("" when absent or forged).
func (e *Env) VerifyAccount(m *sip.Message) string {
	v := m.Get(HdrAccount)
	number, params, ok := strings.Cut(v, ";")
	if !ok {
		return ""
	}
	sig, _ := sip.ParamValue(";"+params, "sig")
	want := e.SignAccount(number, m.CallID())
	if hmac.Equal([]byte(number+";sig="+sig), []byte(want)) {
		return number
	}
	return ""
}
