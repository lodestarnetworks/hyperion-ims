package tas

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Call completion (TS 24.642): completion of communications to busy
// subscriber (CCBS) and on no reply (CCNR) between subscribers of this
// network, provided by the network so that every phone can use it.
//
// A caller who finds a subscriber busy, or unanswered, accepts the offer:
// an announcement answering the failed call, the voicemail greeting, or
// *37# afterwards. The TAS then watches the subscriber: for CCBS until
// their calls have ended, for CCNR until they have used the phone and are
// free again. It rings the caller, showing the subscriber's number, and
// when the caller answers it calls the subscriber on their behalf and
// connects the two.
//
// A request lasts busy_duration (CCBS) or no_reply_duration (CCNR). While
// the caller is busy it waits (suspended); a recall the caller does not
// answer cancels it; a subscriber found busy again keeps it queued
// (service retention). The recall and the call carry Call-Info with
// purpose=call-completion and the m parameter (RFC 6910).
//
// In a cluster, requests and every node's calls are shared: the node that
// took a request acts on it, or the next TAS node if that one fails.

// CCRequest is one call completion request.
type CCRequest struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"` // busy (CCBS) or no-reply (CCNR)
	Caller    string    `json:"caller"`
	CallerURI string    `json:"caller_uri"`
	Callee    string    `json:"callee"`
	CalleeURI string    `json:"callee_uri"`
	Created   time.Time `json:"created"`
	Expires   time.Time `json:"expires"`
	// State is queued, suspended (the caller is busy) or recalling.
	State string `json:"state"`
	// Used (CCNR): the subscriber has been in a call since the request.
	Used bool `json:"used,omitempty"`
	// NotBefore holds the recall while the caller is still on the call
	// that made the request, and for a while after a recall that could
	// not start or found the line busy again.
	NotBefore time.Time `json:"not_before,omitempty"`
	Recalls   int       `json:"recalls,omitempty"`
	Node      string    `json:"node,omitempty"` // the node that took it
}

type ccTable struct {
	mu        sync.Mutex
	path      string
	reqs      map[string]*CCRequest
	last      map[string]ccLast // caller -> last unsuccessful on-net call
	recalling map[string]bool   // requests this node is recalling
	wake      chan struct{}
}

type ccLast struct {
	callee, kind string
	at           time.Time
}

// ccHold is how long a new request waits for the call that made it to
// end, at most.
const ccHold = 30 * time.Second

// ccRetry is how long a request whose recall could not start, for want of
// a media endpoint (none configured, or every port in use), waits before
// it is tried again.
const ccRetry = 30 * time.Second

func (t *TAS) ccInit() {
	c := &t.cc
	c.path = filepath.Join(t.dir, "call-completion.json")
	c.reqs = map[string]*CCRequest{}
	c.last = map[string]ccLast{}
	c.recalling = map[string]bool{}
	c.wake = make(chan struct{}, 1)
	if b, err := os.ReadFile(c.path); err == nil {
		var list []CCRequest
		if json.Unmarshal(b, &list) == nil {
			for i := range list {
				r := list[i]
				if r.State == "recalling" {
					r.State = "queued" // a restart ended the recall
				}
				c.reqs[r.ID] = &r
			}
		}
	}
}

func (c *ccTable) saveLocked() {
	list := make([]CCRequest, 0, len(c.reqs))
	for _, r := range c.reqs {
		list = append(list, *r)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Created.Before(list[j].Created) })
	b, _ := json.MarshalIndent(list, "", "  ")
	tmp := c.path + ".tmp"
	if os.WriteFile(tmp, b, 0o640) == nil {
		_ = os.Rename(tmp, c.path)
	}
}

func (t *TAS) ccWake() {
	select {
	case t.cc.wake <- struct{}{}:
	default:
	}
}

func (t *TAS) ccEnabled() bool { return t.Cfg().TAS.CallCompletion.Enabled }

// ccMine reports whether this node acts on a request.
func (t *TAS) ccMine(r *CCRequest) bool {
	if f := t.CCOwner; f != nil {
		return f(r.ID, r.Node)
	}
	return true
}

// ccPut stores a request changed here and shares it.
func (t *TAS) ccPut(r CCRequest) {
	t.cc.mu.Lock()
	cp := r
	t.cc.reqs[r.ID] = &cp
	t.cc.saveLocked()
	t.cc.mu.Unlock()
	if f := t.OnCC; f != nil {
		f(r.ID, &r)
	}
	t.ccWake()
}

// ccRemove ends a request (why completes "Call completion to ... ").
func (t *TAS) ccRemove(id, why string) {
	t.cc.mu.Lock()
	r, ok := t.cc.reqs[id]
	if ok {
		delete(t.cc.reqs, id)
		t.cc.saveLocked()
	}
	t.cc.mu.Unlock()
	if !ok {
		return
	}
	if f := t.OnCC; f != nil {
		f(id, nil)
	}
	t.Emit("tas.cc", "tas", r.Caller, fmt.Sprintf("Call completion (%s) to %s %s", ccName(r.Kind), t.callerNumber(r.CalleeURI), why),
		map[string]any{"id": id, "callee": r.Callee})
}

// ApplyCC installs a request changed on another node (nil: ended).
func (t *TAS) ApplyCC(id string, r *CCRequest) {
	t.cc.mu.Lock()
	if r == nil {
		delete(t.cc.reqs, id)
	} else {
		cp := *r
		t.cc.reqs[id] = &cp
	}
	t.cc.saveLocked()
	t.cc.mu.Unlock()
	t.ccWake()
}

// CCRequest returns one request.
func (t *TAS) CCRequest(id string) (CCRequest, bool) {
	t.cc.mu.Lock()
	defer t.cc.mu.Unlock()
	if r, ok := t.cc.reqs[id]; ok {
		return *r, true
	}
	return CCRequest{}, false
}

// CCRequests lists the requests a subscriber made or is watched for ("":
// all), oldest first.
func (t *TAS) CCRequests(key string) []CCRequest {
	t.cc.mu.Lock()
	out := []CCRequest{}
	for _, r := range t.cc.reqs {
		if key == "" || r.Caller == key || r.Callee == key {
			out = append(out, *r)
		}
	}
	t.cc.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// CCCancel cancels a request.
func (t *TAS) CCCancel(id, by string) bool {
	if _, ok := t.CCRequest(id); !ok {
		return false
	}
	t.ccRemove(id, "cancelled by "+by)
	return true
}

func ccName(kind string) string {
	if kind == "no-reply" {
		return "CCNR"
	}
	return "CCBS"
}

// ccM is RFC 6910's m parameter.
func ccM(kind string) string {
	if kind == "no-reply" {
		return "NR"
	}
	return "BS"
}

// ccActivate queues a request for caller (key and URI) to reach callee (a
// subscriber key) and returns what the caller is told.
func (t *TAS) ccActivate(caller, callerURI, callee, kind string) (CCRequest, string) {
	cfg := t.Cfg().TAS.CallCompletion
	if !cfg.Enabled {
		return CCRequest{}, "Call back when free is not available."
	}
	if callee == caller || callee == "" {
		return CCRequest{}, "There is no call to complete."
	}
	now := time.Now()
	dur := cfg.BusyDuration.Duration
	if kind == "no-reply" {
		dur = cfg.NoReplyDuration.Duration
	}
	t.cc.mu.Lock()
	nCaller, nCallee := 0, 0
	var dup *CCRequest
	for _, r := range t.cc.reqs {
		if r.Caller == caller {
			nCaller++
			if r.Callee == callee {
				dup = r
			}
		}
		if r.Callee == callee {
			nCallee++
		}
	}
	var r CCRequest
	switch {
	case dup != nil:
		r = *dup
		r.Kind, r.Expires, r.Used = kind, now.Add(dur), false
		if r.State != "recalling" {
			r.State = "queued"
		}
		r.NotBefore = now.Add(ccHold)
	case nCaller >= cfg.MaxPerCaller:
		t.cc.mu.Unlock()
		return CCRequest{}, "You already have as many call back requests as allowed. To cancel them, dial star hash three seven hash."
	case nCallee >= cfg.MaxPerCallee:
		t.cc.mu.Unlock()
		return CCRequest{}, "Too many callers are already waiting for this number. Please try again later."
	default:
		r = CCRequest{ID: "cc" + sip.NewTag(), Kind: kind, Caller: caller, CallerURI: callerURI, Callee: callee,
			CalleeURI: t.targetURI(callee), Created: now, Expires: now.Add(dur), State: "queued", NotBefore: now.Add(ccHold),
			Node: t.Cfg().Node.Name}
	}
	t.cc.mu.Unlock()
	t.ccPut(r)
	t.Emit("tas.cc", "tas", caller, fmt.Sprintf("Call completion (%s) to %s requested", ccName(kind), t.callerNumber(r.CalleeURI)),
		map[string]any{"id": r.ID, "callee": callee})
	if kind == "no-reply" {
		return r, "You will be called back after the person you called next uses their phone. Goodbye."
	}
	return r, "You will be called back when the line is free. Goodbye."
}

// ccRelease lets a caller's new requests recall once the call that made
// them has ended.
func (t *TAS) ccRelease(caller string) {
	now := time.Now()
	var changed []CCRequest
	t.cc.mu.Lock()
	for _, r := range t.cc.reqs {
		if r.Caller == caller && r.NotBefore.After(now.Add(2*time.Second)) {
			r.NotBefore = now.Add(2 * time.Second)
			changed = append(changed, *r)
		}
	}
	t.cc.mu.Unlock()
	for _, r := range changed {
		t.ccPut(r)
	}
}

// ccNote remembers a caller's unsuccessful call to an on-net subscriber,
// for *37#.
func (t *TAS) ccNote(caller, callee, kind string) {
	t.cc.mu.Lock()
	t.cc.last[caller] = ccLast{callee: callee, kind: kind, at: time.Now()}
	t.cc.mu.Unlock()
}

// ccForget drops the remembered call once the subscriber answers.
func (t *TAS) ccForget(caller, callee string) {
	t.cc.mu.Lock()
	if l, ok := t.cc.last[caller]; ok && l.callee == callee {
		delete(t.cc.last, caller)
	}
	t.cc.mu.Unlock()
}

// ccMark reads our Call-Info on a recall or a call completion call: the
// request id and RFC 6910's m.
func ccMark(m *sip.Message) (id, mode string) {
	for _, v := range m.Values(sip.HdrCallInfo) {
		a, err := sip.ParseAddr(v)
		if err != nil {
			continue
		}
		if p, _ := a.Param("purpose"); !strings.EqualFold(p, "call-completion") {
			continue
		}
		mode, _ = a.Param("m")
		id, _ = a.URI.Param("ccid")
		return id, mode
	}
	return "", ""
}

func (t *TAS) ccCallInfo(r CCRequest) sip.Header {
	host := "localhost"
	if u, err := sip.ParseURI(t.Cfg().TAS.Name); err == nil {
		host = u.Host
	}
	return sip.Header{Name: sip.HdrCallInfo, Value: "<sip:cc@" + host + ";ccid=" + r.ID + ">;purpose=call-completion;m=" + ccM(r.Kind)}
}

// ccRecallFor reports whether an incoming call is our recall to the served
// user (it skips their forwarding and call waiting).
func (t *TAS) ccRecallFor(m *sip.Message, key string) bool {
	id, _ := ccMark(m)
	if id == "" {
		return false
	}
	r, ok := t.CCRequest(id)
	return ok && r.Caller == key && r.State == "recalling"
}

// ccCallTo reports whether an incoming call is a call completion call to
// the served user.
func (t *TAS) ccCallTo(m *sip.Message, key string) bool {
	id, _ := ccMark(m)
	if id == "" {
		return false
	}
	r, ok := t.CCRequest(id)
	return ok && r.Callee == key
}

// ccWatch offers call completion if the served user's call to an on-net
// subscriber fails busy or unanswered.
func (t *TAS) ccWatch(r *proxy.Request, s served, callee string) {
	if callee == s.key || withheld(r.In) {
		return
	}
	// A caller who gives up while the subscriber rings can still use
	// *37# afterwards.
	prevReply := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		switch code := resp.StatusCode; {
		case code == 180 && t.busy.active(callee) == 0:
			t.ccNote(s.key, callee, "no-reply")
		case code/100 == 2:
			t.ccForget(s.key, callee)
		}
		if prevReply != nil {
			return prevReply(b, resp)
		}
		return true
	}
	prev := r.OnFailure
	r.OnFailure = func(best *sip.Message) bool {
		if prev != nil && prev(best) {
			return true
		}
		if best == nil || r.Cancelled() || !t.ccEnabled() {
			return false
		}
		code := best.StatusCode
		busy := t.busy.active(callee) > 0
		kind := ""
		switch {
		case busy && (code == 486 || code == 600 || code == 408 || code == 480):
			kind = "busy"
		case !busy && (code == 408 || code == 487):
			// No answer: the no-reply timer ended the ringing (A did not
			// cancel).
			kind = "no-reply"
		}
		if kind == "" {
			return false
		}
		t.ccNote(s.key, callee, kind)
		if !config.On(t.Cfg().TAS.CallCompletion.Offer) {
			return false
		}
		return t.ccOffer(r, s, kind, callee)
	}
}

// ccOffer answers the failed call with the offer.
func (t *TAS) ccOffer(r *proxy.Request, s served, kind, callee string) bool {
	digit := t.Cfg().TAS.CallCompletion.Digit
	return t.startApp(r, s, "call completion offer", func(c *Call) {
		id, text := "cc-offer-busy", "The number you called is busy. To be called back when it is free, press "+spokenKey(digit)+". Otherwise, please hang up."
		if kind == "no-reply" {
			id, text = "cc-offer-no-reply", "The number you called is not answering. To be called back after they next use their phone, press "+spokenKey(digit)+". Otherwise, please hang up."
		}
		d, _ := c.PlayDigit(c.Speech(id, text))
		if d == 0 && c.Alive() {
			d = c.WaitDigit(8 * time.Second)
		}
		if d == 0 || string(d) != digit {
			return
		}
		_, msg := t.ccActivate(s.key, s.uri, callee, kind)
		_ = c.Say(msg)
		c.Hangup()
		t.ccRelease(s.key)
	})
}

// ccVoicemailOffer offers call completion in the voicemail greeting of a
// subscriber who is busy or did not answer; it reports whether the caller
// took it (and the call is over).
func (t *TAS) ccVoicemailOffer(c *Call, box, reason string) bool {
	cfg := t.Cfg().TAS.CallCompletion
	if !cfg.Enabled || !config.On(cfg.Voicemail) || c.Withheld || c.Caller == "" {
		return false
	}
	kind := ""
	switch {
	case reason == "busy" && t.busy.active(box) > 0:
		kind = "busy"
	case reason == "no-answer":
		kind = "no-reply"
	default:
		return false
	}
	caller := t.Key(c.Caller)
	if caller == box {
		return false
	}
	if _, class := t.destination(strings.TrimPrefix(c.Caller, "+")); !class.Local() {
		return false
	}
	d, _ := c.PlayDigit(c.Speech("cc-voicemail", "To be called back when this line is free, press "+spokenKey(cfg.Digit)+" now. Otherwise, leave your message after the tone."))
	if d == 0 && c.Alive() {
		d = c.WaitDigit(2 * time.Second)
	}
	if d == 0 || string(d) != cfg.Digit {
		return false
	}
	_, msg := t.ccActivate(caller, t.targetURI(c.Caller), box, kind)
	_ = c.Say(msg)
	c.Hangup()
	t.ccRelease(caller)
	return true
}

// ccMMI handles *37# (call back the last busy or unanswered number),
// #37# (cancel every request) and *#37# (list them).
func (t *TAS) ccMMI(s served, proc string) string {
	if !t.ccEnabled() {
		return "Call back when free is not available."
	}
	mine := func() []CCRequest {
		var out []CCRequest
		for _, r := range t.CCRequests(s.key) {
			if r.Caller == s.key {
				out = append(out, r)
			}
		}
		return out
	}
	switch proc {
	case "*", "**":
		t.cc.mu.Lock()
		last, ok := t.cc.last[s.key]
		t.cc.mu.Unlock()
		if !ok || time.Since(last.at) > 15*time.Minute {
			return "There is no recent busy or unanswered call to complete."
		}
		_, msg := t.ccActivate(s.key, s.uri, last.callee, last.kind)
		return msg
	case "#", "##":
		reqs := mine()
		for _, r := range reqs {
			t.ccRemove(r.ID, "cancelled by the caller")
		}
		if len(reqs) == 0 {
			return "You have no call back requests."
		}
		return "Your call back requests are cancelled."
	case "*#":
		reqs := mine()
		if len(reqs) == 0 {
			return "You have no call back requests."
		}
		var nums []string
		for _, r := range reqs {
			nums = append(nums, speakTarget(t.callerNumber(r.CalleeURI)))
		}
		if len(reqs) == 1 {
			return "You have one call back request, for " + nums[0] + "."
		}
		return "You have " + strconv.Itoa(len(reqs)) + " call back requests, for " + strings.Join(nums, ", ") + "."
	}
	return "This code is not recognised."
}

// ccBusyChanged is told when a subscriber's call starts or ends on any
// node.
func (t *TAS) ccBusyChanged(key string, started bool) {
	if !t.ccEnabled() {
		return
	}
	if started {
		var changed []CCRequest
		t.cc.mu.Lock()
		for _, r := range t.cc.reqs {
			if r.Callee == key && r.Kind == "no-reply" && !r.Used && t.ccMine(r) {
				r.Used = true
				changed = append(changed, *r)
			}
		}
		t.cc.mu.Unlock()
		if len(changed) > 0 {
			// Not inline: this can run inside the cluster's replication.
			safe.Go(t.Log, "tas call completion update", func() {
				for _, r := range changed {
					t.ccPut(r)
				}
			})
		}
	}
	t.ccWake()
}

// ccLoop watches the requests this node acts on. A pass that fails ends
// there, logged and counted, and the next tick or wake runs another.
func (t *TAS) ccLoop() {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-t.stop:
			return
		case <-tick.C:
		case <-t.cc.wake:
		}
		safe.Run(t.Log, "tas call completion check", t.ccCheck)
	}
}

// ccCheck goes through the requests this node acts on. One whose check or
// update fails (in its owner's answer or its replication, say) is left
// for the next pass, logged and counted: the others are still checked,
// and the table's lock is released all the same.
func (t *TAS) ccCheck() {
	enabled := t.ccEnabled()
	now := time.Now()
	var expired []string
	var changed, recall []CCRequest
	func() {
		t.cc.mu.Lock()
		defer t.cc.mu.Unlock()
		list := make([]*CCRequest, 0, len(t.cc.reqs))
		for _, r := range t.cc.reqs {
			list = append(list, r)
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Created.Before(list[j].Created) })
		busyCallee := map[string]bool{}
		for id := range t.cc.recalling {
			if r, ok := t.cc.reqs[id]; ok {
				busyCallee[r.Callee] = true
			}
		}
		for _, r := range list {
			safe.Run(t.Log, "tas call completion request", func() {
				if t.cc.recalling[r.ID] || !t.ccMine(r) {
					return
				}
				if now.After(r.Expires) || !enabled {
					expired = append(expired, r.ID)
					return
				}
				if r.State == "recalling" {
					// The node recalling it failed.
					r.State = "queued"
					changed = append(changed, *r)
				}
				if busyCallee[r.Callee] || now.Before(r.NotBefore) || t.busy.active(r.Callee) > 0 || (r.Kind == "no-reply" && !r.Used) {
					return
				}
				if t.busy.active(r.Caller) > 0 {
					if r.State != "suspended" {
						r.State = "suspended"
						changed = append(changed, *r)
					}
					return
				}
				busyCallee[r.Callee] = true
				t.cc.recalling[r.ID] = true
				recall = append(recall, *r)
			})
		}
	}()
	for _, id := range expired {
		safe.Run(t.Log, "tas call completion request", func() {
			if enabled {
				t.ccRemove(id, "expired")
			} else {
				t.ccRemove(id, "ended: the service is off")
			}
		})
	}
	for _, r := range changed {
		safe.Run(t.Log, "tas call completion request", func() { t.ccPut(r) })
	}
	for _, r := range recall {
		safe.Go(t.Log, "tas call completion recall", func() { t.ccRecall(r) })
	}
}

// ccRecall rings the caller and, once they answer, calls the subscriber
// for them. When it ends, the next pass runs at once (ccWake): another
// request for the subscriber may go on. A recall that cannot start, for
// want of a media endpoint, is tried again ccRetry later instead: at
// once, the loop would spin while none is free. A recall that fails (a
// panic in it, logged and counted) releases its media endpoint and its
// call to the caller (releaseLeg) and ends the request, which would fail
// the same way again, with no pass at once either.
func (t *TAS) ccRecall(r CCRequest) {
	wake := true
	defer func() {
		t.cc.mu.Lock()
		delete(t.cc.recalling, r.ID)
		t.cc.mu.Unlock()
		if wake {
			t.ccWake()
		}
	}()
	var (
		ep       *mrf.Endpoint
		leg      *dialog
		answered bool
	)
	defer safe.Handle(t.Log, "tas call completion recall", func(any) {
		wake = false
		t.releaseLeg("tas call completion recall", leg, answered, ep)
		safe.Run(t.Log, "tas call completion recall", func() { t.ccRemove(r.ID, "failed: the recall stopped on an error") })
	})
	cfg := t.Cfg().TAS.CallCompletion
	if srv := t.Media(); srv != nil {
		ep, _ = srv.NewEndpoint() // nil when every port is in use
	}
	if ep == nil {
		wake = false
		r.NotBefore = time.Now().Add(ccRetry)
		t.ccPut(r)
		return
	}
	r.State, r.Recalls = "recalling", r.Recalls+1
	t.ccPut(r)
	callee := t.callerNumber(r.CalleeURI)
	t.Emit("tas.cc", "tas", r.Caller, fmt.Sprintf("Call completion (%s): %s is free, calling %s back", ccName(r.Kind), callee, t.callerNumber(r.CallerURI)),
		map[string]any{"id": r.ID})
	leg = t.newDialog("leg")
	leg.ep = ep
	leg.term = true
	ctx, cancel := context.WithTimeout(context.Background(), cfg.RecallTimeout.Duration)
	code, err := t.invite(ctx, leg, `"Call back" <`+r.CalleeURI+`>`, t.targetURI(r.Caller), r.CalleeURI, ep.Offer(), nil, t.ccCallInfo(r))
	cancel()
	if code/100 != 2 {
		leg.end("tas")
		t.Log.Debug("call completion recall failed", "id", r.ID, "code", code, "err", err)
		if code == 486 || code == 600 {
			r.State = "suspended"
			t.ccPut(r)
			return
		}
		t.ccRemove(r.ID, "cancelled: the recall was not answered ("+strconv.Itoa(code)+")")
		return
	}
	answered = true
	if err := ep.Accept(leg.answer); err != nil {
		leg.hangup(`SIP;cause=488;text="Not Acceptable Here"`)
		t.ccRemove(r.ID, "failed: no codec in common with the caller")
		return
	}
	c := &Call{t: t, d: leg, ep: ep, Served: served{uri: r.CallerURI, key: r.Caller, orig: true, reg: true}, Caller: callee, App: "call completion"}
	c.Ctx, c.cancel = context.WithCancel(context.Background())
	c.key = calls.Key("tas", leg.callID, leg.id)
	t.Calls.Start(&calls.Call{Key: c.key, CallID: leg.callID, Function: "tas", Leg: "app", Caller: callee, Callee: appCallee("call completion", r.Caller)})
	t.Calls.Answer(c.key, "")
	leg.whenEnded(func(by string) {
		c.cancel()
		who := "network"
		if by == "remote" {
			who = "caller"
		}
		t.Calls.End(c.key, 200, "", who)
	})
	defer c.Hangup()
	select {
	case <-time.After(300 * time.Millisecond):
	case <-c.Ctx.Done():
	}
	_ = c.Play(c.Speech("cc-recall", "This is your call back to "+speakTarget(callee)+". Connecting you now."))
	if !c.Alive() {
		t.ccRemove(r.ID, "cancelled: the caller hung up on the recall")
		return
	}
	retain := func() {
		if c.Alive() {
			_ = c.Say("The line is busy again. You will be called back when it is free.")
		}
		r.State, r.Used, r.NotBefore = "queued", false, time.Now().Add(5*time.Second)
		t.ccPut(r)
	}
	if t.busy.active(r.Callee) > 0 {
		retain()
		return
	}
	outcome, _ := c.dial(r.CalleeURI, "", 60*time.Second, []sip.Header{t.ccCallInfo(r)}, func() { t.ccRemove(r.ID, "completed") })
	switch outcome {
	case "answered":
	case "busy":
		retain()
	default:
		t.ccRemove(r.ID, "ended: the call was "+outcome)
	}
}

// spokenKey names a key for prompts.
func spokenKey(k string) string {
	switch k {
	case "*":
		return "star"
	case "#":
		return "hash"
	}
	return k
}

var _ = mrf.ErrNoCodec
