package tas

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Programmable call control: a service number can hand its calls to a web
// application. The TAS POSTs a JSON event and the application answers with
// a list of actions, in the style of TwiML and jambonz:
//
//	{"actions": [
//	  {"say": "Welcome to Lodestar. Press 1 for your balance."},
//	  {"gather": {"max_digits": 1, "timeout": 5, "action": "/menu"}}
//	]}
//
// Actions: answer, ringing, reject, forward (before answering); say, play,
// pause, gather, record, dial, voicemail, set, redirect and hangup.
// gather, record and dial POST their result to "action" (relative to the
// application's URL, same host only) and continue with the actions that
// come back.

// HookEvent is what the TAS POSTs to a call-control application.
type HookEvent struct {
	Event            string         `json:"event"` // call, gather, record, dial, hangup
	CallID           string         `json:"call_id"`
	From             string         `json:"from,omitempty"`
	To               string         `json:"to"`
	ServedUser       string         `json:"served_user"`
	Direction        string         `json:"direction"` // originating or terminating
	Withheld         bool           `json:"withheld,omitempty"`
	Codec            string         `json:"codec,omitempty"`
	Digits           *string        `json:"digits,omitempty"`
	Recording        string         `json:"recording,omitempty"` // file on the TAS host
	RecordingSeconds float64        `json:"recording_seconds,omitempty"`
	DialStatus       string         `json:"dial_status,omitempty"`
	DialSeconds      float64        `json:"dial_seconds,omitempty"`
	Vars             map[string]any `json:"vars,omitempty"`
}

// Action is one step: a single verb and its argument.
type Action map[string]json.RawMessage

func (a Action) verb() (string, json.RawMessage) {
	for k, v := range a {
		return strings.ToLower(k), v
	}
	return "", nil
}

type hookFlow struct {
	t     *TAS
	base  *url.URL
	ev    HookEvent
	call  *Call
	steps int
}

// post sends an event and returns the actions the application answers.
func (f *hookFlow) post(ctx context.Context, ref string, ev HookEvent) ([]Action, error) {
	u, err := f.resolve(ref)
	if err != nil {
		return nil, err
	}
	timeout := f.t.Cfg().TAS.WebhookTimeout.Duration
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	b, _ := json.Marshal(ev)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Hyperion-TAS")
	resp, err := f.t.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("application answered %s", resp.Status)
	}
	return parseActions(body)
}

func parseActions(body []byte) ([]Action, error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return nil, nil
	}
	var list []Action
	if body[0] == '[' {
		err := json.Unmarshal(body, &list)
		return list, err
	}
	var wrapped struct {
		Actions []Action `json:"actions"`
	}
	err := json.Unmarshal(body, &wrapped)
	return wrapped.Actions, err
}

// resolve keeps follow-up requests on the application's own host.
func (f *hookFlow) resolve(ref string) (*url.URL, error) {
	if ref == "" {
		return f.base, nil
	}
	u, err := f.base.Parse(ref)
	if err != nil {
		return nil, err
	}
	if u.Scheme != f.base.Scheme || u.Host != f.base.Host {
		return nil, fmt.Errorf("action URL %s is not on the application's host", ref)
	}
	return u, nil
}

func (f *hookFlow) event(name string) HookEvent {
	ev := f.ev
	ev.Event = name
	if f.call != nil {
		ev.Codec = f.call.ep.Codec()
	}
	return ev
}

// webhookCall starts a call-control application: its first answer decides
// whether the call is rejected or forwarded without answering, or
// answered and run.
func (t *TAS) webhookCall(r *proxy.Request, s served, n config.ServiceNumber, dialled string) {
	base, err := url.Parse(n.URL)
	if err != nil {
		r.Reply(500, "Server Internal Error (application URL)", nil)
		return
	}
	caller := callerURI(r.In)
	hidden := withheld(r.In)
	f := &hookFlow{t: t, base: base, ev: HookEvent{CallID: r.In.CallID(), To: dialled, ServedUser: s.uri, Withheld: hidden,
		Direction: map[bool]string{true: "originating", false: "terminating"}[s.orig], Vars: map[string]any{}}}
	if !hidden {
		f.ev.From = t.callerNumber(caller)
	}
	actions, err := f.post(r.Ctx, "", f.event("call"))
	if err != nil {
		t.Log.Warn("call-control application failed", "url", n.URL, "err", err)
		t.Emit("tas.webhook", "tas", s.key, "Application "+n.URL+" failed: "+err.Error(), nil)
		r.Reply(503, "Service Unavailable (application)", nil)
		return
	}
	for len(actions) > 0 && f.steps < 50 {
		f.steps++
		verb, arg := actions[0].verb()
		switch verb {
		case "ringing":
			r.Send(r.Response(180, "Ringing"))
		case "reject", "hangup":
			code, reason := 603, ""
			var obj struct {
				Code   int    `json:"code"`
				Reason string `json:"reason"`
			}
			if json.Unmarshal(arg, &code) != nil && json.Unmarshal(arg, &obj) == nil && obj.Code != 0 {
				code, reason = obj.Code, obj.Reason
			}
			if code < 400 || code > 699 {
				code = 603
			}
			r.Reply(code, reason, nil)
			return
		case "forward":
			target := stringArg(arg, "to")
			if target == "" || !t.divert(r, s, target, 302) {
				r.Reply(480, "Temporarily Unavailable", nil)
			}
			return
		case "set":
			mergeVars(f.ev.Vars, arg)
		case "redirect":
			next, err := f.post(r.Ctx, stringArg(arg, "url"), f.event("redirect"))
			if err != nil {
				r.Reply(503, "Service Unavailable (application)", nil)
				return
			}
			actions = next
			continue
		default:
			// Anything else needs the call answered.
			rest := actions
			if verb == "answer" {
				rest = actions[1:]
			}
			t.startApp(r, s, "webhook "+n.Number, func(c *Call) {
				f.call = c
				f.run(rest)
			})
			return
		}
		actions = actions[1:]
	}
	r.Reply(480, "Temporarily Unavailable (no action)", nil)
}

func stringArg(arg json.RawMessage, field string) string {
	var s string
	if json.Unmarshal(arg, &s) == nil {
		return s
	}
	var obj map[string]any
	if json.Unmarshal(arg, &obj) == nil {
		if v, ok := obj[field].(string); ok {
			return v
		}
	}
	return ""
}

func mergeVars(vars map[string]any, arg json.RawMessage) {
	var obj map[string]any
	if json.Unmarshal(arg, &obj) == nil {
		for k, v := range obj {
			vars[k] = v
		}
	}
}

func numberArg(v any, def float64) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case string:
		if f, err := strconv.ParseFloat(x, 64); err == nil {
			return f
		}
	}
	return def
}

// run carries out actions on the answered call.
func (f *hookFlow) run(actions []Action) {
	c := f.call
	defer func() {
		ev := f.event("hangup")
		safe.Go(f.t.Log, "tas webhook hang-up event", func() { _, _ = f.post(context.Background(), "", ev) })
	}()
	for len(actions) > 0 && c.Alive() && f.steps < 500 {
		f.steps++
		verb, arg := actions[0].verb()
		actions = actions[1:]
		var obj map[string]any
		_ = json.Unmarshal(arg, &obj)
		next := func(ref string, ev HookEvent) bool {
			if ref == "" {
				return true
			}
			got, err := f.post(c.Ctx, ref, ev)
			if err != nil {
				f.t.Log.Warn("call-control application failed", "err", err)
				_ = c.Say("Sorry, this service is not available. Goodbye.")
				return false
			}
			actions = got
			return true
		}
		switch verb {
		case "answer", "ringing":
		case "say":
			_ = c.Say(stringArg(arg, "text"))
		case "play":
			_ = c.Play(f.source(arg))
		case "pause":
			var secs float64 = 1
			if json.Unmarshal(arg, &secs) != nil {
				secs = numberArg(obj["seconds"], 1)
			}
			_ = c.Pause(time.Duration(secs * float64(time.Second)))
		case "gather":
			max := int(numberArg(obj["max_digits"], 1))
			timeout := time.Duration(numberArg(obj["timeout"], 5) * float64(time.Second))
			finish, _ := obj["finish_on"].(string)
			if _, ok := obj["finish_on"]; !ok {
				finish = "#"
			}
			var prompt mrf.Source
			if p, ok := obj["prompt"]; ok {
				raw, _ := json.Marshal(p)
				prompt = f.prompt(raw)
			}
			digits := c.Gather(prompt, max, timeout, finish)
			ev := f.event("gather")
			ev.Digits = &digits
			f.ev.Vars["digits"] = digits
			ref, _ := obj["action"].(string)
			if !next(ref, ev) {
				return
			}
		case "record":
			max := time.Duration(numberArg(obj["max_seconds"], 60) * float64(time.Second))
			finish, _ := obj["finish_on"].(string)
			if finish == "" {
				finish = "#"
			}
			beep := true
			if b, ok := obj["beep"].(bool); ok {
				beep = b
			}
			a := c.Record(max, finish, beep)
			ev := f.event("record")
			if len(a.PCM) > 0 {
				dir := filepath.Join(f.t.dir, "recordings")
				_ = os.MkdirAll(dir, 0o750)
				path := filepath.Join(dir, time.Now().UTC().Format("20060102T150405")+"-"+sip.NewTag()[:6]+".wav")
				if err := a.SaveWAV(path); err == nil {
					ev.Recording, ev.RecordingSeconds = path, a.Duration().Seconds()
				}
			}
			ref, _ := obj["action"].(string)
			if !next(ref, ev) {
				return
			}
		case "dial":
			target := stringArg(arg, "to")
			callerID, _ := obj["caller_id"].(string)
			timeout := time.Duration(numberArg(obj["timeout"], 30) * float64(time.Second))
			// music: what the caller hears while the call rings, looped
			// (a prompt, a WAV on the application's host or a tone).
			var music mrf.Source
			if m, ok := obj["music"]; ok {
				spec, _ := json.Marshal(m)
				if str, isStr := m.(string); isStr {
					spec, _ = json.Marshal(map[string]any{"url": str, "loop": true})
				}
				music = f.source(spec)
			}
			status, dur := c.Dial(target, callerID, timeout, music)
			ev := f.event("dial")
			ev.DialStatus, ev.DialSeconds = status, dur.Seconds()
			ref, _ := obj["action"].(string)
			if ref == "" && status == "answered" {
				return // the connected call has ended: so does this one
			}
			if !next(ref, ev) {
				return
			}
		case "voicemail":
			box := stringArg(arg, "mailbox")
			if box == "" {
				box = c.Served.key
			} else {
				box = f.t.Key(f.t.targetURI(box))
			}
			f.t.depositApp(c, box, "direct")
			return
		case "set":
			mergeVars(f.ev.Vars, arg)
		case "redirect":
			if !next(stringArg(arg, "url"), f.event("redirect")) {
				return
			}
		case "hangup", "reject":
			return
		default:
			f.t.Log.Warn("unknown call-control action", "action", verb)
		}
	}
}

// prompt turns a prompt (a string to say, or a list of say/play actions)
// into one source.
func (f *hookFlow) prompt(raw json.RawMessage) mrf.Source {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return f.call.Speech("", text)
	}
	var list []Action
	if json.Unmarshal(raw, &list) != nil {
		return nil
	}
	var srcs []mrf.Source
	for _, a := range list {
		switch verb, arg := a.verb(); verb {
		case "say":
			srcs = append(srcs, f.call.Speech("", stringArg(arg, "text")))
		case "play":
			srcs = append(srcs, f.source(arg))
		case "pause":
			var secs float64 = 1
			_ = json.Unmarshal(arg, &secs)
			srcs = append(srcs, mrf.Silence(time.Duration(secs*float64(time.Second))))
		}
	}
	return mrf.Sequence(srcs...)
}

// source loads what "play" names: tone:<name>, a file in the prompts
// directory, or a WAV on the application's host.
func (f *hookFlow) source(arg json.RawMessage) mrf.Source {
	what := stringArg(arg, "url")
	if what == "" {
		what = stringArg(arg, "file")
	}
	loop := false
	var obj map[string]any
	if json.Unmarshal(arg, &obj) == nil {
		loop, _ = obj["loop"].(bool)
	}
	switch {
	case strings.HasPrefix(what, "tone:"):
		if src, ok := mrf.Tone(what); ok {
			return limit(src, 5*time.Minute)
		}
	case strings.HasPrefix(what, "http://") || strings.HasPrefix(what, "https://") || strings.HasPrefix(what, "/"):
		if a, err := f.fetchAudio(what); err == nil {
			if loop {
				return limit(mrf.Loop(a), time.Hour)
			}
			return mrf.Clip(a)
		} else {
			f.t.Log.Warn("play: audio unavailable", "url", what, "err", err)
		}
	default:
		if a, err := f.t.promptFile(what); err == nil {
			if loop {
				return limit(mrf.Loop(a), time.Hour)
			}
			return mrf.Clip(a)
		}
	}
	return mrf.Silence(0)
}

func (f *hookFlow) fetchAudio(ref string) (mrf.Audio, error) {
	u, err := f.resolve(ref)
	if err != nil {
		return mrf.Audio{}, err
	}
	key := "url:" + u.String()
	if a, ok := f.t.Voice.recall(key); ok {
		return a, nil
	}
	ctx, cancel := context.WithTimeout(f.call.Ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return mrf.Audio{}, err
	}
	resp, err := f.t.client.Do(req)
	if err != nil {
		return mrf.Audio{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return mrf.Audio{}, errors.New(resp.Status)
	}
	a, err := mrf.ReadWAV(io.LimitReader(resp.Body, 32<<20))
	if err == nil {
		f.t.Voice.remember(key, a)
	}
	return a, err
}
