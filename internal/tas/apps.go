package tas

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Call is a call the TAS has answered, as an application sees it.
type Call struct {
	t        *TAS
	d        *dialog
	ep       *mrf.Endpoint
	Ctx      context.Context // ends when the caller hangs up
	cancel   context.CancelFunc
	Served   served
	Caller   string // +E.164 or URI, "" when withheld
	Withheld bool
	Dialled  string
	App      string
	key      string        // call record
	faxCh    chan struct{} // closed when a fax machine is heard
	// What scripts are told about the caller: the asserted number (also
	// when withheld), mobile or voice (a SIP account), IPv4 or IPv6.
	callerKey string
	kind      string
	access    string
}

// Keep the subscriber key intact for lookups and format the public number
// before it becomes part of the application label in the call record.
func appCallee(app, key string) string {
	return app + " (" + sip.UKNumber(key) + ")"
}

// startApp answers the call with the TAS's own media and runs fn on it.
// It always replies (an error status when the call cannot be answered)
// and reports true, so it can end an OnFailure handler.
func (t *TAS) startApp(r *proxy.Request, s served, app string, fn func(c *Call)) bool {
	return t.startAppWith(r, s, app, nil, fn)
}

// startAppWith is startApp with a codec preference for the answer.
func (t *TAS) startAppWith(r *proxy.Request, s served, app string, prefer []string, fn func(c *Call)) bool {
	return t.startAppOr(r, s, app, prefer, fn, nil)
}

// startAppOr is startAppWith with abort, which runs instead of fn when fn
// never will: the call could not be answered (no media, no codec in
// common, a bad offer, a 422) or ended before it was up. An application
// that holds something of its own, such as a script's process, lets it go
// there.
func (t *TAS) startAppOr(r *proxy.Request, s served, app string, prefer []string, fn func(c *Call), abort func()) bool {
	fail := func(code int, reason string) bool {
		r.Reply(code, reason, nil)
		if abort != nil {
			abort()
		}
		return true
	}
	srv := t.Media()
	if srv == nil {
		return fail(503, "Service Unavailable (no media resources)")
	}
	ep, err := srv.NewEndpoint()
	if err != nil {
		return fail(503, "Service Unavailable (no media ports)")
	}
	if len(prefer) > 0 {
		ep.Prefer(prefer...)
	}
	var body []byte
	if core.HasSDP(r.In) {
		body, err = ep.Answer(r.In.SDP())
		if err != nil {
			ep.Close()
			if errors.Is(err, mrf.ErrNoCodec) {
				return fail(488, "Not Acceptable Here (no codec in common)")
			}
			return fail(400, "Bad Request (SDP)")
		}
	} else {
		body = ep.Offer() // late offer: the answer comes in the ACK
	}
	d := t.uasDialog(r, "call")
	d.ep = ep
	t.track(d)
	caller := callerURI(r.In)
	c := &Call{t: t, d: d, ep: ep, Served: s, Withheld: withheld(r.In), Dialled: Dialled(r.In.RequestURI), App: app}
	if !c.Withheld {
		c.Caller = t.callerNumber(caller)
	}
	c.callerKey, c.access, c.kind = t.callerNumber(caller), accessOf(r.In), "mobile"
	if who := t.Key(caller); t.AccountNumber(who) != "" {
		c.kind = "voice"
	}
	c.Ctx, c.cancel = context.WithCancel(context.Background())
	c.key = calls.Key("tas", d.callID, d.id)
	t.Calls.Start(&calls.Call{Key: c.key, CallID: d.callID, Function: "tas", Leg: "app", Caller: t.callerNumber(caller), Callee: appCallee(app, s.key),
		FromTag: r.In.FromTag()})
	d.whenEnded(func(by string) {
		c.cancel()
		who := "network"
		if by == "remote" {
			who = "caller"
		}
		t.Calls.End(c.key, 200, "", who)
	})
	t.answer(r, d, body)
	t.Calls.Answer(c.key, r.ST.ToTag())
	t.Emit("tas.app", "tas", s.key, "Call answered by "+app, nil)
	// A panic in the application is reported under its name (below); one
	// in the hang-up after it is contained here.
	safe.Go(t.Log, "tas application", func() {
		defer c.Hangup()
		defer safe.Recover(t.Log, "TAS application "+app)
		ran := false
		defer func() {
			if !ran && abort != nil {
				abort()
			}
		}()
		// Media can start once the ACK confirms the call (or shortly after).
		select {
		case <-d.acked:
		case <-time.After(2 * time.Second):
		case <-c.Ctx.Done():
			return
		}
		ran = true
		fn(c)
	})
	return true
}

// Alive reports whether the caller is still there.
func (c *Call) Alive() bool { return c.Ctx.Err() == nil }

// Hangup ends the call. Its context is cancelled also when the hang-up
// fails (a panic in an end hook, say), so the application sees the end.
func (c *Call) Hangup() {
	defer c.cancel()
	c.d.hangup("")
}

// Play plays a source to its end (or until the caller hangs up).
func (c *Call) Play(src mrf.Source) error {
	done := c.ep.Play(src)
	select {
	case <-done:
		return c.Ctx.Err()
	case <-c.Ctx.Done():
		c.ep.Stop()
		return c.Ctx.Err()
	}
}

// PlayDigit plays a source and stops at the first digit, which it
// returns (0 when the source ended first).
func (c *Call) PlayDigit(src mrf.Source) (rune, error) {
	done := c.ep.Play(src)
	select {
	case d := <-c.ep.Digits():
		c.ep.Stop()
		return d, nil
	case <-done:
		return 0, c.Ctx.Err()
	case <-c.Ctx.Done():
		c.ep.Stop()
		return 0, c.Ctx.Err()
	}
}

// Speech renders a prompt or text; without a recording or a synthesiser
// it is a short tone so callers still hear something.
func (c *Call) Speech(id, text string) mrf.Source {
	a, err := c.t.Voice.Render(c.Ctx, id, text)
	if err != nil {
		if !errors.Is(err, ErrNoSpeech) {
			c.t.Log.Warn("prompt unavailable", "prompt", id, "err", err)
		}
		src, _ := mrf.Tone("pip")
		return src
	}
	return mrf.Clip(a)
}

// Say speaks text.
func (c *Call) Say(text string) error { return c.Play(c.Speech("", text)) }

// SayDigit speaks text and returns a digit pressed during it.
func (c *Call) SayDigit(text string) (rune, error) { return c.PlayDigit(c.Speech("", text)) }

// Pause waits.
func (c *Call) Pause(d time.Duration) error { return c.Play(mrf.Silence(d)) }

// WaitDigit waits for one digit.
func (c *Call) WaitDigit(timeout time.Duration) rune {
	select {
	case d := <-c.ep.Digits():
		return d
	case <-time.After(timeout):
	case <-c.Ctx.Done():
	}
	return 0
}

// Gather collects up to max digits: the prompt can be interrupted, then
// each digit must follow within timeout; a finish key ends early.
func (c *Call) Gather(prompt mrf.Source, max int, timeout time.Duration, finish string) string {
	c.ep.FlushDigits()
	var got []rune
	if prompt != nil {
		if d, _ := c.PlayDigit(prompt); d != 0 {
			if strings.ContainsRune(finish, d) {
				return ""
			}
			got = append(got, d)
		}
	}
	for len(got) < max && c.Alive() {
		d := c.WaitDigit(timeout)
		if d == 0 || strings.ContainsRune(finish, d) {
			break
		}
		got = append(got, d)
	}
	return string(got)
}

// Record records the caller after an optional beep until a finish key,
// the maximum length or hang-up, and returns the audio.
func (c *Call) Record(max time.Duration, finish string, beep bool) mrf.Audio {
	if beep {
		src, _ := mrf.Tone("beep")
		_ = c.Play(src)
	}
	c.ep.FlushDigits()
	rec := mrf.Record(c.ep, max)
	byKey := false
loop:
	for {
		select {
		case d := <-c.ep.Digits():
			if strings.ContainsRune(finish, d) {
				byKey = true
				break loop
			}
		case <-rec.Full():
			break loop
		case <-c.Ctx.Done():
			break loop
		case <-c.faxCh:
			break loop
		}
	}
	c.ep.SetSink(nil)
	a := rec.Audio()
	if byKey && len(a.PCM) > a.Rate/4 {
		a.PCM = a.PCM[:len(a.PCM)-a.Rate/4] // the key press itself
	}
	return a
}

// Dial connects the caller to target as a B2BUA through the S-CSCF:
// ringback (or music, when given) while it rings, then the two calls
// bridged until either side hangs up. It returns answered, busy,
// no-answer, rejected or failed, and how long the connected call lasted.
func (c *Call) Dial(target, callerID string, timeout time.Duration, music ...mrf.Source) (string, time.Duration) {
	return c.dial(target, callerID, timeout, nil, nil, music...)
}

// dial is Dial with extra INVITE headers and a function told when the
// call is answered.
func (c *Call) dial(target, callerID string, timeout time.Duration, extra []sip.Header, answered func(), music ...mrf.Source) (string, time.Duration) {
	o := dialOptions{Target: target, CallerID: callerID, Timeout: timeout, Extra: extra, Answered: answered}
	if len(music) > 0 {
		o.Music = music[0]
	}
	status, dur, _ := c.dialWith(o)
	return status, dur
}

// dialOptions describe a call an application makes for its caller.
type dialOptions struct {
	Target     string
	CallerID   string // the number shown; default: the served user, or the caller for a Direct call
	CallerName string
	Hidden     bool // withhold the number
	Timeout    time.Duration
	Music      mrf.Source // instead of ringback, while it rings
	Extra      []sip.Header
	Answered   func()
	// Direct rings a subscriber of this node as the network does: their
	// phones ring, and none of their incoming-call services (forwarding,
	// voicemail, an incoming application) take the call.
	Direct bool
	// Max ends the connected call after this long.
	Max time.Duration
}

// dialWith connects the caller to a target and returns how it went
// (answered, busy, no-answer, rejected, failed), how long the connected
// call lasted and, when it was cut at Max, "limit".
func (c *Call) dialWith(o dialOptions) (string, time.Duration, string) {
	t := c.t
	srv := t.Media()
	if srv == nil || !c.Alive() {
		return "failed", 0, ""
	}
	ep, err := srv.NewEndpoint()
	if err != nil {
		return "failed", 0, ""
	}
	leg := t.newDialog("leg")
	leg.ep = ep
	// A panic in the dial (in Answered, say) ends this call as well, and
	// closes its endpoint, on its way out (releaseLeg): the clean-up of
	// the call it was made for does not reach it. Every other way out has
	// ended it already.
	answered := false
	defer func() { t.releaseLeg("tas dial", leg, answered, ep) }()
	from := sip.UKIdentity(c.Served.uri)
	switch {
	case o.CallerID != "":
		from = t.targetURI(o.CallerID)
	case o.Direct && c.callerKey != "":
		// The caller rings the subscriber, as the call did before the
		// application took it.
		from = t.targetURI(c.callerKey)
	}
	fromHdr := "<" + from + ">"
	if o.CallerName != "" {
		fromHdr = `"` + strings.NewReplacer(`"`, "", `\`, "").Replace(o.CallerName) + `" ` + fromHdr
	}
	extra := o.Extra
	if o.Hidden || (o.Direct && o.CallerID == "" && c.Withheld) {
		extra = append(append([]sip.Header(nil), extra...), sip.Header{Name: sip.HdrPrivacy, Value: "id"})
	}
	if o.Direct {
		leg.term = true
		leg.callID = sip.NewCallID(t.Node.DefaultListener().Host())
		t.ownLegs.Store(leg.callID, struct{}{})
		defer t.ownLegs.Delete(leg.callID)
	}
	waiting, _ := mrf.Tone("ringback")
	if o.Music != nil {
		waiting = o.Music
	}
	c.ep.Play(waiting)
	ctx, cancel := context.WithTimeout(c.Ctx, o.Timeout)
	code, err := t.invite(ctx, leg, fromHdr, t.targetURI(o.Target), from, ep.Offer(), nil, extra...)
	cancel()
	c.ep.Stop()
	if code/100 != 2 {
		leg.end("tas")
		t.Log.Debug("TAS call out failed", "target", o.Target, "code", code, "err", err)
		switch {
		case code == 486 || code == 600:
			return "busy", 0, ""
		case code == 408 || code == 480 || code == 487:
			return "no-answer", 0, ""
		case code == 403 || code == 603 || code == 404:
			return "rejected", 0, ""
		}
		return "failed", 0, ""
	}
	answered = true
	if err := ep.Accept(leg.answer); err != nil {
		leg.hangup(`SIP;cause=488;text="Not Acceptable Here"`)
		return "failed", 0, ""
	}
	if o.Answered != nil {
		o.Answered()
	}
	unbridge := mrf.Bridge(c.ep, ep)
	start := time.Now()
	var cut <-chan time.Time
	if o.Max > 0 {
		tm := time.NewTimer(o.Max)
		defer tm.Stop()
		cut = tm.C
	}
	ended := ""
	select {
	case <-c.Ctx.Done():
		leg.hangup("")
	case <-leg.ended:
	case <-cut:
		ended = "limit"
		leg.hangup("")
	}
	unbridge()
	return "answered", time.Since(start), ended
}

// recordUntil records the caller until a finish key, the maximum length,
// quiet for that long (when set) or hang-up.
func (c *Call) recordUntil(max time.Duration, finish string, quiet time.Duration) mrf.Audio {
	c.ep.FlushDigits()
	rec := mrf.Record(c.ep, max)
	byKey := false
	var check <-chan time.Time
	if quiet > 0 {
		tk := time.NewTicker(200 * time.Millisecond)
		defer tk.Stop()
		check = tk.C
	}
loop:
	for {
		select {
		case d := <-c.ep.Digits():
			if finish == "any" || strings.ContainsRune(finish, d) {
				byKey = true
				break loop
			}
		case <-check:
			if a := rec.Audio(); a.Duration() > quiet+time.Second && quietTail(a, quiet) {
				break loop
			}
		case <-rec.Full():
			break loop
		case <-c.Ctx.Done():
			break loop
		}
	}
	c.ep.SetSink(nil)
	a := rec.Audio()
	if byKey && len(a.PCM) > a.Rate/4 {
		a.PCM = a.PCM[:len(a.PCM)-a.Rate/4]
	}
	return a
}

// quietTail reports whether the last d of a recording is silence.
func quietTail(a mrf.Audio, d time.Duration) bool {
	n := int(d * time.Duration(a.Rate) / time.Second)
	if n <= 0 || n > len(a.PCM) {
		return false
	}
	var sum float64
	for _, v := range a.PCM[len(a.PCM)-n:] {
		sum += float64(v) * float64(v)
	}
	return sum/float64(n) < 200*200
}

// ---------------------------------------------------------------- built-in applications

// builtin returns the application for a service number.
func (t *TAS) builtin(n config.ServiceNumber) func(c *Call) {
	switch n.App {
	case "clock":
		return t.clockApp
	case "last-caller":
		return t.lastCallerApp
	case "echo":
		return t.echoApp
	case "digits":
		return t.digitsApp
	case "own-number":
		return t.ownNumberApp
	case "announcement":
		return func(c *Call) { t.announcementApp(c, n) }
	case "tone":
		return func(c *Call) { t.toneApp(c, n) }
	}
	return func(c *Call) { _ = c.Say("This service is not available.") }
}

// spokenTime says when something happened, relative to today.
func spokenTime(at time.Time) string {
	now := time.Now()
	clock := at.Format("15:04")
	y1, m1, d1 := at.Date()
	y2, m2, d2 := now.Date()
	switch {
	case y1 == y2 && m1 == m2 && d1 == d2:
		return "today at " + clock
	case now.Sub(at) < 48*time.Hour && now.Add(-24*time.Hour).Day() == d1:
		return "yesterday at " + clock
	case now.Sub(at) < 7*24*time.Hour:
		return "on " + at.Format("Monday") + " at " + clock
	}
	return "on " + at.Format("2 January") + " at " + clock
}

// voicemailApp is mailbox retrieval for the caller's own mailbox.
func (t *TAS) voicemailApp(c *Call) {
	key := c.Served.key
	svc, _ := t.Services(key)
	if svc.Voicemail.PIN != "" && c.Caller != "" && t.Key(c.Caller) != key {
		pin := c.Gather(c.Speech("vm-enter-pin", "Please enter your PIN, then press hash."), 12, 6*time.Second, "#")
		if pin != svc.Voicemail.PIN {
			_ = c.Say("That PIN is not correct. Goodbye.")
			return
		}
	}
	_ = c.Pause(300 * time.Millisecond)
	for c.Alive() {
		msgs := t.Boxes.List(key)
		var fresh, saved []Message
		for _, m := range msgs {
			if m.New {
				fresh = append(fresh, m)
			} else {
				saved = append(saved, m)
			}
		}
		intro := "You have " + Count(len(fresh), "new message")
		if len(saved) > 0 {
			intro += " and " + Count(len(saved), "saved message")
		}
		if d, _ := c.SayDigit(intro + "."); d == '0' {
			t.greetingMenu(c, key)
			continue
		}
		for i, m := range append(fresh, saved...) {
			if !c.Alive() {
				return
			}
			audio, err := t.Boxes.Audio(key, m.ID)
			if err != nil {
				continue
			}
		replay:
			header := fmt.Sprintf("Message %d, received %s", i+1, spokenTime(m.Received))
			switch {
			case m.Withheld:
				header += ", from a withheld number."
			case t.Voice.SpeakNumber(m.From) != "":
				header += ", from " + t.Voice.SpeakNumber(m.From) + "."
			default:
				header += "."
			}
			d, _ := c.PlayDigit(mrf.Sequence(c.Speech("", header), mrf.Silence(300*time.Millisecond), mrf.Clip(audio)))
			if d == 0 {
				d, _ = c.SayDigit("To replay this message, press 1. To delete it, press 7. To save it, press 9. For the next message, press hash.")
			}
			if d == 0 {
				d = c.WaitDigit(6 * time.Second)
			}
			t.Boxes.MarkHeard(key, m.ID)
			switch d {
			case '1':
				goto replay
			case '7':
				_ = t.Boxes.Delete(key, m.ID)
				_ = c.Say("Message deleted.")
			case '9':
				_ = c.Say("Message saved.")
			}
		}
		if !c.Alive() {
			return
		}
		d, _ := c.SayDigit("There are no more messages. To hear your messages again, press 1. To change your greeting, press 0. Otherwise, hang up.")
		if d == 0 {
			d = c.WaitDigit(8 * time.Second)
		}
		switch d {
		case '1':
			continue
		case '0':
			t.greetingMenu(c, key)
			continue
		}
		_ = c.Say("Goodbye.")
		return
	}
}

func (t *TAS) greetingMenu(c *Call, key string) {
	for c.Alive() {
		_ = c.Say("After the tone, say your greeting, then press hash.")
		a := c.Record(60*time.Second, "#", true)
		if !c.Alive() {
			return
		}
		if a.Duration() < time.Second {
			_ = c.Say("Nothing was recorded.")
			return
		}
		d, _ := c.PlayDigit(mrf.Sequence(c.Speech("", "Your greeting is:"), mrf.Clip(a)))
		if d == 0 {
			d, _ = c.SayDigit("To keep it, press 1. To record it again, press 2. To use the standard greeting, press 3.")
		}
		if d == 0 {
			d = c.WaitDigit(8 * time.Second)
		}
		switch d {
		case '1':
			if err := t.Boxes.SetGreeting(key, a); err == nil {
				_ = c.Say("Your greeting is saved.")
			}
			return
		case '2':
			continue
		case '3':
			_ = t.Boxes.SetGreeting(key, mrf.Audio{})
			_ = c.Say("The standard greeting will be used.")
			return
		}
		return
	}
}

// depositGreeting is for callers leaving a message. The mailbox owner has
// separate prompts for changing their personal greeting.
func (v *Voice) depositGreeting(box, reason string) string {
	who := "The person you are calling"
	if n := v.SpeakNumber(box); n != "" {
		who += ", " + n + ","
	}
	status := " is not available."
	if reason == "busy" {
		status = " is busy."
	}
	return who + status + " Please leave a message after the tone, then hang up."
}

// depositApp takes a message for box.
func (t *TAS) depositApp(c *Call, box, reason string) {
	cfg := t.Cfg().TAS.Voicemail
	heardFax := t.faxListen(c)
	if greeting, ok := t.Boxes.Greeting(box); ok {
		_, _ = c.PlayDigit(mrf.Clip(greeting))
	} else {
		_, _ = c.PlayDigit(c.Speech("vm-greeting-"+reason, t.Voice.depositGreeting(box, reason)))
	}
	if heardFax() {
		// A fax machine called: take the fax instead.
		t.Emit("tas.fax", "tas", box, "Fax machine detected on voicemail", nil)
		t.faxReceive(c, box)
		return
	}
	if !c.Alive() || t.ccVoicemailOffer(c, box, reason) {
		return
	}
	// Record returns the audio on caller BYE too. Keep # as an optional
	// shortcut and store the message even when the caller has gone.
	a := c.Record(cfg.MaxMessage.Duration, "#", true)
	if heardFax() {
		t.Emit("tas.fax", "tas", box, "Fax machine detected on voicemail", nil)
		t.faxReceive(c, box)
		return
	}
	if a.Duration() < time.Second {
		if c.Alive() {
			_ = c.Say("No message was recorded. Goodbye.")
		}
		return
	}
	err := t.Boxes.Add(box, Message{From: c.Caller, Withheld: c.Withheld, Received: time.Now(), Reason: reason}, a, cfg.MaxMessages)
	switch {
	case err != nil:
		t.Log.Warn("voicemail not stored", "mailbox", box, "err", err)
		if c.Alive() {
			_ = c.Say("Sorry, the message could not be saved. Goodbye.")
		}
	default:
		t.Emit("tas.voicemail", "tas", box, fmt.Sprintf("New voicemail (%.0f s) from %s", a.Duration().Seconds(), orWithheld(c.Caller)), nil)
		caller, at := c.Caller, time.Now()
		safe.Go(t.Log, "tas voicemail text", func() { t.voicemailText(box, caller, at) })
		if c.Alive() {
			_ = c.Say("Your message has been saved. Goodbye.")
		}
	}
}

// voicemailText tells a handset by text message that a voicemail was left
// (tas.voicemail.text).
func (t *TAS) voicemailText(box, caller string, at time.Time) {
	cfg := t.Cfg().TAS
	if !cfg.Voicemail.Text.Enabled || t.TextNotice == nil || !isDigits(box) || t.AccountNumber(box) != "" {
		return
	}
	access := ""
	for _, n := range cfg.Numbers {
		if n.App == "voicemail" && !strings.HasPrefix(n.Number, "re:") && !n.Incoming {
			access = n.Number
			break
		}
	}
	text := strings.NewReplacer("{time}", at.Format("15:04"), "{caller}", orWithheld(caller), "{number}", access).Replace(cfg.Voicemail.Text.Message)
	if err := t.TextNotice(cfg.Voicemail.Text.From, box, text); err != nil {
		t.Log.Warn("voicemail text not sent", "mailbox", box, "err", err)
		return
	}
	t.Emit("tas.voicemail", "tas", box, "Text message sent about the new voicemail", nil)
}

func orWithheld(s string) string {
	if s == "" {
		return "a withheld number"
	}
	return s
}

// clockApp is the speaking clock: the time to the next ten seconds, then
// three pips, the last on the second.
func (t *TAS) clockApp(c *Call) {
	for i := 0; i < 6 && c.Alive(); i++ {
		next := time.Now().Add(7 * time.Second).Truncate(10 * time.Second).Add(10 * time.Second)
		words := fmt.Sprintf("At the third stroke, the time will be %s", next.Format("15:04"))
		if s := next.Second(); s == 0 {
			words += " precisely."
		} else {
			words += fmt.Sprintf(" and %d seconds.", s)
		}
		_ = c.Say(words)
		if wait := time.Until(next.Add(-2 * time.Second)); wait > 0 {
			_ = c.Pause(wait)
		}
		_ = c.Play(mrf.Tones(mrf.ToneStep{Freqs: []float64{1000}, Dur: 100 * time.Millisecond}, mrf.ToneStep{Dur: 900 * time.Millisecond},
			mrf.ToneStep{Freqs: []float64{1000}, Dur: 100 * time.Millisecond}, mrf.ToneStep{Dur: 900 * time.Millisecond},
			mrf.ToneStep{Freqs: []float64{1000}, Dur: 500 * time.Millisecond}))
	}
}

// lastCallerApp says who called last and offers to call them back.
func (t *TAS) lastCallerApp(c *Call) {
	lc, ok := t.last.get(c.Served.key)
	switch {
	case !ok:
		_ = c.Say("There is no record of your last caller.")
		return
	case lc.Withheld:
		_ = c.Say("You were called " + spokenTime(lc.At) + ". The caller withheld their number.")
		return
	}
	d, _ := c.SayDigit(fmt.Sprintf("Telephone number %s called %s. To call this number, press 3.", t.Voice.SpeakNumber(lc.Number), spokenTime(lc.At)))
	if d == 0 {
		d = c.WaitDigit(6 * time.Second)
	}
	if d == '3' {
		if status, _ := c.Dial(lc.Number, "", 60*time.Second); status != "answered" && c.Alive() {
			_ = c.Say("The call could not be connected.")
		}
	}
}

// echoApp plays back what the caller says (line and audio path test).
func (t *TAS) echoApp(c *Call) {
	_ = c.Say("Echo test. Speak, and you will hear yourself.")
	stop := mrf.Echo(c.ep)
	defer stop()
	select {
	case <-c.Ctx.Done():
	case <-time.After(5 * time.Minute):
	}
}

// digitsApp reads back each key pressed (DTMF test).
func (t *TAS) digitsApp(c *Call) {
	_ = c.Say("Key test. Press any key, and it will be read back.")
	deadline := time.Now().Add(5 * time.Minute)
	for c.Alive() && time.Now().Before(deadline) {
		if d := c.WaitDigit(30 * time.Second); d != 0 {
			_ = c.Say(Spell(string(d)))
		}
	}
}

// ownNumberApp reads the caller's own number back, twice.
func (t *TAS) ownNumberApp(c *Call) {
	number := c.callerKey
	if !isDigits(strings.TrimPrefix(number, "+")) {
		_ = c.Say("Sorry, your number is not available.")
		return
	}
	for i := 0; i < 2 && c.Alive(); i++ {
		_ = c.Say("Your number is " + t.Voice.SpeakNumber(number) + ".")
		_ = c.Pause(900 * time.Millisecond)
	}
}

// announcementApp plays a recording, speech or tone and hangs up.
// A file may be given in full ("/srv/music/{number}.wav", {number} being
// what was dialled: one entry for a range of lines); any key ends such a
// recording. A tone may be written as FreeSWITCH writes them
// (tone_stream://%(10000,0,1000)).
func (t *TAS) announcementApp(c *Call, n config.ServiceNumber) {
	switch {
	case filepath.IsAbs(n.File):
		path := strings.ReplaceAll(n.File, "{number}", strings.TrimLeft(c.Dialled, "*#+"))
		a, err := t.scriptAudio(path)
		if err != nil {
			t.Log.Warn("announcement unavailable", "file", path, "err", err)
			_ = c.Say(n.Text)
			return
		}
		c.ep.FlushDigits()
		_, _ = c.PlayDigit(mrf.Clip(a))
		_ = c.Pause(300 * time.Millisecond)
	case n.File != "":
		if a, err := t.promptFile(n.File); err == nil {
			_ = c.Play(mrf.Clip(a))
			return
		}
		_ = c.Say(n.Text)
	case n.Text != "":
		_ = c.Say(n.Text)
	case strings.HasPrefix(n.Tone, "tone_stream://"):
		if src, ok := mrf.ToneStream(n.Tone); ok {
			_ = c.Play(limit(src, 5*time.Minute))
			_ = c.Pause(300 * time.Millisecond)
		}
	case n.Tone != "":
		if src, ok := mrf.Tone(n.Tone); ok {
			_ = c.Play(mrf.Sequence(limit(src, 30*time.Second)))
		}
	}
}

// toneApp plays a tone or a recording in a loop until the caller hangs up.
func (t *TAS) toneApp(c *Call, n config.ServiceNumber) {
	var src mrf.Source
	if n.File != "" {
		if a, err := t.promptFile(n.File); err == nil {
			src = mrf.Loop(a)
		}
	}
	if src == nil {
		name := n.Tone
		if name == "" {
			name = "ringback"
		}
		src, _ = mrf.Tone(name)
	}
	if src != nil {
		_ = c.Play(limit(src, time.Hour))
	}
}

// promptFile loads a WAV file from the prompts directory.
func (t *TAS) promptFile(name string) (mrf.Audio, error) {
	dir := t.Cfg().TAS.PromptsDir
	clean := filepath.Clean("/" + name)[1:]
	if dir == "" || clean == "" || strings.HasPrefix(clean, "..") {
		return mrf.Audio{}, errors.New("tas: prompt files need tas.prompts_dir")
	}
	return mrf.LoadWAV(filepath.Join(dir, clean))
}

// limit stops a source after d.
func limit(src mrf.Source, d time.Duration) mrf.Source { return &limited{src: src, left: d} }

type limited struct {
	src  mrf.Source
	left time.Duration
}

func (l *limited) Read(pcm []int16, rate int) int {
	max := int(l.left * time.Duration(rate) / time.Second)
	if max <= 0 {
		return 0
	}
	if len(pcm) > max {
		pcm = pcm[:max]
	}
	n := l.src.Read(pcm, rate)
	l.left -= time.Duration(n) * time.Second / time.Duration(rate)
	return n
}

var _ = sip.MethodInvite
