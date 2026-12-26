package tas

import (
	"fmt"
	"html"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Communication diversion notification (TS 24.604 §4.10): a subscriber's
// phone subscribes to the comm-div-info event package for its own identity
// and is told of each call the network diverts for it: who called, where
// the call went, when and why.

const (
	cdivEvent = "comm-div-info"
	cdivType  = "application/comm-div-info+xml"
	cdivNS    = "http://uri.etsi.org/ngn/params/xml/comm-div-info"
)

type cdivSub struct {
	d       *dialog
	key     string
	entity  string
	created time.Time
	mu      sync.Mutex
	expires time.Time
}

type cdivTable struct {
	mu   sync.Mutex
	subs map[string]map[string]*cdivSub // subscriber key -> dialog id -> subscription
}

// cdivMaxEach is how many diversion notification subscriptions one
// subscriber holds: a phone that subscribes afresh (after a restart, say)
// instead of refreshing replaces its oldest one.
const cdivMaxEach = 4

// add keeps a subscription and returns the one it replaces, if any.
func (c *cdivTable) add(s *cdivSub) (replaced *cdivSub) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.subs == nil {
		c.subs = map[string]map[string]*cdivSub{}
	}
	subs := c.subs[s.key]
	if subs == nil {
		subs = map[string]*cdivSub{}
		c.subs[s.key] = subs
	}
	if len(subs) >= cdivMaxEach {
		for _, x := range subs {
			if replaced == nil || x.created.Before(replaced.created) {
				replaced = x
			}
		}
		delete(subs, replaced.d.id)
	}
	subs[s.d.id] = s
	return replaced
}

func (c *cdivTable) remove(s *cdivSub) {
	c.mu.Lock()
	delete(c.subs[s.key], s.d.id)
	if len(c.subs[s.key]) == 0 {
		delete(c.subs, s.key)
	}
	c.mu.Unlock()
	s.d.end("tas")
}

func (c *cdivTable) of(key string) []*cdivSub {
	now := time.Now()
	var out, gone []*cdivSub
	c.mu.Lock()
	for id, s := range c.subs[key] {
		s.mu.Lock()
		live := s.expires.After(now)
		s.mu.Unlock()
		if live {
			out = append(out, s)
		} else {
			delete(c.subs[key], id)
			gone = append(gone, s)
		}
	}
	if len(c.subs[key]) == 0 {
		delete(c.subs, key)
	}
	c.mu.Unlock()
	for _, s := range gone {
		s.d.end("tas")
	}
	return out
}

// DiversionSubscriptions is how many diversion notification subscriptions
// a subscriber holds.
func (t *TAS) DiversionSubscriptions(key string) int {
	return len(t.cdiv.of(key))
}

// expired takes out the subscriptions that were not refreshed in time,
// each checked on its own: a panic over one (a subscription with no
// proper record) is logged and counted, and that one is dropped, as it
// would fail every round; the others are still checked, and every one
// taken out is returned, to be ended.
func (c *cdivTable) expired(now time.Time, log *slog.Logger) []*cdivSub {
	var gone []*cdivSub
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, subs := range c.subs {
		for id, s := range subs {
			live := false
			if !safe.Run(log, "tas diversion notification sweep", func() {
				s.mu.Lock()
				defer s.mu.Unlock()
				live = s.expires.After(now)
			}) {
				delete(subs, id)
				continue
			}
			if !live {
				delete(subs, id)
				gone = append(gone, s)
			}
		}
		if len(subs) == 0 {
			delete(c.subs, key)
		}
	}
	return gone
}

// sweepCDIV ends the diversion notification subscriptions that expired,
// with a last NOTIFY saying so (RFC 6665 §4.2.2).
func (t *TAS) sweepCDIV(now time.Time) {
	for _, s := range t.cdiv.expired(now, t.Log) {
		safe.Go(t.Log, "tas diversion notification end", func() { t.endCDIVSub(s, "timeout") })
	}
}

// endCDIVSub sends a subscription's last NOTIFY and ends its dialog, also
// when the NOTIFY fails.
func (t *TAS) endCDIVSub(s *cdivSub, reason string) {
	defer s.d.end("tas")
	t.notifyCDIVSub(s, nil, "terminated;reason="+reason)
}

// diversion is one diverted call, as its subscriber is told of it.
type diversion struct {
	caller string // the caller's identity; "" when withheld
	from   string // the diverting user (the number that was called)
	to     string // where the call went
	cause  int
	at     time.Time
}

// subscribeCDIV accepts a subscription to the subscriber's own diversions.
func (t *TAS) subscribeCDIV(r *proxy.Request) {
	s := t.servedOf(r)
	entity := r.Out.RequestURI
	if u, err := sip.ParseURI(entity); err == nil {
		entity = u.AOR()
	}
	if t.Key(entity) != s.key {
		r.Reply(403, "Forbidden (not your diversions)", nil)
		return
	}
	exp := subExpiry(r)
	d := t.uasDialog(r, "cdivn")
	sub := &cdivSub{d: d, key: s.key, entity: entity, created: time.Now(), expires: time.Now().Add(time.Duration(exp) * time.Second)}
	d.onSub = func(rr *proxy.Request) {
		e := subExpiry(rr)
		resp := rr.Response(200, "OK")
		resp.Add(sip.HdrContact, d.contact)
		resp.Add(sip.HdrExpires, strconv.Itoa(e))
		rr.Send(resp)
		if e == 0 {
			safe.Go(t.Log, "tas diversion notification end", func() {
				defer t.cdiv.remove(sub) // also when the NOTIFY fails
				t.notifyCDIVSub(sub, nil, "terminated;reason=timeout")
			})
			return
		}
		sub.mu.Lock()
		sub.expires = time.Now().Add(time.Duration(e) * time.Second)
		sub.mu.Unlock()
		safe.Go(t.Log, "tas diversion notification", func() { t.notifyCDIVSub(sub, nil, "") })
	}
	t.track(d)
	resp := r.Response(200, "OK")
	for _, rr := range r.In.Values(sip.HdrRecordRoute) {
		resp.Add(sip.HdrRecordRoute, rr)
	}
	resp.Add(sip.HdrContact, d.contact)
	resp.Add(sip.HdrExpires, strconv.Itoa(exp))
	r.Send(resp)
	if exp == 0 {
		safe.Go(t.Log, "tas diversion notification end", func() {
			defer d.end("tas") // also when the NOTIFY fails
			t.notifyCDIVSub(sub, nil, "terminated;reason=timeout")
		})
		return
	}
	if old := t.cdiv.add(sub); old != nil {
		safe.Go(t.Log, "tas diversion notification end", func() { t.endCDIVSub(old, "rejected") })
	}
	safe.Go(t.Log, "tas diversion notification", func() { t.notifyCDIVSub(sub, nil, "") })
}

// cdivBody is the notification document: empty when there is nothing to
// tell (the first NOTIFY of a subscription).
func cdivBody(entity string, dv *diversion) []byte {
	e := html.EscapeString
	b := `<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<comm-div-info xmlns="` + cdivNS + `" entity="` + e(entity) + `">`
	if dv != nil {
		b += `<comm-div-ntfy-info>`
		if dv.caller != "" {
			b += `<originating-user-info><user-URI>` + e(dv.caller) + `</user-URI></originating-user-info>`
		}
		b += `<diverting-user-info>` + e(dv.from) + `</diverting-user-info>` +
			`<diverted-to-user-info>` + e(dv.to) + `</diverted-to-user-info>` +
			`<diversion-time-info>` + dv.at.UTC().Format(time.RFC3339) + `</diversion-time-info>` +
			fmt.Sprintf(`<diversion-reason-info>%d</diversion-reason-info>`, dv.cause) +
			`</comm-div-ntfy-info>`
	}
	return []byte(b + `</comm-div-info>`)
}

func (t *TAS) notifyCDIVSub(sub *cdivSub, dv *diversion, state string) {
	if state == "" {
		sub.mu.Lock()
		left := int(time.Until(sub.expires).Seconds())
		sub.mu.Unlock()
		if left < 0 {
			left = 0
		}
		state = "active;expires=" + strconv.Itoa(left)
	}
	m := sub.d.request(sip.MethodNotify)
	m.Add(sip.HdrEvent, cdivEvent)
	m.Add(sip.HdrSubscriptionState, state)
	m.SetBody(cdivType, cdivBody(sub.entity, dv))
	resp, err := sub.d.send(m, 10*time.Second)
	switch {
	case err != nil:
		t.Log.Debug("diversion NOTIFY failed", "subscriber", sub.key, "err", err)
	case resp.StatusCode == 481 || resp.StatusCode == 404 || resp.StatusCode == 410:
		t.cdiv.remove(sub)
	}
}

// notifyCDIV tells a subscriber's phones of a call diverted for them.
func (t *TAS) notifyCDIV(key string, dv diversion) {
	for _, s := range t.cdiv.of(key) {
		safe.Go(t.Log, "tas diversion notification", func() { t.notifyCDIVSub(s, &dv, "") })
	}
}
