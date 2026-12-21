package tas

import (
	"fmt"
	"html"
	"strconv"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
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
	mu      sync.Mutex
	expires time.Time
}

type cdivTable struct {
	mu   sync.Mutex
	subs map[string]map[string]*cdivSub // subscriber key -> dialog id -> subscription
}

func (c *cdivTable) add(s *cdivSub) {
	c.mu.Lock()
	if c.subs == nil {
		c.subs = map[string]map[string]*cdivSub{}
	}
	if c.subs[s.key] == nil {
		c.subs[s.key] = map[string]*cdivSub{}
	}
	c.subs[s.key][s.d.id] = s
	c.mu.Unlock()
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
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	var out []*cdivSub
	for _, s := range c.subs[key] {
		s.mu.Lock()
		live := s.expires.After(now)
		s.mu.Unlock()
		if live {
			out = append(out, s)
		}
	}
	return out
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
	sub := &cdivSub{d: d, key: s.key, entity: entity, expires: time.Now().Add(time.Duration(exp) * time.Second)}
	d.onSub = func(rr *proxy.Request) {
		e := subExpiry(rr)
		resp := rr.Response(200, "OK")
		resp.Add(sip.HdrContact, d.contact)
		resp.Add(sip.HdrExpires, strconv.Itoa(e))
		rr.Send(resp)
		if e == 0 {
			go func() {
				t.notifyCDIVSub(sub, nil, "terminated;reason=timeout")
				t.cdiv.remove(sub)
			}()
			return
		}
		sub.mu.Lock()
		sub.expires = time.Now().Add(time.Duration(e) * time.Second)
		sub.mu.Unlock()
		go t.notifyCDIVSub(sub, nil, "")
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
		go func() {
			t.notifyCDIVSub(sub, nil, "terminated;reason=timeout")
			d.end("tas")
		}()
		return
	}
	t.cdiv.add(sub)
	go t.notifyCDIVSub(sub, nil, "")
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
		go t.notifyCDIVSub(s, &dv, "")
	}
}
