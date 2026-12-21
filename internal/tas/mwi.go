package tas

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Message waiting indication (TS 24.606): handsets subscribe to the
// message-summary event package (RFC 3842) for their own identity and the
// TAS notifies them whenever their mailbox changes.

type mwiSub struct {
	d       *dialog
	key     string
	account string
	mu      sync.Mutex
	expires time.Time
}

type mwiTable struct {
	mu   sync.Mutex
	subs map[string]map[string]*mwiSub // subscriber key -> dialog id -> subscription
}

func (m *mwiTable) add(s *mwiSub) {
	m.mu.Lock()
	if m.subs[s.key] == nil {
		m.subs[s.key] = map[string]*mwiSub{}
	}
	m.subs[s.key][s.d.id] = s
	m.mu.Unlock()
}

func (m *mwiTable) remove(s *mwiSub) {
	m.mu.Lock()
	delete(m.subs[s.key], s.d.id)
	if len(m.subs[s.key]) == 0 {
		delete(m.subs, s.key)
	}
	m.mu.Unlock()
	s.d.end("tas")
}

func (m *mwiTable) of(key string) []*mwiSub {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*mwiSub
	for _, s := range m.subs[key] {
		out = append(out, s)
	}
	return out
}

func (m *mwiTable) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, s := range m.subs {
		n += len(s)
	}
	return n
}

func (m *mwiTable) sweep(now time.Time) {
	var gone []*mwiSub
	m.mu.Lock()
	for _, subs := range m.subs {
		for _, s := range subs {
			s.mu.Lock()
			if now.After(s.expires) {
				gone = append(gone, s)
			}
			s.mu.Unlock()
		}
	}
	m.mu.Unlock()
	for _, s := range gone {
		m.remove(s)
	}
}

func subExpiry(r *proxy.Request) int {
	exp := r.In.Expires()
	switch {
	case exp < 0:
		return 3600
	case exp == 0:
		return 0
	case exp < 60:
		return 60
	case exp > 86400:
		return 86400
	}
	return exp
}

// subscribe accepts a subscription to the subscriber's own mailbox.
func (t *TAS) subscribe(r *proxy.Request) {
	s := t.servedOf(r)
	account := r.Out.RequestURI
	if u, err := sip.ParseURI(account); err == nil {
		account = u.AOR()
	}
	if t.Key(account) != s.key {
		r.Reply(403, "Forbidden (not your mailbox)", nil)
		return
	}
	exp := subExpiry(r)
	d := t.uasDialog(r, "mwi")
	sub := &mwiSub{d: d, key: s.key, account: account, expires: time.Now().Add(time.Duration(exp) * time.Second)}
	d.onSub = func(rr *proxy.Request) { t.refresh(rr, sub) }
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
			t.notify(sub, "terminated;reason=timeout")
			d.end("tas")
		}()
		return
	}
	t.mwi.add(sub)
	go t.notify(sub, "")
}

// refresh handles a re-SUBSCRIBE (Expires 0 ends the subscription).
func (t *TAS) refresh(r *proxy.Request, sub *mwiSub) {
	exp := subExpiry(r)
	resp := r.Response(200, "OK")
	resp.Add(sip.HdrContact, sub.d.contact)
	resp.Add(sip.HdrExpires, strconv.Itoa(exp))
	r.Send(resp)
	if exp == 0 {
		go func() {
			t.notify(sub, "terminated;reason=timeout")
			t.mwi.remove(sub)
		}()
		return
	}
	sub.mu.Lock()
	sub.expires = time.Now().Add(time.Duration(exp) * time.Second)
	sub.mu.Unlock()
	go t.notify(sub, "")
}

// MessageSummary is the RFC 3842 body for a mailbox.
func MessageSummary(account string, newMsgs, old int) string {
	waiting := "no"
	if newMsgs > 0 {
		waiting = "yes"
	}
	return fmt.Sprintf("Messages-Waiting: %s\r\nMessage-Account: %s\r\nVoice-Message: %d/%d (0/0)\r\n", waiting, account, newMsgs, old)
}

// notify sends the mailbox state on one subscription.
func (t *TAS) notify(sub *mwiSub, state string) {
	if state == "" {
		sub.mu.Lock()
		left := int(time.Until(sub.expires).Seconds())
		sub.mu.Unlock()
		if left < 0 {
			left = 0
		}
		state = "active;expires=" + strconv.Itoa(left)
	}
	newMsgs, old := t.Boxes.Counts(sub.key)
	body := MessageSummary(sub.account, newMsgs, old)
	if t.faxEnabled() {
		// Received faxes are the fax-message class (RFC 3842).
		if nf, of := t.Faxes.Counts(sub.key); nf+of > 0 {
			if nf > 0 && newMsgs == 0 {
				body = strings.Replace(body, "Messages-Waiting: no", "Messages-Waiting: yes", 1)
			}
			body += fmt.Sprintf("Fax-Message: %d/%d\r\n", nf, of)
		}
	}
	m := sub.d.request(sip.MethodNotify)
	m.Add(sip.HdrEvent, "message-summary")
	m.Add(sip.HdrSubscriptionState, state)
	m.SetBody("application/simple-message-summary", []byte(body))
	resp, err := sub.d.send(m, 10*time.Second)
	switch {
	case err != nil:
		t.Log.Debug("MWI NOTIFY failed", "subscriber", sub.key, "err", err)
	case resp.StatusCode == 481 || resp.StatusCode == 404 || resp.StatusCode == 410:
		t.mwi.remove(sub)
	}
}

// notifyMWI tells every subscription of a mailbox about a change.
func (t *TAS) notifyMWI(key string) {
	if !config.On(t.Cfg().TAS.Voicemail.MWI) {
		return
	}
	for _, s := range t.mwi.of(key) {
		go t.notify(s, "")
	}
}
