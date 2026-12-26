package accounts

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/metrics"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// A phone's SUBSCRIBE (message waiting, RFC 3842; a busy lamp's dialog
// state, RFC 4235) and REFER (whose implicit subscription has its own
// dialog, RFC 3515 §2.4.4) set up dialogs this function relays like a
// call's: NOTIFYs to the subscriber, refreshes to the notifier. They have
// no call leg, so they are kept here, by leg, Call-ID and subscriber's
// tag, for as long as the subscription lasts.

const (
	// subDefault is how long a subscription lasts when its request and
	// answer say nothing: the default of message-summary and dialog (RFC
	// 3842 §4.2, RFC 4235 §3.4), and what REFER's subscription is kept.
	subDefault = time.Hour
	subMax     = 24 * time.Hour
	// subGrace keeps a subscription past its expiry for the NOTIFY that
	// ends it and a late refresh.
	subGrace = 2 * time.Minute
	// The bounds when accounts.subscriptions says nothing: all of the
	// subscriptions, and an account's on each leg (add).
	maxSubscriptions        = config.DefaultAccountSubscriptions
	maxAccountSubscriptions = config.DefaultAccountSubscriptionsPerAccount
)

// subLifetime is how long a subscription lasts for an Expires value (-1
// when there is none).
func subLifetime(expires int) time.Duration {
	switch {
	case expires < 0:
		return subDefault
	case time.Duration(expires)*time.Second > subMax:
		return subMax
	}
	return time.Duration(expires) * time.Second
}

func subKey(leg, callID, tag string) string { return leg + "|" + callID + "|" + tag }

func (ds *dialogSet) setExpiry(t time.Time) {
	ds.mu.Lock()
	ds.expires = t
	ds.mu.Unlock()
}

func (ds *dialogSet) expiry() time.Time {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	return ds.expires
}

func (ds *dialogSet) answeredNone() bool {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	return len(ds.callees) == 0
}

// confirmed reports whether a 2xx accepted the request that set the
// dialogs up (a NOTIFY sent before it does not).
func (ds *dialogSet) confirmed() bool {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	for _, p := range ds.callees {
		if p.confirmed {
			return true
		}
	}
	return false
}

// subscriptions holds the subscription dialogs this function relays.
type subscriptions struct {
	mu sync.Mutex
	m  map[string]*dialogSet
	// byUser holds each account's subscriptions by leg (poolOf): its
	// phones' own, and the network's towards them.
	byUser map[string]map[string]*dialogSet
	// limits gives the bounds in effect, accounts.subscriptions (nil: the
	// defaults); capped counts the subscriptions refused or evicted at
	// them, by leg, bound (account, total) and action (evicted, refused).
	limits func() (total, perAccount int)
	capped *metrics.Vec
}

// poolOf is the share of the table a subscription's bound counts it in:
// its account's, on its leg. What the network sets up towards an
// account's phones (leg t, which anyone who can call the number can
// start) never takes the place of what the phones set up themselves (leg
// o: their message waiting, their busy lamps).
func poolOf(ds *dialogSet) string { return ds.user + "|" + ds.leg }

func (s *subscriptions) bounds() (total, perAccount int) {
	if s.limits != nil {
		total, perAccount = s.limits()
	}
	if total <= 0 {
		total = maxSubscriptions
	}
	if perAccount <= 0 {
		perAccount = maxAccountSubscriptions
	}
	return total, perAccount
}

func (s *subscriptions) count(leg, bound, action string) {
	if s.capped != nil {
		s.capped.With(leg, bound, action).Inc()
	}
}

// add keeps a new subscription, in place of one with the same key. It
// reports false, refusing it, when the table is full of live
// subscriptions, or when the network's share towards an account (leg t)
// is full of ones a 2xx accepted. At the bound of the account's share on
// the new one's leg (poolOf), expired ones go first, then the one ending
// soonest that no 2xx accepted yet: one still being set up, which its
// subscriber can send again. When a 2xx accepted them all, a new one of
// the account's own phones (leg o) takes the place of their own ending
// soonest. Only those phones, authenticated with the account's password,
// set up that share, so its evictions help no outsider; and a phone that
// subscribes to an event again without ending its old subscription, or
// that has more busy lamps than the share holds, goes on getting its new
// subscriptions rather than a 503 until the old ones expire (up to a day).
func (s *subscriptions) add(ds *dialogSet, now time.Time) bool {
	key := subKey(ds.leg, ds.callID, ds.callerTag)
	total, perAccount := s.bounds()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m, s.byUser = map[string]*dialogSet{}, map[string]map[string]*dialogSet{}
	}
	if old := s.m[key]; old != nil {
		s.removeLocked(key, old)
	}
	if len(s.m) >= total {
		s.sweepLocked(now)
		if len(s.m) >= total {
			s.count(ds.leg, "total", "refused")
			return false
		}
	}
	pool := poolOf(ds)
	if mine := s.byUser[pool]; len(mine) >= perAccount {
		for k, x := range mine {
			if now.After(x.expiry()) {
				s.removeLocked(k, x)
			}
		}
		if len(mine) >= perAccount {
			soonest := soonestOf(mine, false)
			if soonest == "" && ds.leg == "o" {
				soonest = soonestOf(mine, true)
			}
			if soonest == "" {
				s.count(ds.leg, "account", "refused")
				return false
			}
			s.removeLocked(soonest, mine[soonest])
			s.count(ds.leg, "account", "evicted")
		}
	}
	mine := s.byUser[pool]
	if mine == nil {
		mine = map[string]*dialogSet{}
		s.byUser[pool] = mine
	}
	s.m[key] = ds
	mine[key] = ds
	return true
}

// soonestOf is the key of the subscription of a share that ends soonest,
// among those no 2xx accepted yet, or among them all (accepted), or "".
func soonestOf(share map[string]*dialogSet, accepted bool) string {
	soonest, first := "", time.Time{}
	for k, x := range share {
		if !accepted && x.confirmed() {
			continue
		}
		if e := x.expiry(); soonest == "" || e.Before(first) {
			soonest, first = k, e
		}
	}
	return soonest
}

// get returns a live subscription, forgetting it once it has expired.
func (s *subscriptions) get(key string, now time.Time) *dialogSet {
	s.mu.Lock()
	defer s.mu.Unlock()
	ds := s.m[key]
	if ds != nil && now.After(ds.expiry()) {
		s.removeLocked(key, ds)
		return nil
	}
	return ds
}

// remove forgets a subscription (unless another took its key).
func (s *subscriptions) remove(ds *dialogSet) {
	key := subKey(ds.leg, ds.callID, ds.callerTag)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m[key] == ds {
		s.removeLocked(key, ds)
	}
}

func (s *subscriptions) removeLocked(key string, ds *dialogSet) {
	delete(s.m, key)
	pool := poolOf(ds)
	if mine := s.byUser[pool]; mine != nil {
		delete(mine, key)
		if len(mine) == 0 {
			delete(s.byUser, pool)
		}
	}
}

// sweep forgets the subscriptions that have expired. The lock is let go
// by a deferred call: the sweep's round recovers from a panic in it.
func (s *subscriptions) sweep(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(now)
}

func (s *subscriptions) sweepLocked(now time.Time) {
	for k, ds := range s.m {
		if now.After(ds.expiry()) {
			s.removeLocked(k, ds)
		}
	}
}

// has reports whether a dialog's record is kept here.
func (s *subscriptions) has(ds *dialogSet) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[subKey(ds.leg, ds.callID, ds.callerTag)] == ds
}

func (s *subscriptions) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

// subscribes reports whether a request sets up a subscription's dialog,
// or a usage of the dialog it is sent in (RFC 5057 §5).
func subscribes(method string) bool {
	return method == sip.MethodSubscribe || method == sip.MethodRefer
}

// subExpires is how long a subscription a SUBSCRIBE or REFER (req) set up
// or refreshed lasts, as its 2xx says (RFC 6665 §4.1.2.1), else as the
// request asked: -1 when neither says (REFER's implicit subscription, RFC
// 3515 §2.4.4, until its NOTIFY ends it).
func subExpires(req, resp *sip.Message) int {
	if exp := resp.Expires(); exp >= 0 {
		return exp
	}
	return req.Expires()
}

// subscribe keeps the subscription dialog a SUBSCRIBE or REFER sets up as
// it is forwarded, from the request's Expires and then its 2xx's (RFC 6665
// §4.1.2.1), with the callee tags its 2xx responses show. It replies 503
// and returns false when there is no room for it (add).
func (a *Accounts) subscribe(r *proxy.Request, ds *dialogSet) bool {
	now := time.Now()
	ds.setExpiry(now.Add(subLifetime(r.In.Expires()) + subGrace))
	if !a.subs.add(ds, now) {
		a.refuse("request", refusedCapped, r.In)
		r.Reply(503, "Service Unavailable (too many subscriptions)", []sip.Header{{Name: sip.HdrRetryAfter, Value: "60"}})
		return false
	}
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if resp.StatusCode/100 == 2 {
			a.noteAnswer(ds, b, resp)
			ds.setExpiry(time.Now().Add(subLifetime(subExpires(r.In, resp)) + subGrace))
		}
		if prev != nil {
			return prev(b, resp)
		}
		return true
	}
	prevDone := r.OnDone
	r.OnDone = func(final *sip.Message) {
		// Refused, and no NOTIFY set a dialog up meanwhile.
		if (final == nil || final.StatusCode/100 != 2) && ds.answeredNone() {
			a.subs.remove(ds)
		}
		if prevDone != nil {
			prevDone(final)
		}
	}
	return true
}

// keepUsage keeps a subscription that a REFER or SUBSCRIBE sent inside a
// call's dialog set up or refreshed, and with it the dialog's record, for
// as long as it lasts: the call may end first, and the subscription's
// NOTIFYs still go through (RFC 3515 §2.4.4, RFC 5057 §5). The call's
// record serves while the call lasts. When the table is full it is not
// kept, and the subscription ends with the call.
func (a *Accounts) keepUsage(ds *dialogSet, req, resp *sip.Message) {
	now := time.Now()
	if until := now.Add(subLifetime(subExpires(req, resp)) + subGrace); until.After(ds.expiry()) {
		ds.setExpiry(until)
	}
	if a.subs.has(ds) {
		return
	}
	if !a.subs.add(ds, now) {
		a.refuse("response", refusedCapped, resp)
	}
}

// notified keeps a subscription for as long as a NOTIFY says it lasts
// (Subscription-State, RFC 6665 §8.2.3): until its expires parameter, or a
// little longer once terminated.
func (ds *dialogSet) notified(m *sip.Message) {
	state := m.Get(sip.HdrSubscriptionState)
	value, params, _ := strings.Cut(state, ";")
	if strings.EqualFold(strings.TrimSpace(value), "terminated") {
		ds.setExpiry(time.Now().Add(subGrace))
		return
	}
	for _, p := range strings.Split(params, ";") {
		name, v, _ := strings.Cut(p, "=")
		if strings.EqualFold(strings.TrimSpace(name), "expires") {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
				ds.setExpiry(time.Now().Add(subLifetime(n) + subGrace))
			}
		}
	}
}
