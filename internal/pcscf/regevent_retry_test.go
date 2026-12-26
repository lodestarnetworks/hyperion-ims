package pcscf

import (
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// CORE-R1: when the S-CSCF ends the P-CSCF's reg event subscription
// because a NOTIFY in it was answered 481 (it came from a core node this
// node did not count as core yet), the P-CSCF forgets it and subscribes
// again later, waiting longer each time; never for another dialog's
// NOTIFY, and never while a subscription is in place.
func TestRegEventRetry(t *testing.T) {
	first, most := RegRetryMin, RegRetryMax
	RegRetryMin, RegRetryMax = time.Hour, 4*time.Hour // no attempt fires during the test
	t.Cleanup(func() { RegRetryMin, RegRetryMax = first, most })
	p := routeTestPCSCF(t)
	u := &UE{IMPI: "alice@ims.test", ContactKey: "alice@198.51.100.7:5070", Src: netip.MustParseAddrPort("198.51.100.7:5070"),
		ServiceRoute: []string{"<sip:orig@s.test:6060;lr>"}, Expires: time.Now().Add(time.Hour), Subscribed: true,
		RegDialog: &regDialog{CallID: "reg-1", Tag: "ours"}}
	p.ues.byIP[u.Src.Addr()] = []*UE{u}
	p.ues.byContact[u.ContactKey] = u
	p.ues.regDialogs["reg-1"] = u
	t.Cleanup(func() {
		p.ues.mu.Lock()
		if u.regRetry != nil {
			u.regRetry.Stop()
		}
		p.ues.mu.Unlock()
	})
	notify := func(callID, tag string) *sip.Message {
		m := &sip.Message{Method: sip.MethodNotify, RequestURI: "sip:p.test:5060"}
		m.Add(sip.HdrCallID, callID)
		m.Add(sip.HdrTo, "<sip:p.test:5060>;tag="+tag)
		return m
	}
	state := func() (dialog bool, retry bool, backoff time.Duration) {
		p.ues.mu.RLock()
		defer p.ues.mu.RUnlock()
		return u.RegDialog != nil, u.regRetry != nil, u.regBackoff
	}

	p.lostRegDialog(notify("reg-1", "theirs"))
	p.lostRegDialog(notify("reg-2", "ours"))
	if dialog, retry, _ := state(); !dialog || retry {
		t.Fatal("a NOTIFY of another dialog ended the subscription")
	}
	p.lostRegDialog(notify("reg-1", "ours"))
	dialog, retry, backoff := state()
	if dialog || !retry || backoff != 2*time.Hour || p.ues.regDialogs["reg-1"] != nil {
		t.Fatalf("after the refused NOTIFY: dialog %v, retry %v, next wait %v", dialog, retry, backoff)
	}
	// One attempt at a time; the waits double up to the most.
	p.ues.mu.Lock()
	p.retryRegLocked(u)
	if u.regBackoff != 2*time.Hour {
		t.Fatalf("a second attempt set up while one waits: next wait %v", u.regBackoff)
	}
	for _, want := range []time.Duration{4 * time.Hour, 4 * time.Hour} {
		u.regRetry.Stop()
		u.regRetry = nil
		p.retryRegLocked(u)
		if u.regBackoff != want {
			t.Fatalf("next wait %v, want %v", u.regBackoff, want)
		}
	}
	// None while a subscription is in place, or once the registration has gone.
	u.regRetry.Stop()
	u.regRetry = nil
	u.RegDialog = &regDialog{CallID: "reg-3", Tag: "ours"}
	p.retryRegLocked(u)
	held := u.regRetry
	u.RegDialog = nil
	delete(p.ues.byContact, u.ContactKey)
	p.retryRegLocked(u)
	gone := u.regRetry
	p.ues.mu.Unlock()
	if held != nil || gone != nil {
		t.Fatal("an attempt set up with a subscription in place or for a registration that has gone")
	}

	for code, want := range map[int]bool{403: true, 404: true, 408: true, 480: true, 481: true, 500: true, 503: true, 405: false, 489: false, 501: false} {
		if got := regRetryable(code); got != want {
			t.Errorf("SUBSCRIBE answered %d: tried again = %v, want %v", code, got, want)
		}
	}
}
