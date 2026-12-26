package tas

import (
	"errors"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
)

// A diverted call is a call the diverting user makes: the forwarded leg
// is theirs, and so is its cost. The S-CSCF routes the retargeted request
// as originating for them (originating-cdiv, TS 24.229 §5.4.3.3) without
// sending it through the TAS's originating services again, so the TAS
// applies what those would before it diverts: outgoing call barring (TS
// 24.611; as in TS 22.082 and TS 22.088, a user may not forward calls to
// a number they are barred from calling), the account's permission to
// call outside the network and the rating program's credit authorisation.

// forwardRefusal says why a subscriber may not forward calls to a target
// URI ("" when they may). It is checked when forwarding is set, over Ut
// or with a service code, and again when a call is diverted.
func (t *TAS) forwardRefusal(key string, svc Services, to string) string {
	dialled := Dialled(to)
	if why := t.outgoingBarred(svc.Barring, to, dialled); why != "" {
		return "outgoing calls barred: " + why
	}
	if _, class := t.destination(dialled); !class.Local() {
		if allowed, _ := t.accountPolicy(t.AccountNumber(key)); !allowed {
			return "calls outside the network not allowed"
		}
	}
	return ""
}

// newForwardingAllowed checks the forwarding targets a change (over Ut)
// sets: those it leaves as they were are not checked again, so a target
// set before the subscriber's barring changed does not block unrelated
// changes (it is checked when a call is diverted). One only rewritten as
// every saved target is (normalizeForwarding) is left as it was.
func (t *TAS) newForwardingAllowed(key string, before Forwarding, after Services) error {
	n := NumberingOf(t.Cfg())
	f := after.Forwarding
	for _, c := range []struct{ was, now string }{{before.Unconditional, f.Unconditional}, {before.Busy, f.Busy},
		{before.NoAnswer, f.NoAnswer}, {before.NotReachable, f.NotReachable}} {
		if c.now == "" || c.now == "voicemail" || c.now == c.was || c.now == n.PlusTarget(c.was) {
			continue
		}
		if why := t.forwardRefusal(key, after, t.targetURI(c.now)); why != "" {
			return errors.New("calls cannot be forwarded to " + c.now + " (" + why + ")")
		}
	}
	return nil
}

// forwardAllowed reports whether the served user's call may be diverted
// to a target URI now. When the forwarded leg is charged it holds the
// rating program's authorisation, which settles with the call. A refusal
// is not announced to the caller, who is not the one refused: the call
// then goes on as if forwarding were not set (the phone rings, or the
// caller hears busy or no answer).
func (t *TAS) forwardAllowed(r *proxy.Request, s served, to string) bool {
	svc, _ := t.Services(s.key)
	if why := t.forwardRefusal(s.key, svc, to); why != "" {
		t.Emit("tas.cdiv", "tas", s.key, "Call not forwarded to "+speakTarget(to)+" ("+why+")", nil)
		return false
	}
	target, class := t.destination(Dialled(to))
	if class.Local() {
		return true
	}
	if _, charge := t.accountPolicy(t.AccountNumber(s.key)); !charge {
		return true
	}
	if no := t.authorize(r, s, target); no != nil {
		t.Emit("tas.cdiv", "tas", s.key, "Call not forwarded to +"+target+" (not authorised by rating: "+no.text+")", nil)
		return false
	}
	return true
}
