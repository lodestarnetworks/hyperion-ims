package accounts

import (
	"bytes"
	"strings"
	"sync"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// A call can reach this function more than once with the same Call-ID
// and caller's tag, and so on the same leg: a call the network forks (RFC
// 3261 §16.6), such as a flexible alerting group ringing several accounts
// at once or one after another (TS 24.239), arrives once for each account
// it rings, and its requests are handled side by side. They share the
// leg's record, its dialogs and its media anchor, which no Record-Route
// parameter has to tell apart (an older node of the cluster sees the same
// ;acc=t). The leg ends when the last of them fails with the leg
// unanswered, not when the first does: the others may still be ringing,
// or one of them answered, and its ACK, subsequent requests and media go
// on in the leg.

// dataForks is the call table's item counting a leg's requests (forks).
const dataForks = "acc_forks"

// forks counts the requests of a call leg still being handled. When the
// last fails with the leg unanswered, the leg is closing: it ends with
// that request's final response, and a request that arrives meanwhile
// starts it again.
type forks struct {
	pending    int
	closing    bool
	code       int
	reason, by string
}

// joinTries bounds how often a request starts its leg again because the
// leg it found was closing.
const joinTries = 4

// joinLeg starts the call leg of an INVITE (newCall), or joins the one
// another request of the call started. It replies and reports false when
// the request takes no part in it (join).
func (a *Accounts) joinLeg(r *proxy.Request, newCall func() *calls.Call) bool {
	switch a.join(newCall) {
	case 0:
		return true
	case 482:
		r.Reply(482, "Loop Detected (the call is answered)", nil)
	default:
		r.Reply(500, "Server Internal Error", nil)
	}
	return false
}

// join is joinLeg without the reply: 0 when the request takes part in the
// leg, 482 when the leg is answered already (a fork arriving after another
// was answered, which its forking proxy cancels anyway, RFC 3261 §16.7
// step 10, or a request merged with the one answered, §8.2.2.2), 500 when
// it kept finding the leg closing.
func (a *Accounts) join(newCall func() *calls.Call) int {
	for range joinTries {
		c := a.Calls.Start(newCall())
		joined, answered := false, false
		var ending forks
		a.Calls.Update(c.Key, func(x *calls.Call) {
			if x != c {
				return // ended and started again meanwhile
			}
			f, _ := x.Data[dataForks].(*forks)
			if f == nil {
				f = &forks{}
				x.Data[dataForks] = f
			}
			switch {
			case f.closing:
				ending = *f
			case !x.Answered.IsZero():
				answered = true
			default:
				f.pending++
				joined = true
			}
		})
		switch {
		case joined:
			return 0
		case answered:
			return 482
		case ending.closing:
			// Ended by its last request, which may not have got to it yet.
			a.Calls.End(c.Key, ending.code, ending.reason, ending.by)
		}
	}
	return 500
}

// leaveLeg ends a request's part in its call leg (joinLeg), with its final
// response (code and reason) and who ended it (by). The last request of a
// leg that was not answered ends the leg.
func (a *Accounts) leaveLeg(key string, code int, reason, by string) {
	var end forks
	a.Calls.Update(key, func(c *calls.Call) {
		f, _ := c.Data[dataForks].(*forks)
		if f == nil {
			f = &forks{}
			c.Data[dataForks] = f
		}
		if f.pending > 0 {
			f.pending--
		}
		if f.pending == 0 && !f.closing && c.Answered.IsZero() && code/100 != 2 {
			f.closing, f.code, f.reason, f.by = true, code, reason, by
			end = *f
		}
	})
	if end.closing {
		a.Calls.End(key, end.code, end.reason, end.by)
	}
}

// answeredBy records, when a 2xx (resp) answers a call leg that the
// network forked to several accounts, the account of the phone that
// answered as the leg's callee: its number (as a call record holds it)
// and username.
func (a *Accounts) answeredBy(key string, resp *sip.Message, number, user string) {
	tag := resp.ToTag()
	if tag == "" {
		return
	}
	callee := sip.UKNumber(sip.PlusIdentity(number))
	a.Calls.Update(key, func(c *calls.Call) {
		if c.ToTag == tag {
			c.Callee, c.UE = callee, user
		}
	})
}

// dataMedia is the call table's item holding what the forks of a call leg
// share of its media anchoring besides the anchor itself (forkMedia).
const dataMedia = "acc_media"

// forkMedia is what the forks of a call leg share of its media anchoring:
// the caller's offer as one of them passed it through the anchor, which
// the others forward as the anchor gave it back (passOffer), and the
// session descriptions of the callees in the dialogs of the leg
// (answerMedia). Its lock has the forks pass them through the anchor one
// at a time.
type forkMedia struct {
	mu sync.Mutex
	// offer is the caller's offer as the forks forward it, and anchored
	// what the anchor gave back for it.
	offer, anchored []byte
	// answers holds what the caller was given through the anchor in each
	// dialog, by the callee's tag (at most maxDialogTags).
	answers map[string][]byte
	// own holds, by its tag, the early answer to the caller's offer each
	// callee wrote, or its answer to a later offer of the caller in its
	// early dialog (moved): at most maxDialogTags of them, until the leg is
	// answered. took is the tag of the callee whose session description
	// the anchor took last: "" when none has passed it.
	own  map[string][]byte
	took string
}

// lock takes the forks' lock, and returns what releases it. The leg of a
// nil forkMedia has ended: there is nothing to lock.
func (fm *forkMedia) lock() (unlock func()) {
	if fm == nil {
		return func() {}
	}
	fm.mu.Lock()
	return fm.mu.Unlock
}

// forkMediaOf is a live call leg's forkMedia, made for its first fork
// (nil when the leg has ended).
func (a *Accounts) forkMediaOf(key string) *forkMedia {
	var fm *forkMedia
	a.Calls.Update(key, func(c *calls.Call) {
		fm, _ = c.Data[dataMedia].(*forkMedia)
		if fm == nil {
			fm = &forkMedia{}
			c.Data[dataMedia] = fm
		}
	})
	return fm
}

// passOffer gives a fork's offer as the leg's anchor carries it: pass
// sends it through the anchor once for all the forks that forward the
// same offer (byte for byte), and the forks after the first forward what
// the anchor gave back to it. Passing the offer again would have the
// anchor start a new offer to the phones and, with SDES (RFC 4568),
// forget the keys it offered the phones of the forks before: an SRTP
// phone of an earlier fork that answered would get media it cannot
// decrypt, or none in SRTP at all. Passed once, the phones of every fork
// are offered one set of keys (SecureOffer), as the several phones of
// one account are, and the anchor holds the key of whichever answers. A
// fork whose offer differs (a forking proxy changed it for that fork) is
// passed anew: the anchor goes on with that offer, the phones it offers
// SRTP from then on get new keys, and an SRTP phone of an earlier fork
// that answers still gets no audio.
func (fm *forkMedia) passOffer(offer []byte, pass func(offer []byte) ([]byte, error)) ([]byte, error) {
	if fm == nil {
		return pass(offer)
	}
	fm.mu.Lock()
	defer fm.mu.Unlock()
	if fm.anchored != nil && bytes.Equal(fm.offer, offer) {
		return bytes.Clone(fm.anchored), nil
	}
	out, err := pass(offer)
	if err == nil {
		fm.offer, fm.anchored = bytes.Clone(offer), bytes.Clone(out)
	}
	return out, err
}

// passed, moved, answerIn, retake and answered are called with the forks'
// lock held (lock); passOffer takes it itself.

// passed notes a session description of a callee (tag: its tag) that
// passed the anchor: given is what the caller was given for it (nil when
// the anchor failed), and own, for an early answer to the caller's offer,
// that answer as the callee wrote it (retake).
func (fm *forkMedia) passed(tag string, given, own []byte) {
	if fm == nil || tag == "" {
		return
	}
	fm.took = tag
	keepTagged(&fm.answers, tag, given)
	keepTagged(&fm.own, tag, own)
}

// keepTagged keeps a body (not nil) by a callee's tag, up to maxDialogTags
// of them.
func keepTagged(m *map[string][]byte, tag string, body []byte) {
	if body == nil {
		return
	}
	if *m == nil {
		*m = map[string][]byte{}
	}
	if _, ok := (*m)[tag]; ok || len(*m) < maxDialogTags {
		(*m)[tag] = bytes.Clone(body)
	}
}

// answerIn is what the caller was given in the dialog of a callee's tag,
// or nil.
func (fm *forkMedia) answerIn(tag string) []byte {
	if fm == nil {
		return nil
	}
	return bytes.Clone(fm.answers[tag])
}

// retake is for the 2xx with no session description of the callee whose
// dialog the leg goes on in (tag): its early answer, when the anchor took
// another callee's description after it, to pass through the anchor
// again; nil when the anchor took that callee's own last, when an offer of
// that callee superseded its early answer (moved), or when what the anchor
// took last is not known.
func (fm *forkMedia) retake(tag string) []byte {
	if fm == nil || fm.took == "" || fm.took == tag {
		return nil
	}
	return fm.own[tag]
}

// answered notes that a 2xx answered the leg: no early answer is taken
// again after it.
func (fm *forkMedia) answered() {
	if fm != nil {
		fm.own = nil
	}
}

// moved notes an offer and answer in the dialog of a callee of the leg
// (callee: its tag), in a subsequent request and its 2xx, that passed the
// anchor (inDialog): the anchor took that callee's description last, and
// a 2xx with none from another callee takes that one's early answer again
// (retake). When the callee answered an offer of the caller (in a PRACK,
// RFC 3262 §5, or an UPDATE, RFC 3311 §5.2), answer is its answer, which
// replaces the early answer kept for it. When the offer was the callee's,
// answer is nil: the early answer that offer superseded is dropped, never
// to be taken again.
func (fm *forkMedia) moved(callee string, answer []byte) {
	if fm == nil {
		return
	}
	fm.took = callee
	if _, ok := fm.own[callee]; ok && answer != nil {
		fm.own[callee] = bytes.Clone(answer)
		return
	}
	delete(fm.own, callee)
}

// answeredTag is the callee's tag of the dialog that answered a live call
// leg (its first 2xx), and false while no dialog has (or none with a tag).
func (a *Accounts) answeredTag(key string) (string, bool) {
	tag := ""
	a.Calls.Update(key, func(c *calls.Call) {
		if !c.Answered.IsZero() {
			tag = c.ToTag
		}
	})
	return tag, tag != ""
}

// carriesLeg reports whether a request or ACK in a call leg's dialogs (m)
// is in the dialog the call goes on in: any of them while the leg is
// unanswered, and once it is, only the dialog that answered it. Forks
// that answered at once each set up a dialog with the caller, which
// acknowledges every 2xx and ends those it does not keep with a BYE (RFC
// 3261 §13.2.2.4). The callee side of m is its To tag when the caller
// sent it (toCallee), its From tag when a callee did.
func (a *Accounts) carriesLeg(key string, m *sip.Message, toCallee bool) bool {
	tag, answered := a.answeredTag(key)
	if !answered {
		return true
	}
	callee := m.FromTag()
	if toCallee {
		callee = m.ToTag()
	}
	return callee == tag
}

// dropSDP removes a message's session description.
func dropSDP(m *sip.Message) {
	if strings.HasPrefix(m.ContentType(), "multipart/") {
		m.SetSDP(nil)
		return
	}
	m.SetBody("", nil)
}
