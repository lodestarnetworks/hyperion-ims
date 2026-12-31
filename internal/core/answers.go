package core

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Several phones can answer one INVITE that was forked on its way, each with a
// tag of its own. The caller acknowledges every answer, keeps one and hangs up the
// others (RFC 3261 §13.2.2.4). A leg ends with the last of its answers. Until then
// it goes on with the first one, and its relay has the audio of that one alone.
// When the caller hangs up the first and keeps another, the leg goes on with that.
//
// An emergency call's leg ends with any hang-up, as it always has.

// DataAnswers is the call table's item with the answers of a leg, the one that the
// leg goes on with first (Answers).
const DataAnswers = "answers"

// Answers are the answers of a leg. A slice in the table is never changed: readers
// may hold it.
type Answers []answer

type answer struct {
	tag    string
	at     time.Time     // when it came, on this node
	acked  bool          // the caller has acknowledged it, so it keeps it or hangs it up
	over   bool          // hung up. The other party may do so in the same moment
	dialog *proxy.Dialog // nil for one that another node has told of
}

const maxAnswers = 16 // more than a call has

// ackWait is how long the ACK of an answer can be on its way. A phone that keeps the
// second of two answers acknowledges it and hangs up the first at the same moment,
// and either can be here first.
const ackWait = time.Second

// Tags are the tags of the answers.
func (a Answers) Tags() (tags []string) {
	for _, x := range a {
		tags = append(tags, x.tag)
	}
	return tags
}

// AnswersOf are answers that another node has told of.
func AnswersOf(tags []string) (a Answers) {
	for _, tag := range tags {
		a = append(a, answer{tag: tag})
	}
	return a
}

// of is the place of the answer whose dialog a message is in, or -1.
func (a Answers) of(m *sip.Message) int {
	return slices.IndexFunc(a, func(x answer) bool { return x.tag == m.ToTag() || x.tag == m.FromTag() })
}

func (e *Env) answers(key string) Answers {
	a, _ := e.Calls.Value(key, DataAnswers).(Answers)
	return a
}

// noteAnswer adds an answer to a leg's. It reports whether the leg had others.
func noteAnswer(c *calls.Call, x answer) bool {
	a, _ := c.Data[DataAnswers].(Answers)
	if x.tag == "" || c.Emergency || len(a) >= maxAnswers || slices.Contains(a.Tags(), x.tag) {
		return false
	}
	c.Data[DataAnswers] = append(slices.Clip(a), x)
	return len(a) > 0
}

// InAnswer reports whether a request of a leg's call is in the dialog of one of its
// answers, and that one has not been hung up.
func (e *Env) InAnswer(key string, m *sip.Message) bool {
	a := e.answers(key)
	i := a.of(m)
	return i >= 0 && !a[i].over
}

// OtherAnswer reports whether a request of a leg's call is in the dialog of another
// answer than the one that the leg goes on with.
func (e *Env) OtherAnswer(key string, m *sip.Message) bool { return e.answers(key).of(m) > 0 }

// AnsweredBefore reports whether a leg went on with another answer already when a
// phone with this tag answered.
func (e *Env) AnsweredBefore(key, tag string) bool {
	_, other := e.otherThan(key, tag)
	return other
}

// otherThan is the tag of the answer that a leg goes on with, when it is another one
// than tag.
func (e *Env) otherThan(key, tag string) (first string, other bool) {
	if a := e.answers(key); len(a) > 0 && tag != "" && a[0].tag != tag {
		return a[0].tag, true
	}
	return "", false
}

// Acknowledged notes the ACK of an answer when a leg has several.
func (e *Env) Acknowledged(key string, ack *sip.Message) {
	if i := e.answers(key).of(ack); i > 0 {
		e.Calls.Update(key, func(c *calls.Call) {
			a, _ := c.Data[DataAnswers].(Answers)
			if i := a.of(ack); i >= 0 && !a[i].acked {
				a = slices.Clone(a)
				a[i].acked = true
				c.Data[DataAnswers] = a
			}
		})
	}
}

// HungUp notes a BYE in a leg's call, and reports whether the leg ends with it. It
// does not when another answer is up. One that the caller has not acknowledged is
// none that it keeps, and left has those when the leg ends. A BYE whose tags are
// those of no answer ends the leg: a party that writes a wrong tag must be able to
// hang up.
func (e *Env) HungUp(key string, bye *sip.Message) (ends bool, left []*proxy.Dialog) {
	for e.undecided(key, bye) {
		time.Sleep(5 * time.Millisecond)
	}
	ends = true
	next := ""
	e.Calls.Update(key, func(c *calls.Call) {
		a, _ := c.Data[DataAnswers].(Answers)
		i := a.of(bye)
		if i < 0 {
			return
		}
		a = slices.Clone(a)
		a[i].over = true
		if i == 0 {
			kept := slices.IndexFunc(a, answer.kept)
			if kept < 0 {
				for _, x := range a[1:] {
					if !x.over && x.dialog != nil {
						left = append(left, x.dialog)
					}
				}
				return
			}
			a[0], a[kept] = a[kept], a[0]
			c.ToTag, next = a[0].tag, a[0].tag
			if a[0].dialog != nil {
				c.Data["dialog"] = a[0].dialog
			}
		}
		c.Data[DataAnswers], ends = a, false
	})
	if ml := e.MediaLegOf(key); ml != nil && next != "" {
		ml.goOnWith(next)
	}
	return ends, left
}

// kept reports whether an answer is one that the caller keeps, as far as is known.
func (x answer) kept() bool { return x.acked && !x.over }

// undecided reports whether it is to be seen yet that the caller keeps another
// answer than the one that a BYE is for, which its leg goes on with (ackWait).
func (e *Env) undecided(key string, bye *sip.Message) bool {
	a := e.answers(key)
	return a.of(bye) == 0 && !slices.ContainsFunc(a[1:], answer.kept) &&
		slices.ContainsFunc(a[1:], func(x answer) bool { return !x.over && time.Since(x.at) < ackWait })
}

// ---------------------------------------------------------------- their audio

// answerSDP is an answer as a leg's anchor took it: what the phone wrote, and what
// the caller was given for it.
type answerSDP struct {
	own, given []byte
	signal     netip.Addr
}

// PassResponse passes the session description of a response to a leg's INVITE
// through the anchor (PassFrom) and puts what comes back into the response. On an
// error the response keeps its own.
//
// The description of another phone than the one that answered first would move the
// audio to that phone. It does not reach the anchor, and the caller does not learn
// where that phone is: it gets what it was given for the first one, which will do
// for an answer that it hangs up. When the anchor could not take the first one, the
// call goes on without it, and other answers pass as they are. What nobody can use
// goes: a description in a provisional response of such a phone, its offer, and all
// that comes when the leg has ended.
func (ml *MediaLeg) PassResponse(ctx context.Context, kind int, resp *sip.Message, signal netip.Addr) error {
	tag, own := resp.ToTag(), slices.Clone(resp.SDP())
	answer, final := kind&^SDPProvisional == SDPAnswer, resp.StatusCode/100 == 2
	first, other := ml.env.otherThan(ml.key, tag)
	heard := ml.heard(first)
	drop := func() {
		if resp.SetSDP(nil); !strings.HasPrefix(resp.ContentType(), "multipart/") {
			resp.SetBody("", nil)
		}
	}
	_, builtin := ml.anchor.(*media.Relay)
	asks := other && ml.o.RequireRelay && !builtin
	if other && !asks {
		if !answer || !final {
			drop()
		} else if heard.given != nil {
			ml.hear(tag, answerSDP{own, heard.given, signal}, false)
			resp.SetSDP(slices.Clone(heard.given))
		}
		return nil
	}
	body, err := ml.PassFrom(ctx, kind, false, tag, own, signal)
	if errors.Is(err, errReleased) {
		drop()
		return nil
	} else if err != nil {
		return err
	}
	resp.SetSDP(body)
	if answer {
		ml.hear(tag, answerSDP{own, slices.Clone(body), signal}, final)
	}
	if asks && heard.own != nil {
		// An external relay that the trunk requires says of each answer whether it
		// can carry it. Then it is told of the first one again.
		_, err = ml.PassFrom(ctx, kind, false, first, heard.own, heard.signal)
	}
	return err
}

// errReleased is what PassFrom says when the leg has ended: a session made now would
// be nobody's.
var errReleased = errors.New("the call is over")

// over says that the leg's session is about to be deleted. PassFrom has done with it
// by then, and makes no other. An emergency call's is made again, as it always was.
func (ml *MediaLeg) over() {
	ml.mu.Lock()
	ml.released = !ml.emergency
	ml.mu.Unlock()
}

func (ml *MediaLeg) heard(tag string) answerSDP {
	ml.mu.Lock()
	defer ml.mu.Unlock()
	return ml.answers[tag]
}

// hear keeps an answer, as far as there is room. There always is for one that counts.
func (ml *MediaLeg) hear(tag string, a answerSDP, counts bool) {
	ml.mu.Lock()
	defer ml.mu.Unlock()
	if ml.answers == nil {
		ml.answers = map[string]answerSDP{}
	}
	if _, known := ml.answers[tag]; known || counts || len(ml.answers) < maxAnswers {
		ml.answers[tag] = a
	}
}

// goOnWith gives the anchor the audio of another answer.
func (ml *MediaLeg) goOnWith(tag string) {
	a := ml.heard(tag)
	if a.own == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := ml.PassFrom(ctx, SDPAnswer, false, tag, a.own, a.signal); err != nil {
		ml.Unanchored(err)
	}
}
