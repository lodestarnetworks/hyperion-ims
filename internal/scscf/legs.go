package scscf

import (
	"slices"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Which leg a call has.
//
// A call can come to this core more than once with the same Call-ID and caller's
// tag. An application server sends it to every number of a group (flexible
// alerting, TS 24.239), at once or one after the other, and a carrier or another
// proxy can fork it. Each of these calls has a trunk, a relay session, credit and
// an end of its own, and so it has a leg of its own. The first has the key that a
// call has always had, scscf|<Call-ID>|orig for example. The key of any other one
// ends in an id, which this core's Record-Route entries carry (legParam), so that
// later requests find their leg.
//
// An application server that only sends a call on, because it is forwarded, does
// not make another call of it. It keeps its leg, with one record and one credit
// session. The request that was sent on has a part in that leg (legUse.joined),
// and the leg ends with the request that started it. When the part comes to
// nothing it gives back what it had taken for the leg: the application server may
// try another number, or answer the call itself. If it does, the part has a record
// of its own, as each of several calls has.

const (
	// legIDParam carries the id of a leg on this core's Record-Route entries, and
	// ingressIDParam that of the incoming carrier leg, whose mark can stand beside
	// another's (;ingress).
	legIDParam     = "sleg"
	ingressIDParam = "ileg"

	dataUse  = "use"  // the request that has a part in the leg, the last one (*legUse)
	dataLeft = "left" // a part that came to nothing, while the leg looks as it left it (*legEnd)
)

// legUse is the part of a request in a call leg.
type legUse struct {
	key   string
	owner *calls.Call // the leg
	// from is the part of the request that this one came through: in this leg
	// when joined is set, in another one otherwise. It is nil for none.
	from   *legUse
	joined bool
	call   calls.Call // the part as a leg of its own, as it began
	// r is the request while it sets the call up, and sent the branches that it
	// had then. The call table's lock guards both.
	r    *proxy.Request
	sent []string

	left sync.Once // a joined part comes to nothing once
	mu   sync.Mutex
	free []func(*calls.Call) // what gives back the things a joined part has taken
}

// legEnd is how a part came to nothing.
type legEnd struct {
	call       calls.Call
	code       int
	reason, by string
	at         time.Time
}

// through reports whether a request is the one that has the part a, or came
// through it.
func (u *legUse) through(a *legUse) bool {
	for ; u != nil; u = u.from {
		if u == a {
			return true
		}
	}
	return false
}

// release gives back what a joined part has taken, once. It returns when that is
// done.
func (u *legUse) release(c *calls.Call) {
	u.mu.Lock()
	defer u.mu.Unlock()
	free := u.free
	u.free = nil
	for _, f := range free {
		defer f(c) // each of them, even if one panics
	}
}

// useOf is the part that a request has in a leg, by the leg's key.
func useOf(r *proxy.Request, key string) *legUse {
	uses, _ := r.Data.([]*legUse)
	for _, u := range uses {
		if u.key == key {
			return u
		}
	}
	return nil
}

// useLeg finds the leg for the call of an INVITE, or starts it. key is that of the
// first leg of its kind.
func (s *SCSCF) useLeg(r *proxy.Request, key string, call calls.Call) *legUse {
	from := s.cameThrough(r.In, key+s.lastLegID(r.In, call.Leg))
	_, fork := r.PoppedParam(core.ParamFork)
	if from != nil && !fork {
		s.leaveRefused(from)
		if u := s.joinLeg(r, from, call); u != nil {
			return u
		}
	}
	if from != nil {
		call.Within = from.key
	}
	for id := ""; ; id = "-" + sip.NewTag() {
		if id == "" && (fork || from != nil) {
			continue // that is the key of the call itself, not of one that came of it
		}
		c := call
		c.Key, c.Data = key+id, map[string]any{}
		u := &legUse{key: c.Key, owner: &c, from: from, r: r}
		c.Data[dataUse] = u
		if s.Calls.Start(&c) == &c {
			return u
		}
	}
}

// joinLeg gives a request that an application server has sent on a part in the leg
// it came through. It returns nil when that leg is no longer free for it: another
// request has a part in it, it has gone out through a trunk, or it is answered.
func (s *SCSCF) joinLeg(r *proxy.Request, from *legUse, call calls.Call) *legUse {
	call.Key, call.Within, call.Created = call.Key+"-"+sip.NewTag(), from.key, time.Now().UTC()
	u := &legUse{key: from.key, owner: from.owner, from: from, joined: true, call: call, r: r}
	joined := false
	var last *legEnd
	s.Calls.Update(from.key, func(c *calls.Call) {
		if c != from.owner || c.Data[dataUse] != any(from) || !c.Answered.IsZero() || c.Trunk != "" && c.Data[dataLeft] == nil {
			return
		}
		last = forgetPart(c)
		c.Data[dataUse], joined = u, true
	})
	s.recordPart(last)
	if !joined || !s.Calls.OnCleanup(u.key, u.release) {
		return nil
	}
	return u
}

// cameThrough finds the request that a message is, sent on by others, among those
// with a part in a leg: the message has the Via of one of its branches.
func (s *SCSCF) cameThrough(m *sip.Message, key string) *legUse {
	var uses, now []*legUse
	s.Calls.Update(key, func(c *calls.Call) {
		for u, _ := c.Data[dataUse].(*legUse); u != nil && u.key == key; u = u.from {
			uses, now = append(uses, u), append(now, &legUse{r: u.r, sent: u.sent})
		}
	})
	if len(uses) == 0 {
		return nil
	}
	via := map[string]bool{}
	for _, v := range m.Values(sip.HdrVia) {
		if x, err := sip.ParseVia(v); err == nil {
			via[x.Branch()] = true
		}
	}
	for i, u := range now {
		if u.r != nil {
			u.sent = branches(u.r)
		}
		if slices.ContainsFunc(u.sent, func(b string) bool { return via[b] }) {
			return uses[i]
		}
	}
	return nil
}

// branches are the Via branches of a request's own branches.
func branches(r *proxy.Request) (out []string) {
	for _, b := range r.Branches() {
		if via, ok := b.Req.TopVia(); ok {
			out = append(out, via.Branch())
		}
	}
	return out
}

// lastLegID is the id of the leg of a kind that a request came through last, with
// its hyphen, or "" for a first leg or none.
func (s *SCSCF) lastLegID(m *sip.Message, leg string) string {
	for _, v := range m.Values(sip.HdrRecordRoute) {
		if a, err := sip.ParseAddr(v); err == nil && a.URI.HasParam(leg) && s.Node.IsLocal(&a.URI) {
			return legID(&a.URI, legIDParam)
		}
	}
	return ""
}

// legID is the id that a parameter of an entry carries, with its hyphen, or "".
func legID(u *sip.URI, param string) string {
	id, _ := u.Param(param)
	if len(id) != 16 || strings.Trim(id, "0123456789abcdef") != "" {
		return ""
	}
	return "-" + id
}

// legParam is what this core's Record-Route entry for a leg says beside its kind:
// nothing for the first leg of a kind.
func legParam(key, param string) string {
	if _, id, ok := strings.Cut(key[strings.LastIndexByte(key, '|')+1:], "-"); ok {
		return ";" + param + "=" + id
	}
	return ""
}

// legKind is the kind of a leg that legsOf names.
func legKind(leg string) string {
	kind, _, _ := strings.Cut(leg, "-")
	return kind
}

// legKinds are the kinds of the legs whose entries a request came through.
func legKinds(popped []sip.Addr) []string {
	legs := legsOf(popped)
	for i, leg := range legs {
		legs[i] = legKind(leg)
	}
	return legs
}

// onPartEnd has f run when a request's part in the leg of another one ends. What is
// taken for a leg goes with the leg otherwise.
func (s *SCSCF) onPartEnd(r *proxy.Request, leg string, f func(*calls.Call)) {
	if u := useOf(r, leg); u != nil && u.joined {
		u.mu.Lock()
		u.free = append(u.free, f)
		u.mu.Unlock()
	}
}

// endLeg ends the leg of a request that has not been answered, or only its part in
// a leg that another request has started.
func (s *SCSCF) endLeg(r *proxy.Request, leg string, code int, reason, by string) {
	u := useOf(r, leg)
	switch {
	case u == nil:
	case u.joined:
		s.leaveLeg(u, code, reason, by)
	default:
		if end, _ := s.Calls.Value(leg, dataLeft).(*legEnd); end != nil && end.code == code {
			reason, by = end.reason, end.by // why it failed where it was sent on to
		}
		s.Calls.EndOwned(leg, u.owner, code, reason, by)
	}
}

// leaveLeg ends the part of a request that came to nothing. When it returns the leg
// is free for another one, and the credit session is over that the part had.
func (s *SCSCF) leaveLeg(u *legUse, code int, reason, by string) {
	if stop := s.freeLeg(u, code, reason, by); stop != nil {
		stop()
	}
}

// freeLeg is leaveLeg without the end of the credit session. If there is one, the
// caller is to end it with stop, which waits for the OCS.
func (s *SCSCF) freeLeg(u *legUse, code int, reason, by string) (stop func()) {
	u.left.Do(func() {
		stop = s.endPart(u, &legEnd{call: u.call, code: code, reason: reason, by: by, at: time.Now()})
	})
	return stop
}

func (s *SCSCF) endPart(u *legUse, end *legEnd) (stop func()) {
	c, live := s.Calls.Snapshot(u.key)
	if !live {
		return nil
	}
	last := func(f func(x *calls.Call)) {
		s.Calls.Update(u.key, func(x *calls.Call) {
			if x == u.owner && x.Data[dataUse] == any(u) {
				f(x)
			}
		})
	}
	var credit *roSession
	last(func(x *calls.Call) {
		if rs, _ := x.Data["ro"].(*roSession); rs != nil && rs.by == u {
			credit, end.call.Charged = rs, true
		}
		x.Data[dataLeft] = end
	})
	u.release(&c)
	answered := false
	var gone *legEnd
	last(func(x *calls.Call) {
		x.Data[dataUse] = u.from
		delete(x.Data, "trunk")
		if credit != nil {
			delete(x.Data, "ro")
		}
		answered = !x.Answered.IsZero()
		if x.Data[dataLeft] != any(end) {
			x.Charged = x.Data["ro"] != nil // it has gone on meanwhile (goOn)
		} else if answered {
			gone = forgetPart(x)
		}
	})
	if answered && s.LegChanged != nil {
		s.LegChanged(u.key)
	}
	s.recordPart(gone)
	if credit == nil {
		return nil
	}
	return func() {
		c.Code = end.code
		s.chargeStop(credit, &c)
	}
}

// leaveRefused ends the parts of the requests that came through from, the last one
// first, when they have been refused and have not got to that yet. Whoever sent
// them on goes on as soon as it hears of the refusal: an application server that
// tries one number after the other with the next request, and this core with its
// routing rules. What a part had in the leg would be taken from the next one
// otherwise.
func (s *SCSCF) leaveRefused(from *legUse) {
	for {
		var u *legUse
		var r *proxy.Request
		s.Calls.Update(from.key, func(c *calls.Call) {
			if x, _ := c.Data[dataUse].(*legUse); x != nil && x != from && x.joined && x.through(from) {
				u, r = x, x.r
			}
		})
		if r == nil || r.Replied() < 300 {
			return
		}
		code := r.Replied()
		if stop := s.freeLeg(u, code, sip.ReasonPhrase(code), "network"); stop != nil {
			safe.Go(s.Log, "credit of a call that was refused", stop)
		}
	}
}

// forgetPart takes what a part that came to nothing has left in the leg out of it,
// and returns the part: the call has gone on without it. A call that fails keeps
// it, and has one record.
func forgetPart(c *calls.Call) *legEnd {
	end, _ := c.Data[dataLeft].(*legEnd)
	if end != nil {
		delete(c.Data, dataLeft)
		end.call.Trunk, end.call.Media = c.Trunk, c.Media
		c.Trunk, c.Media, c.Charged = "", "", c.Data["ro"] != nil
	}
	return end
}

// recordPart records a part that came to nothing in a call that has gone on.
func (s *SCSCF) recordPart(end *legEnd) {
	if end != nil {
		s.Calls.EndOwnedAt(end.call.Key, s.Calls.Start(&end.call), end.code, end.reason, end.by, end.at)
	}
}

// goOn has the leg of a request go on without the parts that came to nothing in it,
// if any.
func (s *SCSCF) goOn(r *proxy.Request, leg string) {
	if u := useOf(r, leg); u != nil {
		s.leaveRefused(u)
	}
	var gone *legEnd
	s.Calls.Update(leg, func(c *calls.Call) { gone = forgetPart(c) })
	s.recordPart(gone)
}

// answerLeg notes a 2xx in the leg of its request.
func (s *SCSCF) answerLeg(r *proxy.Request, leg string, resp *sip.Message) {
	s.goOn(r, leg)
	s.Calls.Answer(leg, resp.ToTag())
	s.chargeAnswered(r, leg)
}

// unwanted reports whether a carrier's answer comes too late for a leg: it has
// ended with another one, or it belongs to the call that a number answered which
// an application server had rung as well (joinLeg). This core has nothing left to
// translate the caller's ACK and BYE with, so it acknowledges the answer and hangs
// up by itself.
func (s *SCSCF) unwanted(r *proxy.Request, leg, tag string) bool {
	u := useOf(r, leg)
	if u == nil || r.Out.EmergencyRoute {
		return false
	}
	live, _ := s.Calls.Get(leg)
	return live != u.owner && r.Replied()/100 == 2 || u.joined && s.AnsweredBefore(leg, tag)
}

// setUp says that a request is over. What it was sent on as can still come back: an
// application server may have been slow with one of several numbers.
func (s *SCSCF) setUp(r *proxy.Request) {
	uses, _ := r.Data.([]*legUse)
	sent := branches(r)
	for _, u := range uses {
		s.Calls.Update(u.key, func(*calls.Call) { u.r, u.sent = nil, sent })
	}
}
