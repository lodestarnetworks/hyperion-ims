package pcscf

import (
	"context"
	"errors"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
)

// The Rx sessions of phones and calls that have gone to another node with the
// address (handover.go).
//
// An Rx session belongs to the name that has opened it: its id begins with the
// name (RFC 6733 §8.8). A policy server may take what another name says of it for
// nothing, and it sends to that name what it has to say itself. Each node keeps
// to a name of its own. One name for all of them would leave the next node
// without a policy server for as long as that one takes the lost node's
// connection for a good one, up to some minutes, and new calls without a bearer.
//
// So a session is spoken of in the name that opened it, by the node that has the
// name, while that node is there. It need not have the address. It passes on what
// the policy server tells it. When it is not there, the node with the address
// asks in its own name: many servers go by the session alone. If this one does
// not, the session is owed: the node with the name ends it when it is back.
//
// N5 knows no such names. A session there is a resource that anybody may ask
// for who has its address, and the records of phones and calls have that.

// RxAsk is what one node asks another to say to the policy server in its name.
type RxAsk struct {
	Session string  `json:"session"`
	AAR     *rx.AAR `json:"aar,omitempty"` // the session is ended if there is none
}

// errNotTaken says that the policy server does not know a session by the name of
// this node.
var errNotTaken = errors.New("the policy server goes by the name of the node that opened the session, and that node is not here")

// throughWait is how long the node with a session's name may take to ask for this
// one. Then there is still time to ask here.
const throughWait = 2 * time.Second

// anotherName reports whether an Rx session was opened under another node's name.
func (p *PCSCF) anotherName(sid string) (name string, other bool) {
	name, _, ok := strings.Cut(sid, ";")
	if !ok || p.hand == nil || p.Dia == nil {
		return "", false
	}
	own, _ := p.Dia.Identity()
	return name, !strings.EqualFold(name, own)
}

// rxOf is the policy client for a session, or for a new one.
func (p *PCSCF) rxOf(sid string) rx.Policy {
	if name, other := p.anotherName(sid); other {
		return namedRx{p, name}
	}
	return p.Rx
}

// namedRx speaks of the sessions that another node has opened.
type namedRx struct {
	p    *PCSCF
	name string
}

func (n namedRx) through(ctx context.Context, ask RxAsk) (rx.Result, error) {
	if n.p.hand.Through == nil {
		return rx.Result{}, errNotTaken
	}
	ctx, cancel := context.WithTimeout(ctx, throughWait)
	defer cancel()
	return n.p.hand.Through(ctx, n.name, ask)
}

func (n namedRx) AAR(ctx context.Context, a *rx.AAR) (string, rx.Result, error) {
	if res, err := n.through(ctx, RxAsk{Session: a.SessionID, AAR: a}); err == nil {
		return a.SessionID, res, nil
	}
	return n.p.Rx.AAR(ctx, a)
}

func (n namedRx) STR(ctx context.Context, sid string, cause uint32) error {
	if _, err := n.through(ctx, RxAsk{Session: sid}); err == nil {
		return nil
	}
	known, err := true, error(nil)
	if c, ok := n.p.Rx.(interface {
		End(ctx context.Context, sid string, cause uint32) (bool, error)
	}); ok {
		known, err = c.End(ctx, sid, cause)
	} else {
		err = n.p.Rx.STR(ctx, sid, cause)
	}
	if err == nil && !known {
		err = errNotTaken
	}
	if err != nil && n.p.hand.Owe != nil {
		n.p.hand.Owe(sid)
	}
	return err
}

// Opened reports whether an Rx session was opened under this node's name.
func (p *PCSCF) Opened(sid string) bool {
	_, other := p.anotherName(sid)
	return !other && strings.Contains(sid, ";")
}

// SpeakRx says something to the policy server for the node that has the address,
// about a session that this node has opened.
func (p *PCSCF) SpeakRx(ctx context.Context, ask RxAsk) (res rx.Result, err error) {
	if !p.Opened(ask.Session) {
		return res, errors.New("not a session of this node's name")
	}
	if ask.AAR == nil {
		return rx.Result{Code: 2001}, p.Rx.STR(ctx, ask.Session, 1)
	}
	ask.AAR.SessionID = ask.Session
	_, res, err = p.Rx.AAR(ctx, ask.AAR)
	return res, err
}

// passOn tells the node that has the address of the end of a policy session,
// which the policy server has told this node as it had opened the session.
func (p *PCSCF) passOn(key string, cause uint32) {
	sid := key
	if p.mixed {
		sid = strings.TrimPrefix(key, "rx|")
	}
	if p.hand != nil && p.hand.Lost != nil && p.Opened(sid) && p.PhonesAway() {
		p.hand.Lost(sid, cause)
	}
}

// PolicyLost acts on what the policy server has told another node of a session.
func (p *PCSCF) PolicyLost(sid string, cause uint32) { p.onAbort(p.policyKey("rx", sid), cause) }
