package app

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/pcscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// How the edges that share an address speak to the policy server (Rx) for each
// other. Package pcscf says why (handover_rx.go).

const (
	policyAskRPC  = "policy.ask"  // say this in your name
	policyLostRPC = "policy.lost" // the policy server has ended a session

	// owedItem begins the names of the items with sessions that the node with
	// their name has to end. No other record's name has a slash.
	owedItem = "owed/"
	// owedKept is how long a session is owed. A bearer does not outlive the
	// phone's connection to the network, which few phones keep for longer.
	owedKept = 24 * time.Hour
)

// owedSession is what such an item has. There is no session once it is ended.
type owedSession struct {
	Session string `json:"session,omitempty"`
}

type policyLost struct {
	Session string `json:"session"`
	Cause   uint32 `json:"cause,omitempty"`
}

// speakForEdges has the nodes speak to the policy server for each other.
func (e *edgePhones) speakForEdges(cl *cluster.Cluster) {
	e.nameAtPolicy(cl)
	cl.HandleRPC(policyAskRPC, func(ctx context.Context, _ string, body json.RawMessage) (any, error) {
		var ask pcscf.RxAsk
		if err := json.Unmarshal(body, &ask); err != nil {
			return nil, err
		}
		return e.a.P.SpeakRx(ctx, ask)
	})
	cl.HandleRPC(policyLostRPC, func(_ context.Context, _ string, body json.RawMessage) (any, error) {
		var l policyLost
		if err := json.Unmarshal(body, &l); err != nil {
			return nil, err
		}
		e.a.P.PolicyLost(l.Session, l.Cause)
		return nil, nil
	})
}

// nameAtPolicy tells the others under which name this node's P-CSCF opens
// sessions.
func (e *edgePhones) nameAtPolicy(cl *cluster.Cluster) {
	name := ""
	if r := e.a.Env.Cfg().PCSCF.Rx; r.Enabled && (e.a.P.N5 == nil || r.Mixed()) {
		name, _ = e.a.P.Dia.Identity()
	}
	cl.SetPolicyName(name)
}

// through has the node with a name at the policy server say something there.
func (e *edgePhones) through(ctx context.Context, name string, ask pcscf.RxAsk) (res rx.Result, err error) {
	cl := e.cl.Load()
	if cl == nil {
		return res, errors.New("not in a cluster yet")
	}
	for _, m := range cl.Members() {
		if !m.Self && m.State == "alive" && strings.EqualFold(m.PolicyName, name) {
			err = cl.Call(ctx, m.Name, policyAskRPC, ask, &res)
			return res, err
		}
	}
	return res, errors.New("no node has that name")
}

// lost tells the node that has the address that the policy server has ended a
// session. While the address moves nobody has it for a moment, and it may come to
// this node.
func (e *edgePhones) lost(session string, cause uint32) {
	cl := e.cl.Load()
	if cl == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for ; ctx.Err() == nil; time.Sleep(50 * time.Millisecond) {
		if e.a.float != nil && e.a.float.holds(e.at) {
			e.a.P.PolicyLost(session, cause)
			return
		}
		if holder := e.holder(cl.Members()); holder != "" {
			if err := cl.Call(ctx, holder, policyLostRPC, policyLost{session, cause}, nil); err != nil {
				e.a.Log.Warn("the node that has the P-CSCF's address was not told that the policy server has ended a session", "node", holder, "err", err)
			}
			return
		}
	}
}

// owe notes for the node with a session's name that it has to end the session.
func (e *edgePhones) owe(session string) {
	if cl := e.cl.Load(); cl != nil {
		e.noteOwed(cl, owedItem+e.name(session), owedSession{session}, owedKept)
	}
}

func (e *edgePhones) noteOwed(cl *cluster.Cluster, key string, o owedSession, keep time.Duration) {
	data, err := json.Marshal(o)
	if err != nil {
		return
	}
	cl.Publish(e.calls.ns, key, func() (any, time.Time, bool) { return e.calls.sealed(key, data), time.Now().Add(keep), true })
}

// pay ends a session of this node's name that is owed, a few at a time. Its
// connection to the policy server may still be opening.
func (e *edgePhones) pay(cl *cluster.Cluster, it cluster.Item, session string) {
	for wait := time.Second; !it.Expired(time.Now()); wait = min(2*wait, time.Minute) {
		e.paying <- struct{}{}
		ctx, cancel := e.a.Env.Ctx(context.Background())
		_, err := e.a.P.SpeakRx(ctx, pcscf.RxAsk{Session: session})
		cancel()
		<-e.paying
		if err == nil {
			e.noteOwed(cl, it.Key, owedSession{}, time.Minute)
			return
		}
		select {
		case <-cl.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (e *edgePhones) receivedOwed(it cluster.Item) error {
	data, err := e.calls.unsealed(it)
	if err != nil {
		return err
	}
	var o owedSession
	if err := json.Unmarshal(data, &o); err != nil {
		return err
	}
	if o.Session != "" && e.a.P.Opened(o.Session) {
		safe.Go(e.a.Log, "policy session owed", func() { e.pay(e.cl.Load(), it, o.Session) })
	}
	return nil
}
