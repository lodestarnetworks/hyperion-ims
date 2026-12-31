package pcscf

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
)

type policyBinding struct {
	key        string
	registered time.Time
}

func bindingOf(u *UE) (b policyBinding) {
	if u != nil {
		b = policyBinding{key: u.ContactKey, registered: u.Registered}
	}
	return b
}

// The only sources of the access binding are the authenticated REGISTER
// accepted by the serving core and its network-observed UE address. Ignore
// P-Access-Network-Info, SDP, Contact and all other handset routing hints.
var errAccess = errors.New("policy requires an authenticated registration in one configured access network")

// policyKey separates the two callback namespaces. A peer never supplies the
// selector, even if its session ID happens to look like a local key.
func (p *PCSCF) policyKey(backend, sid string) string {
	if !p.mixed || sid == "" {
		return sid
	}
	return backend + "|" + sid
}

// Restore may race a callback during a live checkpoint load. An abort
// between claiming the grant and publishing rxMap cannot see the owner.
// Recheck only after publication and outside the UE lock, as for new grants.
func (p *PCSCF) recheckRestoredPolicy(restored []UE) {
	if p.N5 == nil {
		return
	}
	for i := range restored {
		if sid := restored[i].RxSession; sid != "" {
			p.checkAllocation(sid)
		}
	}
}

// Cover the short window between a successful POST and local ownership
// becoming visible to a callback. Calls are always made outside table locks.
func (p *PCSCF) checkAllocation(key string) {
	if p.N5 == nil {
		return
	}
	sid := key
	if p.mixed {
		var ok bool
		sid, ok = strings.CutPrefix(key, "n5|")
		if !ok {
			return
		}
	}
	if !p.N5.Active(sid) {
		p.onAbort(key, 0)
	}
}

func (p *PCSCF) callbacks(backend string) rx.Handlers {
	return rx.Handlers{
		OnAbort: func(sid string, cause uint32) { p.onAbort(p.policyKey(backend, sid), cause) },
		OnReAuth: func(sid string, actions []uint32) {
			key := p.policyKey(backend, sid)
			if backend == "n5" {
				for _, action := range actions {
					if action == rx.ActionFailedAllocation {
						p.policyOutcome("n5", "allocation", "failed")
						p.onAbort(key, 0)
						break
					}
				}
			}
			p.onReAuth(key, actions)
			// A loss report, unlike /terminate, does not delete the
			// application session at the PCF. Relinquish our resource.
			if backend == "n5" && p.N5 != nil {
				for _, action := range actions {
					if action == rx.ActionFailedAllocation || action == rx.ActionLossOfBearer || action == rx.ActionReleaseOfBearer {
						if p.N5.Resource(sid) != "" {
							p.terminateSignalling(key)
							p.onAbort(key, 0)
						}
						break
					}
				}
			}
		},
	}
}

// asks notes that the policy server is asked for something, until done is called: when
// its answer has been dealt with too. Of what it grants after that nobody knows.
func (p *PCSCF) asks() (done func()) {
	p.asking.Add(1)
	return sync.OnceFunc(func() { p.asking.Add(-1) })
}

// PolicyPending reports whether this node still waits for an answer of the policy
// server, or sees to what follows from one.
func (p *PCSCF) PolicyPending() bool { return p.asking.Load() > 0 }

func (p *PCSCF) currentPolicy(u *UE) bool {
	if u == nil || u.PolicyAccess == "" || u.IMPI == "" || u.PolicyAccess != p.pools.Backend(u.Src.Addr()) {
		return false
	}
	p.ues.mu.RLock()
	live := p.ues.byContact[u.ContactKey]
	ok := live != nil && live.Registered.Equal(u.Registered) && live.IMPI == u.IMPI && live.PolicyAccess == u.PolicyAccess &&
		live.Src.Addr() == u.Src.Addr() && live.Expires.After(time.Now())
	p.ues.mu.RUnlock()
	return ok
}

// Keep outcome labels independent of all network-provided values.
func (p *PCSCF) policyOutcome(backend, operation, outcome string) {
	if !p.mixed {
		backend = "rx"
		if p.N5 != nil {
			backend = "n5"
		}
	}
	if backend != "rx" && backend != "n5" {
		backend = "unknown"
	}
	if p.Env != nil && p.M != nil && p.M.Policy != nil {
		p.M.Policy.With(backend, operation, outcome).Inc()
	}
}

func (p *PCSCF) authorise(ctx context.Context, u *UE, a *rx.AAR) (id string, result rx.Result, failure error) {
	backend := ""
	defer func() {
		op := "create"
		if a.Signalling {
			op = "signalling"
		} else if a.Update {
			op = "update"
		}
		outcome := "accepted"
		switch {
		case errors.Is(failure, errAccess):
			outcome = "unbound"
		case failure != nil:
			outcome = "error"
		case !result.Success():
			outcome = "rejected"
		}
		p.policyOutcome(backend, op, outcome)
	}()
	if !p.mixed {
		return p.rxOf(a.SessionID).AAR(ctx, a)
	}
	if !p.currentPolicy(u) || a.UE.Unmap() != u.Src.Addr().Unmap() {
		return "", rx.Result{}, errAccess
	}
	req := *a
	req.UE = u.Src.Addr().Unmap()
	backend = u.PolicyAccess
	if req.SessionID != "" || req.Update {
		pinned, raw, ok := strings.Cut(req.SessionID, "|")
		if !ok || pinned != backend || raw == "" || !req.Update {
			return "", rx.Result{}, errAccess
		}
		req.SessionID = raw
	}
	client := p.rxOf(req.SessionID)
	if backend == "n5" {
		client = p.N5
	}
	sid, res, err := client.AAR(ctx, &req)
	if err == nil && res.Success() && (sid == "" || req.Update && req.SessionID != sid) {
		return "", rx.Result{}, errAccess
	}
	return p.policyKey(backend, sid), res, err
}

func (p *PCSCF) releasePolicy(ctx context.Context, key string) (failure error) {
	backend := ""
	defer func() {
		outcome := "released"
		if failure != nil {
			outcome = "error"
		}
		p.policyOutcome(backend, "release", outcome)
	}()
	if !p.mixed {
		return p.rxOf(key).STR(ctx, key, 1)
	}
	backend, sid, ok := strings.Cut(key, "|")
	if !ok || sid == "" {
		return errAccess
	}
	switch backend {
	case "rx":
		return p.rxOf(sid).STR(ctx, sid, 1)
	case "n5":
		return p.N5.STR(ctx, sid, 1)
	}
	return errAccess
}

type savedUE struct {
	UE
	MixedSession string `json:"mixed_session,omitempty"`
	Resource     string `json:"n5_resource,omitempty"`
	Backend      string `json:"policy_backend,omitempty"`
	Peer         string `json:"policy_peer,omitempty"`
}

func (p *PCSCF) checkpoint(u UE) savedUE {
	u.ownAssociations()
	s := savedUE{UE: u}
	if u.RxSession == "" {
		return s
	}
	if g := u.grant; g != nil { // as the node before this one had it
		if s.Backend, s.Resource, s.Peer = g.backend, g.resource, g.peer; p.mixed {
			s.MixedSession, s.RxSession = u.RxSession, ""
		}
		return s
	}
	if p.mixed {
		// Older binaries must not send a tagged ID to a fixed peer.
		s.MixedSession, s.RxSession = u.RxSession, ""
	}
	g := p.grantOf(u.RxSession)
	s.Backend, s.Resource, s.Peer = g.backend, g.resource, g.peer
	return s
}

// grantOf is what another node, or a later run of this one, needs to go on with a
// policy session.
func (p *PCSCF) grantOf(key string) (g policyGrant) {
	sid := key
	if p.mixed {
		g.backend, sid, _ = strings.Cut(key, "|")
	} else if p.N5 != nil {
		g.backend = "n5"
	} else {
		g.backend = "rx"
	}
	r := p.Cfg().PCSCF.Rx
	if g.backend == "n5" && p.N5 != nil {
		g.resource, g.peer = p.N5.Resource(sid), r.PCF
	} else {
		g.peer = r.PCRFHost + "@" + r.PCRFRealm
	}
	return g
}

// Called under the UE table lock. Never infer a mixed-mode reservation
// from an untagged legacy checkpoint or rebind one to a different peer.
func (p *PCSCF) restorePolicy(s *savedUE, told bool) bool {
	sid := s.RxSession
	if p.mixed {
		if s.IMPI == "" || s.PolicyAccess == "" || s.PolicyAccess != p.pools.Backend(s.Src.Addr()) {
			s.PolicyAccess = ""
			return false
		}
		if sid == "" {
			return true
		}
		var ok bool
		sid, ok = strings.CutPrefix(sid, s.PolicyAccess+"|")
		if !ok || sid == "" || s.Backend != s.PolicyAccess {
			return false
		}
	} else {
		if s.PolicyAccess != "" {
			s.PolicyAccess = ""
			return false
		}
		if sid == "" {
			return true
		}
		if s.Backend == "" {
			return p.N5 == nil && !strings.HasPrefix(sid, "n5-") && !strings.Contains(sid, "|")
		}
		if (p.N5 != nil) != (s.Backend == "n5") {
			return false
		}
	}
	return p.takeOn(s.RxSession, sid, policyGrant{s.Backend, s.Resource, s.Peer, told})
}

// takeOn goes on with a policy session, known as key here and as sid to its
// server, if it is one of the policy server used here.
func (p *PCSCF) takeOn(key, sid string, g policyGrant) bool {
	if _, exists := p.rxMap.Load(key); exists {
		return false
	}
	r := p.Cfg().PCSCF.Rx
	if g.backend == "rx" {
		return g.peer == r.PCRFHost+"@"+r.PCRFRealm
	}
	if g.backend != "n5" || p.N5 == nil || g.peer != r.PCF {
		return false
	}
	if g.told {
		return p.N5.TakeOver(sid, g.resource)
	}
	return p.N5.Restore(sid, g.resource)
}
