package app

import (
	"crypto/cipher"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// The release descriptor is independent of the relay snapshot. Neither
// a valid dialog alone nor a copied media record confers release authority.
type releaseRecord struct {
	Version      int
	Owner        string
	OwnerStarted time.Time `json:",omitzero"`
	Until        int64
	Dialog       accounts.ReleaseDialog
	Pair         [2]media.SessionToken
}

type accountReleases struct {
	app     *App
	cl      *cluster.Cluster
	seal    cipher.AEAD
	carrier cipher.AEAD
	started time.Time
}

const releaseLimit = 32 << 10

func releaseSeal(secret []byte) (cipher.AEAD, error) {
	if len(secret) < 32 {
		return nil, errors.New("account dialog recovery requires the cluster secret")
	}
	return clusterSeal(secret, "hyperion/cluster/account-release/v1")
}

func openRelease(seal cipher.AEAD, it cluster.Item, ns string, dest any) bool {
	if seal == nil || it.NS != ns || it.Del || it.Exp == 0 || it.Expired(time.Now()) || len(it.Data) > 2*releaseLimit || len(it.Key) > 512 {
		return false
	}
	var raw []byte
	if json.Unmarshal(it.Data, &raw) != nil || len(raw) < seal.Overhead() || len(raw) > releaseLimit+seal.Overhead() {
		return false
	}
	payload, err := seal.Open(nil, nil, raw, []byte(it.Key))
	return err == nil && json.Unmarshal(payload, dest) == nil
}

func (s *accountReleases) decode(it cluster.Item) (releaseRecord, bool) {
	var r releaseRecord
	if !openRelease(s.seal, it, NSAccountDialog, &r) || r.Version != 1 || r.Until != it.Exp || r.Owner != it.Node || !r.Dialog.Valid(it.Key) {
		return r, false
	}
	for i, t := range r.Pair {
		if !t.ValidIncarnation() || r.Pair[0].Incarnation == r.Pair[1].Incarnation || t.Key != r.Dialog.Calls[i].Key || t.Addr != r.Dialog.Phones[i].Local.Addr() || t.CallID != it.Key {
			return r, false
		}
	}
	return r, true
}

func (a *App) replicateAccountReleases(cl *cluster.Cluster, cfg config.Cluster) error {
	if a.A == nil || a.S == nil || a.float == nil {
		return errors.New("account dialog recovery requires local accounts and serving functions on a floating address")
	}
	seal, err := releaseSeal(cl.Secret())
	if err != nil {
		return fmt.Errorf("account dialog recovery: %w", err)
	}
	self, _ := cl.Member(cl.Name())
	s := &accountReleases{app: a, cl: cl, seal: seal, started: self.Started}
	h := &accounts.ReleaseHooks{Withdraw: s.withdraw}
	if cfg.RecoverAccountDialogs {
		h.Publish, h.Lookup = s.publish, s.lookup
	}
	if cfg.RecoverCarrierHangups {
		s.carrier, err = clusterSeal(cl.Secret(), "hyperion/cluster/carrier-hangup/v1")
		if err != nil {
			return fmt.Errorf("carrier hang-up recovery: %w", err)
		}
		a.carrierReleases = s
		h.PublishCarrier, h.LookupCarrier = s.publishCarrier, s.lookupCarrier
		a.S.PrepareCarrierHangup = a.A.PrepareCarrierHangup
		// The descriptor, serving leg and media can arrive in any order.
		// Run adoption outside the namespace lock, just as for a late leg.
		cl.Handle(NSCarrierHangup, func(it cluster.Item) {
			if !it.Del && it.Node != cl.Name() && len(it.Key) <= 512 && len(a.heldAddrs()) > 0 {
				a.legs.recount(calls.Key("scscf", it.Key, "orig"))
			}
		})
	}
	a.A.SetReleaseHooks(h)
	prev := a.Calls.OnEnd
	a.Calls.OnEnd = func(c calls.Call) {
		s.withdraw(c)
		if prev != nil {
			prev(c)
		}
	}
	return nil
}

// Read under the same namespace lock as publish. Either the ACK has
// installed its record first, or it will observe the disabled/ended leg.
func (s *accountReleases) withdraw(c calls.Call) {
	if s.carrier != nil && (c.Function == "accounts" || c.Function == "scscf") && c.Leg != "term" {
		s.withdrawCarrier(c)
	}
	if c.Function != "accounts" {
		return
	}
	s.cl.DeleteMatching(NSAccountDialog, c.CallID, func(it cluster.Item) bool {
		if it.Node != s.cl.Name() {
			return false
		}
		r, ok := s.decode(it)
		if !ok {
			return false
		}
		for _, v := range r.Dialog.Calls {
			if v.Key == c.Key && v.Created.Equal(c.Created) {
				return true
			}
		}
		return false
	})
}

func (s *accountReleases) publish(d accounts.ReleaseDialog) {
	a, cl := s.app, s.cl
	id := d.Calls[0].CallID
	relay := a.relay.Load()
	if relay == nil || !a.float.holds(d.Phones[0].Local.Addr()) {
		return
	}
	exp := d.Calls[0].Answered.Add(12 * time.Hour)
	if !exp.After(time.Now()) {
		return
	}
	rec := releaseRecord{Owner: cl.Name(), OwnerStarted: s.started, Version: 1, Until: exp.UnixNano(), Dialog: d}
	for i, c := range d.Calls {
		t, ok := relay.ActiveToken(c.Key)
		if !ok || t.CallID != id || t.Addr != d.Phones[i].Local.Addr() {
			return
		}
		rec.Pair[i] = t
	}
	payload, err := json.Marshal(rec)
	if err != nil || len(payload) > releaseLimit {
		return
	}
	// Check both generations again inside the namespace update. A delayed
	// ACK cannot put its old record back over a later call or a withdrawal.
	cl.Publish(NSAccountDialog, id, func() (any, time.Time, bool) {
		for _, c := range d.Calls {
			live, ok := a.Calls.Snapshot(c.Key)
			if !ok || a.A.ReleaseDisabled(c.Key) || !live.Created.Equal(c.Created) || !live.Answered.Equal(c.Answered) || live.ToTag != c.ToTag || !relay.PairActive(rec.Pair) {
				return nil, time.Time{}, false
			}
		}
		return s.seal.Seal(nil, nil, payload, []byte(id)), exp, true
	})
}

// Remember which process held this particular address when it failed.
// An address acquired without a majority, from a voluntary handover,
// or with ambiguous claims grants no authority over a returning peer.
type failedHolder struct {
	name    string
	started time.Time
}

func witnessHolder(vip netip.Addr, members []cluster.Member, total, live int) failedHolder {
	if total < 3 || 2*live <= total {
		return failedHolder{}
	}
	var prior failedHolder
	for _, m := range members {
		if m.Self {
			continue
		}
		for _, claim := range m.Floating {
			if !claim.Held || claim.Address != vip.String() {
				continue
			}
			if prior.name != "" || m.State != "dead" || m.Name == "" || m.Started.IsZero() {
				return failedHolder{}
			}
			prior = failedHolder{m.Name, m.Started}
		}
	}
	return prior
}

func (s *accountReleases) authority(vip netip.Addr, owner string, started time.Time) bool {
	f := s.app.float
	members := s.cl.Members()
	f.mu.Lock()
	held := f.held[vip] && !f.contested[vip]
	prior := f.predecessor[vip]
	f.mu.Unlock()
	return held && owner != s.cl.Name() && releaseMajority(vip, owner, started, prior, members)
}

// A reconnected process is not a restart. Only a later authenticated
// member start, explicitly standing by for this address, may match the
// exact failed process witnessed at promotion and sealed at ACK time.
// Old descriptors without a start retain only the dead-owner path.
func releaseMajority(vip netip.Addr, owner string, started time.Time, prior failedHolder, members []cluster.Member) bool {
	failed := false
	total, live := 0, 0
	for _, m := range members {
		if m.State == "left" {
			continue
		}
		total++
		if m.Name == owner && m.State == "dead" {
			failed = started.IsZero() || m.Started.Equal(started)
		}
		if m.Self || m.State == "alive" {
			live++
			if m.Self {
				continue
			}
			for _, claim := range m.Floating {
				if claim.Address != vip.String() {
					continue
				}
				if claim.Held {
					return false
				}
				if m.Name == owner && !started.IsZero() && prior.name == owner && prior.started.Equal(started) && m.Started.After(started) {
					failed = true
				}
			}
		}
	}
	return failed && total >= 3 && 2*live > total
}

func (s *accountReleases) validCore(it cluster.Item, d accounts.ReleaseDialog) bool {
	c := d.Calls[0]
	key := calls.Key("scscf", c.CallID, "term")
	if _, live := s.app.Calls.Get(key); live {
		return false
	}
	current, ok := s.cl.Get(NSDlg, key)
	if !ok || current.Del || current.Node != it.Node || current.Expired(time.Now()) {
		return false
	}
	var rec dialogRecord
	if json.Unmarshal(current.Data, &rec) != nil || rec.Trunk != nil {
		return false
	}
	leg := rec.Call
	return leg.CallID == c.CallID && leg.Key == key && leg.Function == "scscf" && leg.Leg == "term" && leg.State == "answered" &&
		leg.Created.Equal(d.CoreCreated) && leg.FromTag == c.FromTag && leg.ToTag == c.ToTag && !leg.Charged && !leg.Emergency && leg.Trunk == "" && leg.Media == ""
}

func (s *accountReleases) lookup(id string) (accounts.ReleaseDialog, string, func() ([2]media.Stats, bool), bool) {
	it, ok := s.cl.Get(NSAccountDialog, id)
	if !ok || it.Del || it.Node == s.cl.Name() {
		return accounts.ReleaseDialog{}, "", nil, false
	}
	rec, ok := s.decode(it)
	relay := s.app.relay.Load()
	eligible := func() bool {
		return relay != nil && s.app.relay.Load() == relay && s.authority(rec.Pair[0].Addr, rec.Owner, rec.OwnerStarted) &&
			s.validCore(it, rec.Dialog) && relay.PairActive(rec.Pair)
	}
	if !ok || !eligible() {
		return accounts.ReleaseDialog{}, "", nil, false
	}
	return rec.Dialog, it.Node, func() ([2]media.Stats, bool) {
		if !eligible() || !s.cl.DeleteCurrent(it) {
			return [2]media.Stats{}, false
		}
		stats, removed := relay.DeletePair(rec.Pair)
		if removed {
			s.retireMediaCopies(rec)
		}
		return stats, removed
	}, true
}

// A BYE can beat the promotion callbacks to the cluster. In that case
// the replicated media still names the failed member. Close only this
// exact generation, leaving any replacement or other owner untouched.
func (s *accountReleases) retireMediaCopies(rec releaseRecord) {
	for _, expected := range rec.Pair {
		s.cl.DeleteMatching(NSMedia, expected.Key, func(it cluster.Item) bool {
			return releaseCopyMatches(it, expected, rec.Owner, s.cl.Name())
		})
	}
}

func releaseCopyMatches(it cluster.Item, expected media.SessionToken, owner, successor string) bool {
	if it.Node != owner && it.Node != successor {
		return false
	}
	var got media.SessionToken
	return it.NS == NSMedia && it.Key == expected.Key && !it.Del && json.Unmarshal(it.Data, &got) == nil && got == expected
}
