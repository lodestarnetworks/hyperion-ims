package app

import (
	"encoding/json"
	"net/netip"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/scscf"
)

// The serving core still owns the trunk, its media and charging. This
// descriptor links one verified phone to that precise generation. Its
// optional second relay is retired separately, only when releasing.
type carrierRecord struct {
	Version          int
	Owner            string
	OwnerStarted     time.Time
	Until            int64
	Dialog           accounts.CarrierDialog
	Trunk            scscf.TrunkLeg
	Serving, Account media.SessionToken
}

func (r *carrierRecord) validTokens() bool {
	valid := func(t media.SessionToken, c calls.Call) bool {
		return t.ValidIncarnation() && t.Key == c.Key && t.CallID == c.CallID && t.Addr == r.Dialog.Phone.Local.Addr()
	}
	if !valid(r.Serving, r.Dialog.Core) {
		return false
	}
	if r.Dialog.Account.Media == "" {
		return r.Account == (media.SessionToken{})
	}
	return r.Serving.Incarnation != r.Account.Incarnation && valid(r.Account, r.Dialog.Account)
}

func (s *accountReleases) decodeCarrier(it cluster.Item) (carrierRecord, bool) {
	var r carrierRecord
	ok := openRelease(s.carrier, it, NSCarrierHangup, &r) && r.Version == 1 && r.Until == it.Exp && r.Owner == it.Node &&
		r.Owner != "" && !r.OwnerStarted.IsZero() && r.Dialog.Valid(it.Key) && r.validTokens() &&
		r.Trunk.Trunk == r.Dialog.Core.Trunk && !r.Trunk.Record && r.Trunk.FromTag == r.Dialog.Core.FromTag
	return r, ok
}

func (s *accountReleases) configured(d *accounts.CarrierDialog) bool {
	cfg := s.app.Env.Cfg()
	t := cfg.Trunk(d.Core.Trunk)
	if t == nil || !t.Enabled || !t.AnchorMedia || !strings.EqualFold(t.Transport, "udp") || t.Listener == "" ||
		(cfg.Accounts.Media == "builtin") != (d.Account.Media == "builtin") || d.Core.Charged && !cfg.Cluster.RecoverCharging {
		return false
	}
	peer, ok := d.CarrierPeer()
	ap, err := netip.ParseAddrPort(t.Address)
	listener := s.app.TM.IsLocal("UDP", d.TrunkLocal)
	return ok && err == nil && peer == ap && listener != nil && listener.Cfg.Name == t.Listener && listener.LocalAddr() == d.TrunkLocal
}

func (r *carrierRecord) active(relay *media.Relay) bool {
	if relay == nil {
		return false
	}
	if r.Dialog.Account.Media != "" {
		return relay.PairActive([2]media.SessionToken{r.Serving, r.Account})
	}
	t, ok := relay.ActiveToken(r.Serving.Key)
	return ok && t == r.Serving
}

func (s *accountReleases) publishCarrier(d accounts.CarrierDialog) {
	a, cl := s.app, s.cl
	relay := a.relay.Load()
	if relay == nil || !a.float.holds(d.Phone.Local.Addr()) || !s.configured(&d) {
		return
	}
	exp := d.Account.Answered.Add(12 * time.Hour)
	if !exp.After(time.Now()) {
		return
	}
	leg, ok := scscf.Share(a.Calls, d.Core.Key, false)
	if !ok || leg.Trunk == nil || leg.Trunk.Trunk != d.Core.Trunk || leg.Trunk.Record || leg.Trunk.FromTag != d.Core.FromTag || len(leg.Answers) > 1 {
		return
	}
	rec := carrierRecord{Version: 1, Owner: cl.Name(), OwnerStarted: s.started, Until: exp.UnixNano(), Dialog: d, Trunk: *leg.Trunk}
	rec.Serving, _ = relay.ActiveToken(d.Core.Key)
	if d.Account.Media != "" {
		rec.Account, _ = relay.ActiveToken(d.Account.Key)
	}
	if !rec.validTokens() {
		return
	}
	payload, err := json.Marshal(rec)
	if err != nil || len(payload) > releaseLimit {
		return
	}
	id := d.Account.CallID
	cl.Publish(NSCarrierHangup, id, func() (any, time.Time, bool) {
		ac, live := a.Calls.Snapshot(d.Account.Key)
		core, up := a.Calls.Snapshot(d.Core.Key)
		if !live || !up || !ac.Created.Equal(d.Account.Created) || !ac.Answered.Equal(d.Account.Answered) || ac.ToTag != d.Account.ToTag ||
			a.A.ReleaseDisabled(ac.Key) || !sameServingLeg(core, d.Core) || a.relay.Load() != relay || !rec.active(relay) {
			return nil, time.Time{}, false
		}
		return s.carrier.Seal(nil, nil, payload, []byte(id)), exp, true
	})
}

func (s *accountReleases) withdrawCarrier(c calls.Call) {
	// An adopted serving leg can end independently, e.g. on exhaustion
	// of credit. Never retire a relay on behalf of a replacement owner.
	if c.Adopted && c.Function == "scscf" && c.Guest == "" {
		it, ok := s.cl.Get(NSCarrierHangup, c.CallID)
		if !ok || it.Del || it.Node == s.cl.Name() {
			return
		}
		r, ok := s.decodeCarrier(it)
		if !ok || !sameServingLeg(r.Dialog.Core, c) || !s.authority(r.Serving.Addr, r.Owner, r.OwnerStarted) || !s.cl.DeleteCurrent(it) {
			return
		}
		if relay := s.app.relay.Load(); relay != nil && r.Dialog.Account.Media != "" && relay.DeleteActive(r.Account) {
			s.retireAccountCopy(&r)
		}
		return
	}
	s.cl.DeleteMatching(NSCarrierHangup, c.CallID, func(it cluster.Item) bool {
		if it.Node != s.cl.Name() {
			return false
		}
		r, ok := s.decodeCarrier(it)
		if !ok || !r.OwnerStarted.Equal(s.started) {
			return false
		}
		for _, leg := range []calls.Call{r.Dialog.Core, r.Dialog.Account} {
			if leg.Key == c.Key && leg.Created.Equal(c.Created) {
				return true
			}
		}
		return false
	})
}

// Either the original serving record is still current, or this very
// process has adopted it. Its publication can race the incoming BYE.
func (s *accountReleases) carrierCore(r *carrierRecord) bool {
	expected := r.Dialog.Core
	it, ok := s.cl.Get(NSDlg, expected.Key)
	if !ok || it.Expired(time.Now()) {
		return false
	}
	rec, ok := readLeg(it)
	if !ok || rec.Ending != nil || !sameServingLeg(rec.Call, expected) || rec.Call.Guest != "" || rec.Call.State != "answered" ||
		rec.Call.Emergency || rec.Call.Charged && (rec.Credit == nil || rec.Credit.Session == "") || rec.Call.Media != expected.Media || rec.Call.Trunk != expected.Trunk || rec.Call.Charged != expected.Charged ||
		rec.Trunk == nil || *rec.Trunk != r.Trunk || len(rec.Answers) > 1 || rec.Dialog == nil || rec.Dialog.Callee.Target != r.Dialog.Far.Target ||
		rec.Dialog.Caller.Target != r.Dialog.Phone.Target {
		return false
	}
	original := it.Node == r.Owner && rec.Started.Equal(r.OwnerStarted)
	if c, live := s.app.Calls.Snapshot(expected.Key); live {
		return c.Adopted && c.Guest == "" && c.State == "answered" && !c.Emergency &&
			c.Trunk == expected.Trunk && c.Media == expected.Media && c.Charged == expected.Charged &&
			sameServingLeg(c, expected) && (original || it.Node == s.cl.Name() && rec.Started.Equal(s.started))
	}
	return original
}

func (s *accountReleases) lookupCarrier(id string) (accounts.CarrierDialog, string, func() (*media.Stats, bool), bool) {
	it, ok := s.cl.Get(NSCarrierHangup, id)
	if !ok || it.Del || it.Node == s.cl.Name() {
		return accounts.CarrierDialog{}, "", nil, false
	}
	rec, ok := s.decodeCarrier(it)
	relay := s.app.relay.Load()
	eligible := func() bool {
		return s.app.relay.Load() == relay && s.authority(rec.Serving.Addr, rec.Owner, rec.OwnerStarted) &&
			s.configured(&rec.Dialog) && s.carrierCore(&rec) && rec.active(relay)
	}
	if !ok || !eligible() {
		return accounts.CarrierDialog{}, "", nil, false
	}
	return rec.Dialog, it.Node, func() (*media.Stats, bool) {
		if !eligible() || !s.cl.DeleteCurrent(it) {
			return nil, false
		}
		if rec.Dialog.Account.Media == "" {
			return nil, true
		}
		stats, removed := relay.DetachAccount(rec.Serving, rec.Account)
		if removed {
			s.retireAccountCopy(&rec)
		}
		return &stats, removed
	}, true
}

func (s *accountReleases) retireAccountCopy(r *carrierRecord) {
	s.cl.DeleteMatching(NSMedia, r.Account.Key, func(it cluster.Item) bool {
		return releaseCopyMatches(it, r.Account, r.Owner, s.cl.Name())
	})
}

// Bind charging and trunk capacity to the actual holder while the call
// continues. Otherwise the lost-call sweep can close a talking subscriber
// because the old accounts and application service processes are gone.
func (s *accountReleases) resumeCarrier(serving cluster.Item, rec dialogRecord) bool {
	if rec.Trunk == nil || rec.Ending != nil || rec.Call.Emergency || rec.Call.Leg != "orig" || rec.Call.Guest != "" {
		return false
	}
	it, ok := s.cl.Get(NSCarrierHangup, rec.Call.CallID)
	if !ok || it.Del || it.Node != serving.Node || it.Node == s.cl.Name() {
		return false
	}
	r, ok := s.decodeCarrier(it)
	relay := s.app.relay.Load()
	if !ok || !rec.Started.Equal(r.OwnerStarted) || !sameServingLeg(r.Dialog.Core, rec.Call) ||
		!s.authority(r.Serving.Addr, r.Owner, r.OwnerStarted) ||
		!s.configured(&r.Dialog) || !r.active(relay) || !s.carrierCore(&r) {
		return false
	}
	leg := s.app.legs.shared(rec)
	leg.Call.Adopted = true
	return s.app.S.AdoptCarrier(leg, func(c *calls.Call) bool {
		adopted := false
		s.cl.WithCurrent(it, func(cluster.Item) {
			cur, ok := s.cl.Get(NSDlg, serving.Key)
			if ok && !cur.Del && cur.Node == serving.Node && cur.Rev == serving.Rev && !cur.Expired(time.Now()) && s.app.relay.Load() == relay && r.active(relay) {
				adopted = s.app.Calls.Adopt(c)
			}
		})
		return adopted
	})
}
