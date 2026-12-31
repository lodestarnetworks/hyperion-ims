package app

import (
	"bytes"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/scscf"
)

// A confirmed account call after one carrier challenge. The serving leg
// owns charging and its relay. Only some accounts have a relay of their own.
func carrierHangupFixture(t *testing.T, builtin bool) (*accountReleases, carrierRecord) {
	t.Helper()
	s, _ := releaseFixture(t)
	var err error
	s.carrier, err = clusterSeal(s.cl.Secret(), "hyperion/cluster/carrier-hangup/v1")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	s.started = now.Add(-time.Hour)
	const id = "outbound@lab.invalid"
	const phone = "<sip:441632960747@voice.test>;tag=phone"
	const contact = "sip:441632960747@192.0.2.41:37007"
	r := carrierRecord{Version: 1, Owner: s.cl.Name(), OwnerStarted: s.started, Until: now.Add(12 * time.Hour).UnixNano()}
	d := &r.Dialog
	d.Account = calls.Call{Key: calls.Key("accounts", id, "o"), CallID: id, Function: "accounts", Leg: "orig",
		UE: "441632960747", Caller: "+441632960747", Callee: "tel:+442079460000", FromTag: "phone", ToTag: "carrier",
		Created: now.Add(-time.Second), Answered: now, State: "answered"}
	d.Core = calls.Call{Key: calls.Key("scscf", id, "orig"), CallID: id, Function: "scscf", Leg: "orig",
		Caller: "tel:" + d.Account.Caller, Callee: d.Account.Callee, FromTag: "phone", ToTag: "carrier", Trunk: "carrier",
		Created: now.Add(-900 * time.Millisecond), Answered: now.Add(-time.Millisecond), State: "answered", Media: "builtin", Charged: true}
	d.TAS, d.Highest = true, [2]uint32{2, 0}
	d.TrunkLocal = netip.MustParseAddrPort("192.0.2.11:5080")
	d.Phone = accounts.ReleasePhone{Local: netip.MustParseAddrPort("192.0.2.11:28060"), Remote: netip.MustParseAddrPort("192.0.2.41:37007"),
		Listener: "acc", Contact: contact, Target: contact, Registration: "registered@lab.invalid", Sequence: 4,
		From: "<tel:+442079460000>;tag=carrier", To: phone}
	d.Far = accounts.ReleasePhone{From: phone, To: "<sip:442079460000@192.0.2.31>;tag=carrier", Target: "sip:carrier@192.0.2.31:5060"}
	r.Trunk = scscf.TrunkLeg{Trunk: "carrier", FromTag: "phone", OrigFrom: phone, TrunkFrom: "<sip:441632960747@192.0.2.31>;tag=phone", CSeqOffset: 1}
	r.Serving = media.SessionToken{Key: d.Core.Key, CallID: id, Addr: d.Phone.Local.Addr(), Incarnation: strings.Repeat("a", 32)}
	if builtin {
		d.Account.Media = "builtin"
		r.Account = media.SessionToken{Key: d.Account.Key, CallID: id, Addr: d.Phone.Local.Addr(), Incarnation: strings.Repeat("b", 32)}
	}
	if !d.Valid(id) || !r.validTokens() {
		t.Fatal("invalid synthetic carrier dialog")
	}
	return s, r
}

func storeCarrierHangup(t *testing.T, s *accountReleases, r carrierRecord) cluster.Item {
	t.Helper()
	id := r.Dialog.Account.CallID
	data := s.carrier.Seal(nil, nil, releaseJSON(t, r), []byte(id))
	it, err := s.cl.Put(NSCarrierHangup, id, data, time.Unix(0, r.Until))
	if err != nil {
		t.Fatal(err)
	}
	return it
}

func TestCarrierHangupStorage(t *testing.T) {
	for _, builtin := range []bool{false, true} {
		s, r := carrierHangupFixture(t, builtin)
		it := storeCarrierHangup(t, s, r)
		if got, ok := s.decodeCarrier(it); !ok || !reflect.DeepEqual(got, r) {
			t.Fatalf("carrier release did not round trip, account relay %v", builtin)
		}
		for _, text := range []string{r.Dialog.Phone.Target, r.Dialog.Far.Target, r.Trunk.TrunkFrom, r.Serving.Incarnation} {
			if bytes.Contains(it.Data, []byte(text)) {
				t.Fatal("plaintext dialog or relay data in stored value")
			}
		}
		if _, _, consume, ok := s.lookupCarrier(it.Key); ok || consume != nil {
			t.Fatal("original writer received recovery authority")
		}
		other := s.seal.Seal(nil, nil, releaseJSON(t, r), []byte(it.Key))
		for name, edit := range map[string]func(*cluster.Item){
			"account release key": func(v *cluster.Item) { v.Data = releaseJSON(t, other) },
			"account namespace":   func(v *cluster.Item) { v.NS = NSAccountDialog },
			"other writer":        func(v *cluster.Item) { v.Node = "other" },
			"other call":          func(v *cluster.Item) { v.Key = "other@lab.invalid" },
			"changed expiry":      func(v *cluster.Item) { v.Exp++ },
			"withdrawn":           func(v *cluster.Item) { v.Del = true },
		} {
			v := it
			edit(&v)
			if _, ok := s.decodeCarrier(v); ok {
				t.Errorf("accepted %s, account relay %v", name, builtin)
			}
		}
		r.Until = time.Now().Add(-time.Second).UnixNano()
		if _, ok := s.decodeCarrier(storeCarrierHangup(t, s, r)); ok {
			t.Fatal("accepted expired carrier record")
		}
	}
}

func TestCarrierHangupRejectRecord(t *testing.T) {
	s, r := carrierHangupFixture(t, true)
	for name, edit := range map[string]func(*carrierRecord){
		"unknown version":       func(v *carrierRecord) { v.Version++ },
		"missing process start": func(v *carrierRecord) { v.OwnerStarted = time.Time{} },
		"wrong caller tag":      func(v *carrierRecord) { v.Trunk.FromTag = "another" },
		"other trunk":           func(v *carrierRecord) { v.Trunk.Trunk = "another" },
		"recorded trunk":        func(v *carrierRecord) { v.Trunk.Record = true },
		"unconfirmed call":      func(v *carrierRecord) { v.Dialog.Account.State = "early" },
		"other phone listener":  func(v *carrierRecord) { v.Dialog.Phone.Local = v.Dialog.TrunkLocal },
		"carrier needs DNS":     func(v *carrierRecord) { v.Dialog.Far.Target = "sip:carrier@other.invalid" },
		"unexpected relay":      func(v *carrierRecord) { v.Dialog.Account.Media = "" },
		"missing account relay": func(v *carrierRecord) { v.Account = media.SessionToken{} },
		"wrong account key":     func(v *carrierRecord) { v.Account.Key = v.Serving.Key },
		"wrong serving call":    func(v *carrierRecord) { v.Serving.CallID = "another" },
		"wrong serving address": func(v *carrierRecord) { v.Serving.Addr = v.Serving.Addr.Next() },
		"wrong account address": func(v *carrierRecord) { v.Account.Addr = v.Account.Addr.Next() },
		"zero generation":       func(v *carrierRecord) { v.Serving.Incarnation = strings.Repeat("0", 32) },
		"shared generation":     func(v *carrierRecord) { v.Account.Incarnation = v.Serving.Incarnation },
	} {
		t.Run(name, func(t *testing.T) {
			v := r
			edit(&v)
			if _, ok := s.decodeCarrier(storeCarrierHangup(t, s, v)); ok {
				t.Fatal("accepted inconsistent carrier release")
			}
		})
	}
}

func TestCarrierHangupWithdrawal(t *testing.T) {
	s, r := carrierHangupFixture(t, false)
	for _, leg := range []calls.Call{r.Dialog.Core, r.Dialog.Account} {
		first := storeCarrierHangup(t, s, r)
		current := storeCarrierHangup(t, s, r)
		if s.cl.DeleteCurrent(first) {
			t.Fatal("stale claim consumed a newer publication")
		}
		old := leg
		old.Created = old.Created.Add(-time.Minute)
		s.withdrawCarrier(old)
		if got, ok := s.cl.Get(current.NS, current.Key); !ok || !reflect.DeepEqual(got, current) {
			t.Fatal("late call end removed a replacement")
		}
		s.withdrawCarrier(leg)
		if got, ok := s.cl.Get(current.NS, current.Key); !ok || !got.Del || s.cl.DeleteCurrent(current) {
			t.Fatalf("descriptor still usable after %s ended", leg.Function)
		}
	}
}

func TestCarrierHangupCurrentCore(t *testing.T) {
	s, r := carrierHangupFixture(t, false)
	leg := r.Dialog.Core
	write := func(t *testing.T, edit func(*dialogRecord)) {
		t.Helper()
		trunk := r.Trunk
		dialog := &proxy.DialogState{CallerTag: leg.FromTag,
			Caller: proxy.SideState{Target: r.Dialog.Phone.Target, From: r.Dialog.Phone.From, To: r.Dialog.Phone.To},
			Callee: proxy.SideState{Target: r.Dialog.Far.Target, From: trunk.TrunkFrom, To: r.Dialog.Far.To, CSeq: 3}}
		rec := dialogRecord{Call: leg, Started: s.started, Trunk: &trunk, Dialog: dialog, Credit: &scscf.CreditState{Session: "test-credit"}}
		if edit != nil {
			edit(&rec)
		}
		if _, err := s.cl.Put(NSDlg, leg.Key, rec, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if s.carrierCore(&r) {
		t.Fatal("missing serving record authorised release")
	}
	write(t, nil)
	if !s.carrierCore(&r) {
		t.Fatal("refused the original serving record")
	}
	for name, edit := range map[string]func(*dialogRecord){
		"restarted owner":    func(v *dialogRecord) { v.Started = v.Started.Add(time.Second) },
		"reused call key":    func(v *dialogRecord) { v.Call.Created = v.Call.Created.Add(time.Millisecond) },
		"other answer":       func(v *dialogRecord) { v.Call.ToTag = "other" },
		"pending end":        func(v *dialogRecord) { v.Ending = &legEnding{Owner: r.Owner} },
		"guest":              func(v *dialogRecord) { v.Call.Guest = "other" },
		"missing credit":     func(v *dialogRecord) { v.Credit = nil },
		"other translation":  func(v *dialogRecord) { v.Trunk.CSeqOffset++ },
		"another answer":     func(v *dialogRecord) { v.Answers = []string{"carrier", "second"} },
		"no serving dialog":  func(v *dialogRecord) { v.Dialog = nil },
		"new phone target":   func(v *dialogRecord) { v.Dialog.Caller.Target += ";changed" },
		"new carrier target": func(v *dialogRecord) { v.Dialog.Callee.Target += ";changed" },
	} {
		t.Run(name, func(t *testing.T) {
			write(t, edit)
			if s.carrierCore(&r) {
				t.Fatal("accepted a different serving record")
			}
		})
	}
	// After republication only the matching live adopted leg may act.
	r.Owner = "prior-owner"
	r.OwnerStarted = s.started.Add(-time.Hour)
	write(t, nil)
	if s.carrierCore(&r) {
		t.Fatal("new writer without a local adoption")
	}
	live := leg
	live.Adopted = true
	if !s.app.Calls.Adopt(&live) || !s.carrierCore(&r) {
		t.Fatal("refused the successor's matching adopted leg")
	}
	for name, edit := range map[string]func(*calls.Call){
		"guest":      func(c *calls.Call) { c.Guest = "another" },
		"new call":   func(c *calls.Call) { c.Adopted = false },
		"charging":   func(c *calls.Call) { c.Charged = false },
		"trunk":      func(c *calls.Call) { c.Trunk = "another" },
		"media":      func(c *calls.Call) { c.Media = "" },
		"unanswered": func(c *calls.Call) { c.State = "early" },
	} {
		t.Run("adopted "+name, func(t *testing.T) {
			s.app.Calls.Update(leg.Key, edit)
			if s.carrierCore(&r) {
				t.Error("stale replica outweighed the live leg")
			}
			s.app.Calls.Update(leg.Key, func(c *calls.Call) {
				c.Guest, c.Adopted, c.Charged, c.Trunk, c.Media, c.State = "", true, leg.Charged, leg.Trunk, leg.Media, leg.State
			})
		})
	}
}

// Reusing the same keys and Call-ID must not give an old release record
// authority over the new sessions. The standby cannot release either one.
func TestCarrierHangupActiveGeneration(t *testing.T) {
	vip := netip.MustParseAddr("127.83.72.1")
	defer failover.SetFloating(failover.Floating())
	failover.SetFloating([]netip.Addr{vip})
	relay, err := media.NewRelay([]media.Interface{{Bind: vip}}, 43300, 43399, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, r := carrierHangupFixture(t, false)
	offer := func(c calls.Call) media.SessionToken {
		t.Helper()
		if _, err := relay.Offer(t.Context(), media.SDP{Key: c.Key, CallID: c.CallID, FromCaller: true, Body: pcmaSDP(41000)}); err != nil {
			t.Fatal(err)
		}
		token, ok := relay.ActiveToken(c.Key)
		if !ok || token.Addr != vip || !token.ValidIncarnation() {
			t.Fatal("missing active relay generation")
		}
		return token
	}
	defer func() {
		for _, key := range []string{r.Dialog.Core.Key, r.Dialog.Account.Key} {
			_, _ = relay.Delete(t.Context(), key)
		}
	}()
	r.Serving = offer(r.Dialog.Core)
	if r.active(nil) || !r.active(relay) {
		t.Fatal("single serving relay eligibility")
	}
	old := r
	if !relay.DeleteActive(old.Serving) {
		t.Fatal("original relay not released")
	}
	r.Serving = offer(r.Dialog.Core)
	if old.active(relay) || !r.active(relay) {
		t.Fatal("confused serving generations")
	}
	r.Dialog.Account.Media = "builtin"
	r.Account = offer(r.Dialog.Account)
	if !r.active(relay) {
		t.Fatal("refused a matching relay pair")
	}
	relay.Standby(vip)
	if r.active(relay) {
		t.Fatal("standby pair authorised release")
	}
	relay.Activate(vip)
	old = r
	if _, ok := relay.DetachAccount(old.Serving, old.Account); !ok {
		t.Fatal("original account relay not released")
	}
	r.Account = offer(r.Dialog.Account)
	if old.active(relay) || !r.active(relay) {
		t.Fatal("confused account generations")
	}
}
