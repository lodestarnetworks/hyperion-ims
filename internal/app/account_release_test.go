package app

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/scscf"
)

// No listeners, addresses, peers or real phone records are needed here.
func releaseFixture(t *testing.T) (*accountReleases, releaseRecord) {
	t.Helper()
	dir := t.TempDir()
	if err := cluster.Init(dir, "test", "owner-a"); err != nil {
		t.Fatal(err)
	}
	cl, err := cluster.New(cluster.Options{Node: "owner-a", Dir: dir, Listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	seal, err := releaseSeal(cl.Secret())
	if err != nil {
		t.Fatal(err)
	}
	a := &App{Calls: calls.NewTable(8, ""), A: &accounts.Accounts{}, S: &scscf.SCSCF{}, float: &floating{}}
	now := time.Now().UTC()
	const id = "confirmed@lab.invalid"
	r := releaseRecord{Version: 1, Owner: cl.Name(), Until: now.Add(12 * time.Hour).UnixNano()}
	d := &r.Dialog
	d.CoreCreated, d.CoreSteps, d.Highest = now.Add(-time.Second), []string{"term"}, [2]uint32{17, 2}
	local := netip.MustParseAddrPort("192.0.2.5:5060")
	users := [2]string{"alice-lab", "bob-lab"}
	headers := [2]string{"<sip:alice-lab@lab.invalid>;tag=caller-tag", "<sip:bob-lab@lab.invalid>;tag=callee-tag"}
	for i, leg := range []string{"o", "t"} {
		key := calls.Key("accounts", id, leg)
		d.Calls[i] = calls.Call{Key: key, CallID: id, Function: "accounts", Leg: []string{"orig", "term"}[i],
			UE: users[i], Caller: users[0], Callee: users[1], FromTag: "caller-tag", ToTag: "callee-tag",
			State: "answered", Created: now.Add(-2 * time.Second), Answered: now, Media: "builtin"}
		remote := netip.MustParseAddrPort([]string{"192.0.2.11:5070", "192.0.2.12:5080"}[i])
		target := "sip:" + users[i] + "@" + remote.String()
		d.Phones[i] = accounts.ReleasePhone{Local: local, Remote: remote, Listener: "phones",
			Contact: target, Target: target, Registration: users[i] + "-registration", Sequence: 4,
			From: headers[1-i], To: headers[i]}
		r.Pair[i] = media.SessionToken{Key: key, CallID: id, Addr: local.Addr(), Incarnation: strings.Repeat([]string{"a", "b"}[i], 32)}
	}
	if !d.Valid(id) {
		t.Fatal("invalid synthetic account dialog")
	}
	return &accountReleases{app: a, cl: cl, seal: seal}, r
}

func releaseJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func storeRelease(t *testing.T, s *accountReleases, r releaseRecord) cluster.Item {
	t.Helper()
	id := r.Dialog.Calls[0].CallID
	ciphertext := s.seal.Seal(nil, nil, releaseJSON(t, r), []byte(id))
	it, err := s.cl.Put(NSAccountDialog, id, ciphertext, time.Unix(0, r.Until))
	if err != nil {
		t.Fatal(err)
	}
	return it
}

func TestAccountReleaseStorage(t *testing.T) {
	if _, err := releaseSeal(make([]byte, 31)); err == nil {
		t.Fatal("accepted a short cluster secret")
	}
	s, r := releaseFixture(t)
	it := storeRelease(t, s, r)
	again := storeRelease(t, s, r)
	if bytes.Equal(it.Data, again.Data) {
		t.Fatal("identical stored ciphertext for repeated sealing")
	}
	for _, sensitive := range []string{"alice-lab", "bob-lab", "192.0.2.11", "caller-tag", r.Pair[1].Incarnation} {
		if bytes.Contains(it.Data, []byte(sensitive)) {
			t.Fatal("plaintext phone or relay data in cluster value")
		}
	}
	got, ok := s.decode(it)
	if !ok || !reflect.DeepEqual(got, r) {
		t.Fatal("valid release descriptor failed round trip")
	}
	other, err := releaseSeal(bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := (&accountReleases{seal: other}).decode(it); ok {
		t.Fatal("different cluster secret accepted")
	}
	if _, _, release, ok := s.lookup(it.Key); ok || release != nil {
		t.Fatal("local writer received recovery authority")
	}
}

func TestAccountReleaseRejectEnvelope(t *testing.T) {
	s, r := releaseFixture(t)
	it := storeRelease(t, s, r)
	var raw []byte
	if err := json.Unmarshal(it.Data, &raw); err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	// Keep each outer field and embedded ID valid to test the AAD independently.
	wrongAAD := s.seal.Seal(nil, nil, releaseJSON(t, r), []byte("other@lab.invalid"))
	badJSON := s.seal.Seal(nil, nil, []byte("{"), []byte(it.Key))
	oversized := s.seal.Seal(nil, nil, append(releaseJSON(t, r), bytes.Repeat([]byte(" "), releaseLimit)...), []byte(it.Key))
	for name, edit := range map[string]func(*cluster.Item){
		"wrong writer":    func(v *cluster.Item) { v.Node = "owner-b" },
		"wrong namespace": func(v *cluster.Item) { v.NS = NSDlg },
		"wrong key":       func(v *cluster.Item) { v.Key = "other@lab.invalid" },
		"altered expiry":  func(v *cluster.Item) { v.Exp++ },
		"no expiry":       func(v *cluster.Item) { v.Exp = 0 },
		"tombstone":       func(v *cluster.Item) { v.Del = true },
		"tampered":        func(v *cluster.Item) { v.Data = releaseJSON(t, raw) },
		"wrong AAD":       func(v *cluster.Item) { v.Data = releaseJSON(t, wrongAAD) },
		"bad JSON":        func(v *cluster.Item) { v.Data = releaseJSON(t, badJSON) },
		"truncated":       func(v *cluster.Item) { v.Data = releaseJSON(t, raw[:s.seal.Overhead()-1]) },
		"bad envelope":    func(v *cluster.Item) { v.Data = []byte("null") },
		"oversized":       func(v *cluster.Item) { v.Data = releaseJSON(t, oversized) },
	} {
		t.Run(name, func(t *testing.T) {
			change := it
			edit(&change)
			if _, ok := s.decode(change); ok {
				t.Fatal("accepted invalid envelope")
			}
		})
	}
	r.Until = time.Now().Add(-time.Minute).UnixNano()
	if _, ok := s.decode(storeRelease(t, s, r)); ok {
		t.Fatal("accepted expired item with matching authenticated expiry")
	}
}

func TestAccountReleaseRejectRecord(t *testing.T) {
	s, r := releaseFixture(t)
	for name, edit := range map[string]func(*releaseRecord){
		"unknown version":       func(v *releaseRecord) { v.Version++ },
		"wrong owner":           func(v *releaseRecord) { v.Owner = "somebody-else" },
		"unconfirmed":           func(v *releaseRecord) { v.Dialog.Calls[1].State = "early" },
		"invalid steps":         func(v *releaseRecord) { v.Dialog.CoreSteps = []string{"external"} },
		"invalid target":        func(v *releaseRecord) { v.Dialog.Phones[0].Target += "\r\n" },
		"wrong generation key":  func(v *releaseRecord) { v.Pair[0].Key = v.Pair[1].Key },
		"wrong generation call": func(v *releaseRecord) { v.Pair[1].CallID = "unrelated" },
		"wrong VIP":             func(v *releaseRecord) { v.Pair[1].Addr = netip.MustParseAddr("192.0.2.20") },
		"missing generation":    func(v *releaseRecord) { v.Pair[0].Incarnation = "" },
		"nonhex generation":     func(v *releaseRecord) { v.Pair[1].Incarnation = strings.Repeat("g", 32) },
		"zero generation":       func(v *releaseRecord) { v.Pair[0].Incarnation = strings.Repeat("0", 32) },
		"duplicate generations": func(v *releaseRecord) { v.Pair[0].Incarnation = v.Pair[1].Incarnation },
	} {
		t.Run(name, func(t *testing.T) {
			change := r
			edit(&change)
			if _, ok := s.decode(storeRelease(t, s, change)); ok {
				t.Fatal("accepted malformed authenticated content")
			}
		})
	}
}

func TestAccountReleaseStaleCallEnd(t *testing.T) {
	s, r := releaseFixture(t)
	ended := 0
	s.app.Calls.OnEnd = func(c calls.Call) { ended++ }
	if err := s.app.replicateAccountReleases(s.cl, config.Cluster{RecoverAccountDialogs: true}); err != nil {
		t.Fatal(err)
	}
	it := storeRelease(t, s, r)
	stale := r.Dialog.Calls[1]
	stale.Created = stale.Created.Add(-time.Hour)
	s.app.Calls.OnEnd(stale)
	if got, ok := s.cl.Get(it.NS, it.Key); !ok || !reflect.DeepEqual(got, it) {
		t.Fatal("previous call end removed a reused dialog")
	}
	s.app.Calls.OnEnd(r.Dialog.Calls[1])
	if got, ok := s.cl.Get(it.NS, it.Key); !ok || !got.Del || len(got.Data) != 0 {
		t.Fatal("matching end did not withdraw descriptor")
	}
	if ended != 2 {
		t.Fatal("previous call-end hook was not preserved")
	}
}

func TestAccountReleaseRequiresMatchingCore(t *testing.T) {
	s, r := releaseFixture(t)
	it := storeRelease(t, s, r)
	key := calls.Key("scscf", it.Key, "term")
	leg := r.Dialog.Calls[0]
	leg.Key, leg.Function, leg.Leg, leg.Media, leg.Created = key, "scscf", "term", "", r.Dialog.CoreCreated
	write := func(t *testing.T, rec dialogRecord, expires time.Time) {
		t.Helper()
		if _, err := s.cl.Put(NSDlg, key, rec, expires); err != nil {
			t.Fatal(err)
		}
	}
	eligible := func(t *testing.T, want bool) {
		t.Helper()
		if s.validCore(it, r.Dialog) != want {
			t.Fatalf("expected matching core leg = %v", want)
		}
	}
	eligible(t, false)
	until := time.Now().Add(time.Hour)
	write(t, dialogRecord{Call: leg}, until)
	eligible(t, true)
	wrongWriter := it
	wrongWriter.Node = "owner-b"
	if s.validCore(wrongWriter, r.Dialog) {
		t.Fatal("different writers authorised a release")
	}
	write(t, dialogRecord{Call: leg}, time.Now().Add(-time.Hour))
	eligible(t, false)
	for name, edit := range map[string]func(*dialogRecord){
		"reused key":       func(v *dialogRecord) { v.Call.Created = v.Call.Created.Add(time.Minute) },
		"other dialog":     func(v *dialogRecord) { v.Call.ToTag = "other-tag" },
		"charged":          func(v *dialogRecord) { v.Call.Charged = true },
		"carrier leg":      func(v *dialogRecord) { v.Trunk = &scscf.TrunkLeg{} },
		"unexpected media": func(v *dialogRecord) { v.Call.Media = "builtin" },
	} {
		t.Run(name, func(t *testing.T) {
			rec := dialogRecord{Call: leg}
			edit(&rec)
			write(t, rec, until)
			eligible(t, false)
		})
	}
	write(t, dialogRecord{Call: leg}, until)
	eligible(t, true)
	s.app.Calls.Start(&leg)
	eligible(t, false)
}

func TestServingReplicaReorderedCallbacks(t *testing.T) {
	s, r := releaseFixture(t)
	first := r.Dialog.Calls[0]
	first.Key, first.Function, first.Leg, first.Media = calls.Key("scscf", first.CallID, "term"), "scscf", "term", ""
	old, next := first, first
	next.Created = next.Created.Add(time.Second)
	next.Answered = next.Answered.Add(time.Second)
	next.ToTag = "new"
	a, cl := s.app, s.cl
	a.Calls.Start(&first)
	a.publishServingLeg(cl, old, time.Time{})
	if it, ok := cl.Get(NSDlg, first.Key); !ok || it.Del {
		t.Fatal("first answer not published")
	}
	ended, ok := a.Calls.End(first.Key, 200, "OK", "party")
	if !ok {
		t.Fatal("missing live leg")
	}
	withdrawServingLeg(cl, ended)
	a.publishServingLeg(cl, old, time.Time{})
	if it, _ := cl.Get(NSDlg, first.Key); !it.Del {
		t.Fatal("late answer restored a closed leg")
	}
	a.Calls.Start(&next)
	a.publishServingLeg(cl, next, time.Time{})
	fresh, _ := cl.Get(NSDlg, first.Key)
	if fresh.Del {
		t.Fatal("new answer not published")
	}
	a.publishServingLeg(cl, old, time.Time{})
	withdrawServingLeg(cl, ended)
	if got, _ := cl.Get(NSDlg, first.Key); !reflect.DeepEqual(got, fresh) {
		t.Fatal("late callbacks modified replacement")
	}
}

func TestReleaseBeforeMediaPublication(t *testing.T) {
	s, r := releaseFixture(t)
	// Separate local relay ownership from the name stored in the old
	// snapshot. The old owner remains the recorded writer until promotion.
	put := func(tok media.SessionToken) cluster.Item {
		t.Helper()
		v := media.Snapshot{Key: tok.Key, CallID: tok.CallID, Addr: tok.Addr, Incarnation: tok.Incarnation}
		it, err := s.cl.Put(NSMedia, tok.Key, v, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return it
	}
	stale := put(r.Pair[0])
	if !releaseCopyMatches(stale, r.Pair[0], r.Owner, "owner-b") ||
		!releaseCopyMatches(stale, r.Pair[0], "owner-b", r.Owner) ||
		releaseCopyMatches(stale, r.Pair[0], "owner-c", "owner-b") {
		t.Fatal("wrong promotion boundary")
	}
	replacement := r.Pair[1]
	replacement.Incarnation = strings.Repeat("c", 32)
	fresh := put(replacement)
	s.retireMediaCopies(r)
	if got, _ := s.cl.Get(NSMedia, stale.Key); !got.Del {
		t.Fatal("old standby left behind")
	}
	if s.cl.WithCurrent(stale, func(cluster.Item) { t.Fatal("stale bootstrap reinstalled a withdrawn session") }) {
		t.Fatal("visited old revision")
	}
	if got, _ := s.cl.Get(NSMedia, fresh.Key); !reflect.DeepEqual(got, fresh) {
		t.Fatal("replacement was withdrawn")
	}
	relay := new(media.Relay)
	s.app.relay.Store(relay)
	s.app.publishMedia(s.cl, relay, stale.Key, true)
	if got, _ := s.cl.Get(NSMedia, stale.Key); !got.Del {
		t.Fatal("late refresh recreated retired media")
	}
}
