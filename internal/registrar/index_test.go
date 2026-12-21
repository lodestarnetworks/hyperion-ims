package registrar

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/ifc"
)

func indexedReg(i int, until time.Time) Registration {
	id := fmt.Sprintf("line%d@ims.invalid", i)
	return Registration{IMPI: id, IMPU: "sip:" + id, GRUU: true, Contacts: []*Contact{{URI: "sip:" + id, Instance: "phone", Path: []string{"edge"}, Expires: until}}}
}

func checkStore(t *testing.T, s *Store) {
	t.Helper()
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := map[*Record]bool{}
	contacts, subs, registered, scheduled, tokens := 0, 0, 0, 0, 0
	for _, r := range s.byIMPU {
		if seen[r] {
			continue
		}
		seen[r] = true
		if r.State == "registered" {
			registered++
		}
		contacts += len(r.Contacts)
		subs += len(r.Subscribers)
		e := s.records[r]
		if e == nil || e.record != r || !slices.Contains(s.byIMPI[privateKey(r.IMPI)], r) {
			t.Fatal("missing reverse index")
		}
		if e.pinned || e.before != nil {
			t.Fatal("snapshot pins retained")
		}
		var due []time.Time
		for _, x := range r.Subscribers {
			due = append(due, x.Expires)
		}
		for _, c := range r.Contacts {
			if c.TempGRUU != "" {
				if s.byTemp[c.TempGRUU] != r {
					t.Fatal("missing GRUU")
				}
				tokens++
			}
			due = append(due, c.Expires)
		}
		if len(due) > 0 {
			scheduled++
			if e.slot < 0 || s.expiry[e.slot] != e || !e.due.Equal(slices.MinFunc(due, time.Time.Compare)) {
				t.Fatal("wrong expiry slot")
			}
		} else if e.slot != -1 {
			t.Fatal("empty record scheduled")
		}
	}
	privateCount := 0
	for _, rs := range s.byIMPI {
		privateCount += len(rs)
	}
	if len(s.records) != len(seen) || privateCount != len(seen) || len(s.byTemp) != tokens || len(s.expiry) != scheduled || registered != s.registered || contacts != s.contacts || subs != s.subs {
		t.Fatalf("inconsistent indexes: records=%d private=%d tokens=%d deadlines=%d", len(s.records), privateCount, len(s.byTemp), len(s.expiry))
	}
	for i := 1; i < len(s.expiry); i++ {
		if s.expiry.Less(i, (i-1)/2) {
			t.Fatal("heap order")
		}
	}
}

func TestIndexChurnAndPrivateIdentity(t *testing.T) {
	now := time.Now()
	s := New()
	req := indexedReg(1, now.Add(time.Hour))
	row, ev := s.Save(req)
	token := row.Contacts[0].TempGRUU
	// Neither the input nor the event may mutate a stored binding.
	req.Contacts[0].Path[0] = "other"
	ev[0].Contact.Expires = now
	if _, c, ok := s.ByTempGRUU(token); !ok || c.Path[0] != "edge" {
		t.Fatal("binding aliases external data")
	}
	req.IMPI = "KIM@IMS.INVALID"
	for i := 1; i <= 500; i++ {
		req.Contacts[0].Expires = now.Add(time.Duration(i) * time.Minute)
		s.Save(req)
	}
	if len(s.ByIMPI("line1@ims.invalid")) != 0 || len(s.ByIMPI("kim@ims.invalid")) != 1 {
		t.Fatal("private identity migration failed")
	}
	if len(s.expiry) != 1 || len(s.Expire(now.Add(400*time.Minute))) != 0 {
		t.Fatal("stale refresh deadline")
	}
	second := indexedReg(2, now.Add(time.Hour))
	second.IMPI = req.IMPI
	s.Save(second)
	s.SetUnregistered("sip:unused@ims.invalid", req.IMPI, nil, nil)
	checkStore(t, s)
	if n := len(s.RemoveByIMPI("KIM@ims.invalid")); n != 3 {
		t.Fatalf("removed %d", n)
	}
	if len(s.byTemp) != 0 {
		t.Fatal("temporary identity leak")
	}
	checkStore(t, s)
}

func TestExpiryEvictionReplicationAndRestore(t *testing.T) {
	now := time.Now()
	s := New()
	req := indexedReg(1, now.Add(time.Hour))
	first, _ := s.Save(req)
	req.Contacts[0].Instance = "phone-2"
	req.MaxContacts = 1
	second, _ := s.Save(req)
	if s.byTemp[first.Contacts[0].TempGRUU] != nil || len(s.byTemp) != 1 {
		t.Fatal("evicted GRUU retained")
	}
	req.Contacts[0].Instance = "phone-3"
	req.MaxContacts = 2
	req.Contacts[0].Expires = now.Add(2 * time.Hour)
	s.Save(req)
	sub, _, err := s.Subscribe(req.IMPU, &Subscriber{CallID: "watch", FromTag: "watcher", Expires: now.Add(30 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "registrations.json")
	save := func() {
		if err := s.SaveFile(path, false); err != nil {
			t.Fatal(err)
		}
	}
	save()
	if _, _, ok := s.NextNotify(req.IMPU, sub.ID); !ok {
		t.Fatal("missing watcher")
	}
	save()
	restored := New()
	if n, err := restored.LoadFile(path); err != nil || n != 1 {
		t.Fatalf("load %d %v", n, err)
	}
	if n, v, ok := restored.NextNotify(req.IMPU, sub.ID); !ok || n != 2 || v != 1 {
		t.Fatal("notify counters were not persisted")
	}
	checkStore(t, restored)
	if len(s.Expire(now.Add(30*time.Minute))) != 0 || !s.dirty || s.subs != 0 {
		t.Fatal("subscription-only expiry missed")
	}
	save()
	if events := s.Expire(now.Add(time.Hour)); len(events) != 1 || s.byTemp[second.Contacts[0].TempGRUU] != nil {
		t.Fatal("partial expiry")
	}
	checkStore(t, s)
	copy, ok := s.Export(key(req.IMPU))
	if !ok {
		t.Fatal("export")
	}
	copy.Aliases = []string{"sip:alternate@ims.invalid"}
	mirror := New()
	mirror.ApplyRemote(copy)
	copy.Contacts[0].Expires = now
	if len(mirror.Expire(now.Add(90*time.Minute))) != 0 || len(mirror.TakeChanges()) != 0 {
		t.Fatal("replica aliasing or echo")
	}
	if _, ok := mirror.Get(copy.Aliases[0]); !ok {
		t.Fatal("replicated alias missing")
	}
	checkStore(t, mirror)
	old, _ := mirror.Get(req.IMPU)
	if _, ok := mirror.UnregisterForRestoration(old); !ok {
		t.Fatal("restoration failed")
	}
	checkStore(t, mirror)
	mirror.RemoveRemote(key(req.IMPU))
	checkStore(t, mirror)
	s.Save(Registration{IMPU: req.IMPU, IMPI: req.IMPI, RemoveAll: true})
	checkStore(t, s)
}

func TestImplicitSetMerge(t *testing.T) {
	s := New()
	now := time.Now()
	first, second := indexedReg(1, now.Add(time.Hour)), indexedReg(2, now.Add(time.Hour))
	s.Save(first)
	s.Save(second)
	sub := &ifc.Subscription{Profiles: []ifc.ServiceProfile{{Identities: []ifc.PublicIdentity{{URI: first.IMPU}, {URI: second.IMPU}}}}}
	if s.UpdateProfile(strings.ToUpper(first.IMPI), nil, sub) != 1 {
		t.Fatal("profile update")
	}
	checkStore(t, s)
	if len(s.ByIMPI(second.IMPI)) != 0 || len(s.ByIMPI(first.IMPI)) != 2 {
		t.Fatal("stale identity after merge")
	}
}

func TestSnapshotConcurrentIndexChanges(t *testing.T) {
	s := New()
	path := filepath.Join(t.TempDir(), "registrations.json")
	now := time.Now()
	for i := 0; i < 513; i++ {
		s.Save(indexedReg(i, now.Add(time.Hour)))
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			req := indexedReg(i%513, now.Add(time.Duration(i+1)*time.Minute))
			s.Save(req)
			s.Subscribe(req.IMPU, &Subscriber{ID: "watch", CallID: "watch", Expires: now.Add(time.Hour)})
			s.NextNotify(req.IMPU, "watch")
			s.AddThirdParty(req.IMPU, "server")
			s.ByIMPI(req.IMPI)
			s.Counts()
			if i%7 == 0 {
				s.Remove(req.IMPU)
			}
		}
	}()
	for i := 0; i < 5; i++ {
		if err := s.SaveFile(path, true); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var snap snapshot
		if err = json.Unmarshal(b, &snap); err != nil {
			t.Fatal(err)
		}
		for _, r := range snap.Records {
			if r == nil || r.Updated.After(snap.Saved) {
				t.Fatal("snapshot contains a post-capture change")
			}
		}
	}
	wg.Wait()
	checkStore(t, s)
}

// Deliberately opt in. This is an in-memory registrar and local filesystem
// exercise, without endpoints, signalling, credentials, HSS, or cluster peers.
func TestRegistrarScaleLifecycle(t *testing.T) {
	if os.Getenv("HYPERION_REGISTRAR_LOAD") != "1" {
		t.Skip("set HYPERION_REGISTRAR_LOAD=1 for the 100k local store test")
	}
	const lines = 100000
	s := New()
	path := filepath.Join(t.TempDir(), "registrations.json")
	now := time.Now()
	for i := 0; i < lines; i++ {
		req := indexedReg(i, now.Add(time.Hour))
		req.Contacts[0].CSeq = 1
		s.Save(req)
	}
	populated := time.Now()
	for i := 0; i < lines; i++ {
		req := indexedReg((i*7919)%lines, now.Add(2*time.Hour))
		req.Contacts[0].CSeq = 2
		s.Save(req)
	}
	refreshed := time.Now()
	if len(s.expiry) != lines || len(s.byTemp) != lines || len(s.Expire(now.Add(90*time.Minute))) != 0 {
		t.Fatal("stale entries after full refresh")
	}
	if err := s.SaveFile(path, true); err != nil {
		t.Fatal(err)
	}
	saved := time.Now()
	restored := New()
	if n, err := restored.LoadFile(path); n != lines || err != nil {
		t.Fatalf("restored %d: %v", n, err)
	}
	loaded := time.Now()
	for i := 0; i < lines; i++ {
		id := fmt.Sprintf("line%d@ims.invalid", i)
		r, ok := restored.Get("sip:" + id)
		if !ok || len(restored.ByIMPI(id)) != 1 || len(r.Contacts) != 1 || r.Contacts[0].CSeq != 2 || r.Contacts[0].TempGRUU == "" {
			t.Fatalf("restoration mismatch at %d", i)
		}
	}
	for i := 0; i < lines; i += 10 {
		restored.RemoveByIMPI(fmt.Sprintf("line%d@ims.invalid", i))
	}
	beforeExpiry := time.Now()
	if n := len(restored.Expire(now.Add(3 * time.Hour))); n != 90000 {
		t.Fatalf("expired %d records", n)
	}
	expired := time.Now()
	checkStore(t, restored)
	t.Logf("lines=%d insert=%v refresh=%v snapshot=%v reload=%v validated=%d removed=10000 expired=90000 expiry_burst=%v", lines, populated.Sub(now), refreshed.Sub(populated), saved.Sub(refreshed), loaded.Sub(saved), lines, expired.Sub(beforeExpiry))
}
