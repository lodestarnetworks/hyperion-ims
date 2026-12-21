package registrar

import (
	"path/filepath"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/ifc"
)

const profile = `<?xml version="1.0"?><IMSSubscription><PrivateID>001@ims.example</PrivateID><ServiceProfile>
<PublicIdentity><BarringIndication>1</BarringIndication><Identity>sip:001@ims.example</Identity></PublicIdentity>
<PublicIdentity><Identity>sip:+447700900001@ims.example</Identity></PublicIdentity>
<PublicIdentity><Identity>tel:+447700900001</Identity></PublicIdentity>
</ServiceProfile></IMSSubscription>`

func TestRegistrationLifecycle(t *testing.T) {
	s := New()
	sub, err := ifc.Parse([]byte(profile))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c1 := &Contact{URI: "sip:001@10.46.0.2:5060", Expires: now.Add(time.Hour), Instance: "<urn:gsma:imei:1>", RegID: "1", Path: []string{"<sip:term@pcscf:5060;lr>"}}
	rec, ev := s.Save(Registration{IMPI: "001@ims.example", IMPU: "sip:001@ims.example", UserData: []byte(profile), Sub: sub, Contacts: []*Contact{c1}})
	if rec.State != "registered" || len(ev) != 1 || ev[0].Kind != "registered" {
		t.Fatalf("initial registration: %+v %+v", rec, ev)
	}
	if !rec.IsBarred("sip:001@ims.example") || rec.IsBarred("tel:+447700900001") {
		t.Fatalf("barring: %v", rec.Barred)
	}
	// Every identity of the implicit set reaches the same binding.
	for _, id := range []string{"tel:+447700900001", "sip:+447700900001@IMS.example;user=phone", "tel:+44-7700-900001"} {
		cs, _, ok := s.Contacts(id)
		if !ok || len(cs) != 1 || cs[0].URI != c1.URI {
			t.Fatalf("lookup %s: %v %v", id, ok, cs)
		}
	}
	// A refresh from the same instance replaces, a second device adds.
	c1b := *c1
	c1b.URI = "sip:001@10.46.0.2:5062"
	c1b.Expires = now.Add(2 * time.Hour)
	c2 := &Contact{URI: "sip:001@10.46.0.9:5060", Expires: now.Add(time.Hour), Instance: "<urn:gsma:imei:2>", RegID: "1"}
	rec, ev = s.Save(Registration{IMPI: "001@ims.example", IMPU: "sip:001@ims.example", Contacts: []*Contact{&c1b, c2}})
	if len(rec.Contacts) != 2 || ev[0].Kind != "refreshed" || ev[1].Kind != "registered" {
		t.Fatalf("refresh: %d contacts, events %+v", len(rec.Contacts), ev)
	}
	// Reg event subscription.
	sw, _, err := s.Subscribe("tel:+447700900001", &Subscriber{CallID: "c", FromTag: "f", Contact: "sip:ue", Expires: now.Add(time.Hour)})
	if err != nil || sw.ID == "" {
		t.Fatalf("subscribe: %v", err)
	}
	if cseq, v, ok := s.NextNotify("sip:+447700900001@ims.example", sw.ID); !ok || cseq != 1 || v != 0 {
		t.Fatalf("notify counters %d %d %v", cseq, v, ok)
	}
	// Snapshot round trip keeps bindings, profile and barring.
	path := filepath.Join(t.TempDir(), "reg.json")
	if err := s.SaveFile(path, true); err != nil {
		t.Fatal(err)
	}
	s2 := New()
	if n, err := s2.LoadFile(path); err != nil || n != 1 {
		t.Fatalf("load: %d %v", n, err)
	}
	r2, ok := s2.Get("tel:+447700900001")
	if !ok || len(r2.Contacts) != 2 || r2.Subscription() == nil || !r2.IsBarred("sip:001@ims.example") || len(r2.Subscribers) != 1 {
		t.Fatalf("restored record %+v", r2)
	}
	// Expiry removes one device, then the whole record.
	evs := s.Expire(now.Add(90 * time.Minute))
	if len(evs) != 1 || evs[0].Contact.URI != c2.URI || evs[0].Record.State != "registered" {
		t.Fatalf("first expiry %+v", evs)
	}
	evs = s.Expire(now.Add(3 * time.Hour))
	if len(evs) != 1 || evs[0].Record.State != "terminated" {
		t.Fatalf("final expiry %+v", evs)
	}
	if _, ok := s.Get("tel:+447700900001"); ok {
		t.Fatal("record should be gone")
	}
}

func TestDeregistrationAndWildcard(t *testing.T) {
	s := New()
	now := time.Now()
	s.Save(Registration{IMPI: "x", IMPU: "sip:a@ims.example", Contacts: []*Contact{{URI: "sip:a@1.2.3.4", Expires: now.Add(time.Hour)}}})
	rec, ev := s.Save(Registration{IMPI: "x", IMPU: "sip:a@ims.example", RemoveAll: true})
	if rec.State != "terminated" || len(ev) != 1 || ev[0].Kind != "unregistered" {
		t.Fatalf("wildcard deregistration: %+v %+v", rec, ev)
	}
	if recs, _, _ := s.Counts(); recs != 0 {
		t.Fatal("store not empty")
	}
}
