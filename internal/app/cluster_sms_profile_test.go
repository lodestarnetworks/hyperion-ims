package app

import (
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/ifc"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
)

// The first MESSAGE to an offline phone caches a service profile on one
// core. Its replication can arrive at the other core just after REGISTER,
// before the handset has acknowledged a message already delivered to it.
func TestClusterSMSDelayedProfile(t *testing.T) {
	const imsi = "001010000000002"
	const impi = imsi + "@" + testDomain
	const registered = "sip:" + impi
	const handset = "sip:+" + bobPhone + "@" + testDomain
	userData := []byte(profile(imsi, bobPhone))
	sub, err := ifc.Parse(userData)
	if err != nil {
		t.Fatal(err)
	}
	manchester, london := registrar.New(), registrar.New()
	offline := manchester.SetUnregistered(handset, impi, userData, sub)
	reg := registrar.Registration{IMPU: registered, IMPI: impi, Sub: sub, UserData: userData,
		Contacts: []*registrar.Contact{{URI: "sip:device@192.0.2.1", CallID: "live", Expires: time.Now().Add(time.Hour)}}}
	live, _ := london.Save(reg)
	manchester.ApplyRemote(live)
	london.ApplyRemote(offline)
	for _, s := range []*registrar.Store{london, manchester} {
		for _, id := range []string{registered, handset, "tel:+" + bobPhone} {
			r, ok := s.Get(id)
			if !ok || r.State != "registered" || r.IMPU != registered || len(r.Contacts) != 1 || r.Contacts[0].CallID != "live" {
				t.Fatalf("offline lookup displaced the active binding for %q: registered=%v state=%+v", id, ok, r)
			}
		}
	}
	// A deliberate, same-key HSS transition still invalidates the registration.
	if _, ok := manchester.UnregisterForRestoration(live); !ok {
		t.Fatal("restoration transition failed")
	}
	withdrawn, ok := manchester.Export(registrar.Key(live))
	if !ok {
		t.Fatal("missing withdrawal")
	}
	london.ApplyRemote(withdrawn)
	if r, ok := london.Get(handset); !ok || r.State != "unregistered" || len(r.Contacts) != 0 {
		t.Fatal("explicit unregistration ignored")
	}
}
