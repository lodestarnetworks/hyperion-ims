package registrar

import (
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/ifc"
)

func TestServingRestorationFences(t *testing.T) {
	const impu = "sip:alice@ims.test"
	const alias = "tel:+447700900100"
	const impi = "alice@ims.test"
	reg := func(seq uint32) Registration {
		sub := &ifc.Subscription{PrivateID: impi, Profiles: []ifc.ServiceProfile{{Identities: []ifc.PublicIdentity{{URI: impu}, {URI: alias}}}}}
		return Registration{IMPI: impi, IMPU: impu, Sub: sub, Contacts: []*Contact{{URI: "sip:alice@192.0.2.1", Expires: time.Now().Add(time.Minute), CSeq: seq}}}
	}
	for _, mode := range []string{"private", "alias", "removed", "newer", "expired", "disabled"} {
		t.Run(mode, func(t *testing.T) {
			s := New()
			if mode != "disabled" {
				s.EnableServingRestoration()
			}
			proof := time.Now().Add(-time.Second)
			old := reg(10)
			switch mode {
			case "private":
				s.RemoveByIMPI(impi)
			case "alias":
				s.Remove(alias)
			case "removed":
				s.Save(reg(11))
				s.Remove(impu)
			case "newer":
				s.Save(reg(11))
			case "expired":
				old.Contacts[0].Expires = time.Now().Add(-time.Second)
			}
			if _, ok := s.RestoreServing(old, proof); ok {
				t.Fatal("restored stale proof")
			}
			if mode == "newer" {
				r, ok := s.Get(alias)
				if !ok || len(r.Contacts) != 1 || r.Contacts[0].CSeq != 11 {
					t.Fatal("new registration overwritten")
				}
			}
		})
	}
	t.Run("concurrent-renewal", func(t *testing.T) {
		for range 50 {
			s := New()
			s.EnableServingRestoration()
			start := make(chan struct{})
			done := make(chan struct{})
			go func() { <-start; s.Save(reg(11)); close(done) }()
			close(start)
			s.RestoreServing(reg(10), time.Now())
			<-done
			r, ok := s.Get(alias)
			if !ok || len(r.Contacts) != 1 || r.Contacts[0].CSeq != 11 {
				t.Fatal("lost renewal")
			}
		}
	})
}
