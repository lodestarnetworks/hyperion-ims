package pcscf

import (
	"net/netip"
	"path/filepath"
	"slices"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func TestRegisteredAndPreferredNumbers(t *testing.T) {
	p := &PCSCF{Env: core.NewEnv(config.Default(), nil, nil, events.NewBus(8), nil), ues: newTable()}
	const contact = "sip:device@192.0.2.1:4101"
	m := &sip.Message{Recv: &sip.RecvInfo{Src: netip.MustParseAddrPort("192.0.2.1:4101")}}
	m.Add(sip.HdrContact, "<"+contact+">")
	resp := &sip.Message{StatusCode: 200}
	resp.Add(sip.HdrContact, "<"+contact+">;expires=3600")
	resp.Add(sip.HdrPAssociatedURI, "<sip:desk@ims.test>, <sip:447700900123@ims.test>, <tel:447700900123>")
	resp.Add(sip.HdrPAssociatedURI, "<sip:447700900124@ims.test;user=phone>, <sip:447700900125@ims.test>")
	p.on200(&proxy.Request{In: m}, resp, false, nil, false)
	u := p.ueByContact(contact)
	want := []string{"sip:desk@ims.test", "sip:+447700900123@ims.test", "tel:+447700900123", "sip:+447700900124@ims.test", "sip:447700900125@ims.test"}
	if u == nil || !slices.Equal(u.IMPUs, want) {
		t.Fatalf("registration identities: %+v", u)
	}
	for pp, expected := range map[string]string{
		"<tel:447700900123>":                       "tel:+447700900123",
		"<sip:447700900123@ims.test>":              "sip:+447700900123@ims.test;user=phone",
		"<sip:447700900123@other.test>":            "sip:desk@ims.test",
		"<sip:447700900124@ims.test>":              "sip:desk@ims.test",
		"<sip:447700900124@IMS.test;user=phone>":   "sip:+447700900124@ims.test;user=phone",
		"<sip:447700900125@ims.test>":              "sip:447700900125@ims.test",
		"<sip:447700900125@ims.test;user=phone>":   "sip:desk@ims.test",
		"<sip:447700900124@other.test;user=phone>": "sip:desk@ims.test",
		"<tel:447700900124>":                       "sip:desk@ims.test",
		"":                                         "sip:desk@ims.test",
	} {
		if got := sip.PhoneURI(u.assertedIdentity(pp)); got != expected {
			t.Errorf("P-Preferred-Identity %q asserted as %q, want %q", pp, got, expected)
		}
	}
	// A restart can restore an old record with both spellings. Its
	// contact and private identity must still belong to the same UE.
	p.ues.mu.Lock()
	old := p.ues.byContact[contactKey(contact)]
	old.IMPUs = append(old.IMPUs, "sip:447700900123@ims.test")
	old.IMPI = "001010000000001@ims.test"
	p.ues.mu.Unlock()
	path := filepath.Join(t.TempDir(), "ues.json")
	if err := p.SaveFile(path); err != nil {
		t.Fatal(err)
	}
	next := &PCSCF{ues: newTable()}
	if n, err := next.LoadFile(path); err != nil || n != 1 {
		t.Fatalf("restoring registration: count=%d err=%v", n, err)
	}
	got := next.ueByContact(contact)
	if got == nil || got.IMPI != old.IMPI || !slices.Equal(got.IMPUs, want) {
		t.Fatalf("restored identities: %+v", got)
	}
}

func TestHandsetNumberDisplay(t *testing.T) {
	for _, user := range []string{"447700900123", "+447700900123"} {
		m := &sip.Message{}
		m.Add(sip.HdrFrom, `"447700900123" <sip:`+user+`@carrier.test>;tag=a`)
		m.Add(sip.HdrPAssertedIdentity, "<tel:+447700900123>")
		if shown, ok := handsetFrom(m); !ok || shown != `"+447700900123" <sip:+447700900123@carrier.test>;tag=a` {
			t.Errorf("display for %s: %q", user, shown)
		}
	}
}

func TestHandsetNumberPresentationAndDialog(t *testing.T) {
	ct := calls.NewTable(8, t.TempDir())
	t.Cleanup(ct.Close)
	p := &PCSCF{Env: core.NewEnv(config.Default(), nil, nil, events.NewBus(8), ct)}
	const (
		original = "Alice <sip:447700900123@carrier.test>;tag=x"
		shown    = "\"Alice\" <sip:+447700900123@carrier.test>;tag=x"
		pai      = "<tel:+447700900123>"
	)
	for _, tc := range []struct {
		name, asserted, privacy, want string
	}{
		{"ordinary", pai, "", shown},
		{"withheld", pai, "id", "\"Anonymous\" <sip:anonymous@anonymous.invalid>;tag=x"},
		{"unconfirmed", "", "", original},
		{"different number", "<tel:+447700900124>", "", original},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := calls.Key("pcscf", tc.name, "term")
			ct.Start(&calls.Call{Key: key})
			defer ct.End(key, 200, "OK", "caller")
			m := &sip.Message{Method: sip.MethodInvite}
			m.Add(sip.HdrFrom, original)
			if tc.asserted != "" {
				m.Add(sip.HdrPAssertedIdentity, tc.asserted)
			}
			if tc.privacy != "" {
				m.Add(sip.HdrPrivacy, tc.privacy)
			}
			r := &proxy.Request{In: m, Out: m.Clone()}
			p.presentCaller(r, key)
			if r.Out.Get(sip.HdrFrom) != tc.want || m.Get(sip.HdrFrom) != original {
				t.Fatalf("From at phone %q, original %q", r.Out.Get(sip.HdrFrom), m.Get(sip.HdrFrom))
			}
			if tc.privacy != "" && r.Out.Has(sip.HdrPAssertedIdentity) {
				t.Fatal("withheld PAI reached handset")
			}
			if tc.want == original {
				if ct.Value(key, dataFrom) != nil {
					t.Fatal("unconfirmed number translated")
				}
				return
			}
			reply := r.Out.Clone()
			if !r.OnReply(nil, reply) || reply.Get(sip.HdrFrom) != original {
				t.Fatal("original From not restored in answer")
			}
			for _, fromUE := range []bool{true, false} {
				h, before, after := sip.HdrFrom, original, tc.want
				if fromUE {
					h, before, after = sip.HdrTo, tc.want, original
				}
				in := &sip.Message{Method: sip.MethodBye}
				in.Add(h, before)
				bye := &proxy.Request{In: in, Out: in.Clone()}
				p.presentInDialog(bye, key, fromUE)
				resp := bye.Out.Clone()
				if bye.Out.Get(h) != after || !bye.OnReply(nil, resp) || resp.Get(h) != before {
					t.Errorf("BYE translation failed for %s", h)
				}
			}
		})
	}
}
