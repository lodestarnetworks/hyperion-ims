package cx

import (
	"testing"
	"time"

	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
)

func servingExample() *ServingBinding {
	return &ServingBinding{IMPI: "alice@ims.test", Scheme: "Digest-AKAv1-MD5", Path: "<sip:term@edge.test;lr>",
		Contact: "<sip:alice@192.0.2.1>;expires=120", CallID: "register-1", CSeq: 22, Expires: time.Now().Add(time.Minute).UTC().Truncate(time.Second)}
}

func servingAnswer(b *ServingBinding) *d.Message {
	return d.NewRequest(d.CmdServerAssignment, d.AppCx).Answer().Experimental(d.Vendor3GPP, d.ExpErrorInAssignmentType).
		Add(d.OriginHost.Str("hss.test"), servingFeature(), d.CxUserData.Str("<IMSSubscription/>"), b.group())
}

func TestServingRestorationCx(t *testing.T) {
	c := Client{DestHost: "hss.test"}
	b := servingExample()
	m, err := d.Decode(servingAnswer(b).Encode())
	if err != nil {
		t.Fatal(err)
	}
	if got := c.restoredBinding(m); got == nil || *got != *b {
		t.Fatalf("round trip: %+v", got)
	}
	for label, change := range map[string]func(*d.Message){
		"wrong-peer":  func(m *d.Message) { m.Remove(d.OriginHost); m.Add(d.OriginHost.Str("other.test")) },
		"unsupported": func(m *d.Message) { m.Remove(d.SupportedFeatures) },
		"pcscf-only": func(m *d.Message) {
			m.Remove(d.SupportedFeatures)
			m.Add(d.SupportedFeatures.Group(d.VendorID.U32(d.Vendor3GPP), d.FeatureListID.U32(1), d.FeatureList.U32(8)))
		},
		"duplicate":              func(m *d.Message) { m.Add(b.group()) },
		"shared":                 func(m *d.Message) { m.Add(d.AssociatedRegisteredIdentities.Group(d.UserName.Str("a"))) },
		"profile-missing":        func(m *d.Message) { m.Remove(d.CxUserData) },
		"conflicting-private-id": func(m *d.Message) { m.Add(d.UserName.Str("b")) },
		"dual-result":            func(m *d.Message) { m.Result(d.ResultSuccess) },
		"wrong-vendor":           func(m *d.Message) { m.Remove(d.ExperimentalResult); m.Experimental(1, d.ExpErrorInAssignmentType) },
		"success":                func(m *d.Message) { m.Remove(d.ExperimentalResult); m.Result(d.ResultSuccess) },
		"truncated-tail": func(m *d.Message) {
			m.Remove(d.SCSCFRestorationInfo)
			m.Add(d.SCSCFRestorationInfo.Raw(append(b.group().Bytes(), 1)))
		},
		"subscription": func(m *d.Message) {
			m.Remove(d.SCSCFRestorationInfo)
			g := b.group()
			info := g.Child(d.RestorationInfo)
			m.Add(d.SCSCFRestorationInfo.Group(g.Child(d.UserName), d.RestorationInfo.Group(append(info.Children(), d.SubscriptionInfo.Group())...), g.Child(d.RegistrationTimeOut), g.Child(d.SIPAuthenticationScheme)))
		},
		"expired": func(m *d.Message) {
			x := *b
			x.Expires = time.Now().Add(-time.Second)
			m.Remove(d.SCSCFRestorationInfo)
			m.Add(x.group())
		},
		"bad-contact": func(m *d.Message) {
			x := *b
			x.Contact += "\r\nRoute: bad"
			m.Remove(d.SCSCFRestorationInfo)
			m.Add(x.group())
		},
	} {
		t.Run(label, func(t *testing.T) {
			m := servingAnswer(b)
			change(m)
			if c.restoredBinding(m) != nil {
				t.Fatal("accepted ambiguous restoration")
			}
		})
	}
}

func FuzzServingRestoration(f *testing.F) {
	f.Add(servingAnswer(servingExample()).Encode())
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, wire []byte) {
		m, err := d.Decode(wire)
		if err != nil {
			return
		}
		c := Client{DestHost: "hss.test"}
		if x := c.restoredBinding(m); x != nil && (x.IMPI == "" || x.CallID == "" || x.CSeq == 0 || x.Contact == "" || x.Path == "") {
			t.Fatal("incomplete recovery")
		}
	})
}
