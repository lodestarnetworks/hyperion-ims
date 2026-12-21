package cx

import (
	"bytes"
	"context"
	"errors"
	"testing"

	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
)

const (
	labDomain = "ims.mnc001.mcc001.3gppnetwork.org"
	labIMSI   = "001010000000001"
	labIMPI   = labIMSI + "@" + labDomain
	labIMPU   = "sip:" + labIMPI
)

func TestOpen5GS280OptIn(t *testing.T) {
	c := &Client{}
	if got, ok := c.wireIMPI(labIMPI, labIMPU); !ok || got != labIMPI {
		t.Fatal("default Cx must use the full IMPI")
	}
	domain := ""
	c.Open5GS280Domain = func() string { return domain }
	if got, ok := c.wireIMPI("alice@example.test", "tel:+123"); !ok || got != "alice@example.test" {
		t.Fatal("standard identities were changed")
	}
	domain = labDomain
	if got, ok := c.wireIMPI(labIMPI, labIMPU); !ok || got != labIMSI {
		t.Fatalf("wire identity = %q, %t", got, ok)
	}
	domain = ""
	if got, ok := c.wireIMPI(labIMPI, labIMPU); !ok || got != labIMPI {
		t.Fatal("old mapping survived reconfiguration")
	}
}

func TestOpen5GS280RejectsAmbiguousIdentities(t *testing.T) {
	// A nil Diameter node also guards against sending rejected identities.
	c := &Client{Open5GS280Domain: func() string { return labDomain }}
	for _, pair := range [][2]string{
		{labIMSI, "sip:" + labIMSI},
		{labIMPI, "sip:001010000000003@" + labDomain},
		{labIMPI, "tel:+447700900001"},
		{labIMPI, "sip:" + labIMSI + "@elsewhere.test"},
		{labIMPI + "@example.test", labIMPU + "@example.test"},
		{labIMSI + "@elsewhere.test", "sip:" + labIMSI + "@elsewhere.test"},
		{labIMPI[1:], "sip:" + labIMPI[1:]},
		{"1" + labIMPI, "sip:1" + labIMPI},
		{"x" + labIMPI[1:], "sip:x" + labIMPI[1:]},
	} {
		impi, impu := pair[0], pair[1]
		ctx := context.Background()
		u, ue := c.UAR(ctx, impi, impu, labDomain, UATRegistration, false)
		m, me := c.MAR(ctx, impi, impu, "sip:scscf."+labDomain, "Digest-AKAv1-MD5", 1, nil)
		s, se := c.SAR(ctx, impi, impu, "sip:scscf."+labDomain, SATRegistration, false, false)
		rejected := Result{Code: d.ExpErrorIdentitiesDontMatch, Experimental: true}
		if ue != nil || me != nil || se != nil || u.Result != rejected || m.Result != rejected || s.Result != rejected {
			t.Fatalf("expected local identity rejection for %q, %q", impi, impu)
		}
	}
}

func TestOpen5GS280Echo(t *testing.T) {
	for _, tc := range []struct {
		name string
		impu string
		avps []*d.AVP
		ok   bool
	}{
		{"MAA", labIMPU, []*d.AVP{d.UserName.Str(labIMSI), d.PublicIdentity.Str(labIMPU)}, true},
		{"SAA", "", []*d.AVP{d.UserName.Str(labIMSI)}, true},
		{"no name", "", nil, false},
		{"other subscriber", "", []*d.AVP{d.UserName.Str("001010000000003")}, false},
		{"duplicate", "", []*d.AVP{d.UserName.Str(labIMSI), d.UserName.Str(labIMSI)}, false},
		{"no public identity", labIMPU, []*d.AVP{d.UserName.Str(labIMSI)}, false},
		{"incorrect public identity", labIMPU, []*d.AVP{d.UserName.Str(labIMSI), d.PublicIdentity.Str("tel:+447700900001")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := d.NewRequest(d.CmdMultimediaAuth, d.AppCx).Answer()
			m.Add(tc.avps...)
			if err := verifyEcho(m, labIMSI, tc.impu); (err == nil) != tc.ok {
				t.Fatalf("echo verification: %v", err)
			}
		})
	}
}

func TestOpen5GS280Profile(t *testing.T) {
	prefix := "<?xml version=\"1.0\"?><IMSSubscription><PrivateID>"
	suffix := "</PrivateID><ServiceProfile><PublicIdentity><BarringIndication>1</BarringIndication><Identity>" + labIMPU + "</Identity></PublicIdentity></ServiceProfile></IMSSubscription>"
	got, err := restorePrivateID([]byte(prefix+labIMSI+suffix), labIMSI, labIMPI)
	if err != nil || !bytes.Equal(got, []byte(prefix+labIMPI+suffix)) {
		t.Fatalf("unexpected profile: %s, %v", got, err)
	}
	if got, err := restorePrivateID(nil, labIMSI, labIMPI); err != nil || got != nil {
		t.Fatalf("empty profile: %s, %v", got, err)
	}
	for _, bad := range []string{prefix + "001010000000003" + suffix, prefix + labIMSI + "</PrivateID><PrivateID>" + labIMSI + suffix, "<IMSSubscription/>", prefix + labIMSI} {
		if _, err := restorePrivateID([]byte(bad), labIMSI, labIMPI); !errors.Is(err, errIdentityMismatch) {
			t.Fatalf("invalid profile accepted: %q", bad)
		}
	}
}
