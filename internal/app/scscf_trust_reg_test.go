package app

import (
	"context"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/aka"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// scscfTrustDereg is a de-registering REGISTER (Contact: *) for victim
// with no credentials, claiming integrity protection for user.
func scscfTrustDereg(victim, user string) *sip.Message {
	m := &sip.Message{Method: sip.MethodRegister, RequestURI: "sip:" + testDomain}
	m.Headers = []sip.Header{
		{Name: sip.HdrMaxForwards, Value: "70"},
		{Name: sip.HdrFrom, Value: "<" + victim + ">;tag=evil"},
		{Name: sip.HdrTo, Value: "<" + victim + ">"},
		{Name: sip.HdrCallID, Value: sip.NewCallID("")},
		{Name: sip.HdrCSeq, Value: "9 REGISTER"},
		{Name: sip.HdrContact, Value: "*"},
		{Name: sip.HdrExpires, Value: "0"},
		{Name: sip.HdrAuthorization, Value: `Digest username="` + user + `", realm="` + testDomain + `", nonce="", uri="sip:` + testDomain +
			`", response="", integrity-protected="yes"`},
	}
	return m
}

// scscfTrustIPsec runs the IMS with IPsec at the P-CSCF (no kernel state)
// and returns a factory for handsets that register over it.
func scscfTrustIPsec(t *testing.T, tweak func(c *config.Config)) (*App, func(imsi, bind string) *ua.UA) {
	t.Helper()
	hss := &fakeHSS{}
	hss.start(t)
	a, _ := startIMSWith(t, hss, func(c *config.Config) {
		c.PCSCF.IPsec = config.IPsec{Enabled: true, Addresses: []config.IPsecAddress{
			{Address: "127.0.0.1", PortC: 25100, PortS: 25101, SPIMin: 65536, SPIMax: 66535},
		}}
		if tweak != nil {
			tweak(c)
		}
	}, func(a *App) { a.IPsec.Disabled = true })
	return a, func(imsi, bind string) *ua.UA {
		t.Helper()
		tr := scscfTrustListen(t, bind)
		u, err := ua.New(tr, ua.Config{IMSI: imsi, Domain: testDomain, K: testK, OPc: testOPc, SecAgree: true,
			PCSCF: netip.MustParseAddrPort("127.0.0.1:25060")})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
		return u
	}
}

func scscfTrustRegistered(a *App, impu string) bool {
	r, ok := a.S.Reg.Get(impu)
	return ok && r.State == "registered" && len(r.Contacts) > 0
}

// TestSCSCFTrustDeregFromOutside: integrity-protected is the P-CSCF's word
// only; a host outside the core claiming it, straight to the S-CSCF or
// through the I-CSCF, is challenged and cannot remove a registration
// (SCSCF-02, SIP-03).
func TestSCSCFTrustDeregFromOutside(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	alice := newUE("001010000000001")
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	if !scscfTrustRegistered(a, alice.IMPU) {
		t.Fatal("alice is not registered")
	}
	atk := scscfTrustListen(t, "127.0.0.3")
	for _, dst := range []string{"127.0.0.1:26060", "127.0.0.1:24060"} {
		res, err := atk.Do(ctx, scscfTrustDereg(alice.IMPU, alice.IMPI), netip.MustParseAddrPort(dst), nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode == 200 || !scscfTrustRegistered(a, alice.IMPU) {
			t.Fatalf("de-registration from outside the core through %s answered %d %s and removed alice", dst, res.StatusCode, res.Reason)
		}
	}
}

// TestSCSCFTrustDeregOtherSubscriber: a handset with its own security
// association cannot de-register another subscriber without
// authenticating: the protected shortcut is for the private identity that
// registered (SCSCF-02).
func TestSCSCFTrustDeregOtherSubscriber(t *testing.T) {
	a, register := scscfTrustIPsec(t, nil)
	alice := register("001010000000001", "127.0.0.2")
	bob := register("001010000000002", "127.0.0.3")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	victim := "sip:+" + alicePhone + "@" + testDomain
	res, err := bob.T.Do(ctx, scscfTrustDereg(victim, bob.IMPI), bob.Cfg.PCSCF, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode == 200 || !scscfTrustRegistered(a, alice.IMPU) {
		t.Fatalf("bob de-registered alice over his own association: %d %s", res.StatusCode, res.Reason)
	}
}

// TestSCSCFTrustProtectedOwnRegistration: a handset still de-registers,
// and with skip_protected re-registers, over its association without a
// new challenge.
func TestSCSCFTrustProtectedOwnRegistration(t *testing.T) {
	a, register := scscfTrustIPsec(t, func(c *config.Config) { c.SCSCF.Auth.SkipProtected = true })
	alice := register("001010000000001", "127.0.0.2")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	protected := a.Env.M.Auth.With("protected")
	before := protected.Value()
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	if protected.Value() != before+1 {
		t.Fatalf("protected re-registration was challenged (protected count %d, was %d)", protected.Value(), before)
	}
	if err := alice.Register(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if protected.Value() != before+2 {
		t.Fatalf("protected de-registration was challenged (protected count %d, was %d)", protected.Value(), before)
	}
	if scscfTrustRegistered(a, alice.IMPU) {
		t.Fatal("alice is still registered after de-registering")
	}
}

// scscfTrustAKA answers an AKA challenge for user with the test keys.
func scscfTrustAKA(t *testing.T, ch sip.Auth, user, uri string) string {
	t.Helper()
	k, _ := hex.DecodeString(testK)
	opc, _ := hex.DecodeString(testOPc)
	m, err := aka.NewMilenage(k, opc, true)
	if err != nil {
		t.Fatal(err)
	}
	rnd, autn, err := aka.SplitNonce(ch.Get("nonce"))
	if err != nil {
		t.Fatal(err)
	}
	res, ck, ik, _, err := (&aka.UE{M: m, Lenient: true}).Answer(rnd, autn)
	if err != nil {
		t.Fatal(err)
	}
	alg := ch.Get("algorithm")
	h := sip.DigestHash(alg)
	ha1 := sip.DigestHA1(h, user, ch.Get("realm"), aka.Password(alg, res, ik, ck))
	cred := sip.Auth{Scheme: "Digest"}
	cred.Set("username", user, true)
	cred.Set("realm", ch.Get("realm"), true)
	cred.Set("nonce", ch.Get("nonce"), true)
	cred.Set("uri", uri, true)
	cred.Set("response", sip.DigestResponse(h, ha1, sip.MethodRegister, uri, ch.Get("nonce"), "", "", "", nil), true)
	cred.Set("algorithm", alg, false)
	return cred.String()
}

// TestSCSCFTrustChallengeBoundToIMPU: credentials that answer the challenge
// for bob's public identity do not register alice's: the answer counts
// for the identity in To of the challenged REGISTER only (SCSCF-07).
func TestSCSCFTrustChallengeBoundToIMPU(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	alice := newUE("001010000000001")
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	tr := scscfTrustListen(t, "127.0.0.1")
	pcscf := netip.MustParseAddrPort("127.0.0.1:25060")
	bobIMPI := "001010000000002@" + testDomain
	callID := sip.NewCallID("")
	uri := "sip:" + testDomain
	register := func(impu, auth string, cseq int) *sip.Message {
		m := &sip.Message{Method: sip.MethodRegister, RequestURI: uri}
		m.Headers = []sip.Header{
			{Name: sip.HdrMaxForwards, Value: "70"},
			{Name: sip.HdrFrom, Value: "<" + impu + ">;tag=bob"},
			{Name: sip.HdrTo, Value: "<" + impu + ">"},
			{Name: sip.HdrCallID, Value: callID},
			{Name: sip.HdrCSeq, Value: strconv.Itoa(cseq) + " REGISTER"},
			{Name: sip.HdrContact, Value: "<sip:intercept@" + tr.Local().String() + ">;expires=600"},
			{Name: sip.HdrExpires, Value: "600"},
			{Name: sip.HdrSupported, Value: "path"},
			{Name: sip.HdrAuthorization, Value: auth},
		}
		res, err := tr.Do(ctx, m, pcscf, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res := register("sip:001010000000002@"+testDomain, `Digest username="`+bobIMPI+`", realm="`+testDomain+`", nonce="", uri="`+uri+`", response=""`, 1)
	if res.StatusCode != 401 {
		t.Fatalf("bob's REGISTER answered %d %s, want a challenge", res.StatusCode, res.Reason)
	}
	ch, err := sip.ParseAuth(res.Get(sip.HdrWWWAuthenticate))
	if err != nil {
		t.Fatal(err)
	}
	res = register(alice.IMPU, scscfTrustAKA(t, ch, bobIMPI, uri), 2)
	if res.StatusCode == 200 {
		t.Fatalf("bob's answer registered alice's identity: %d %s", res.StatusCode, res.Reason)
	}
	rec, ok := a.S.Reg.Get(alice.IMPU)
	if !ok {
		t.Fatal("alice is no longer registered")
	}
	for _, c := range rec.Contacts {
		if strings.Contains(c.URI, "intercept") {
			t.Fatalf("bob's contact was bound to alice: %s", c.URI)
		}
	}
}
