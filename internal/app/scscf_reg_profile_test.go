package app

import (
	"context"
	"encoding/hex"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/aka"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
)

// startNumbersOnlyHSS runs an HSS for one subscriber whose server
// assignment answers list only the subscriber's numbers, without the
// temporary public identity sip:<IMSI>@domain (TS 23.003 §13.4B) that a
// handset without an ISIM registers, as some HSS templates do. It
// authenticates the subscriber for that identity and for those in also, as
// an HSS that does not check which public identities a private identity
// may use would. Only the address of the returned fakeHSS is set.
func startNumbersOnlyHSS(t *testing.T, imsi, msisdn string, also ...string) *fakeHSS {
	t.Helper()
	node := d.NewNode(d.Config{OriginHost: "hss.test", OriginRealm: testDomain, AllowUnknownPeers: true,
		Logger: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))})
	app := d.AppSpec{ID: d.AppCx, Vendor: d.Vendor3GPP}
	ans := func(req *d.Message) *d.Message {
		a := req.Answer()
		a.Add(d.VendorSpecificApplicationID.Group(d.VendorID.U32(d.Vendor3GPP), d.AuthApplicationID.U32(d.AppCx)), d.AuthSessionState.U32(1))
		return a
	}
	impus := append([]string{"sip:" + imsi + "@" + testDomain}, also...)
	known := func(req *d.Message) bool {
		impu := req.Str(d.PublicIdentity)
		return slices.ContainsFunc(impus, func(u string) bool { return strings.EqualFold(u, impu) })
	}
	var mu sync.Mutex
	var sqn uint64
	node.Handle(app, d.CmdUserAuthorization, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		if !known(req) {
			return ans(req).Experimental(d.Vendor3GPP, d.ExpErrorUserUnknown)
		}
		return ans(req).Experimental(d.Vendor3GPP, d.ExpFirstRegistration).Add(d.ServerCapabilities.Group(d.ServerName.Str("sip:scscf." + testDomain + ":26060")))
	})
	node.Handle(app, d.CmdMultimediaAuth, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		if !known(req) {
			return ans(req).Experimental(d.Vendor3GPP, d.ExpErrorUserUnknown)
		}
		k, _ := hex.DecodeString(testK)
		opc, _ := hex.DecodeString(testOPc)
		m, _ := aka.NewMilenage(k, opc, true)
		mu.Lock()
		sqn += 32
		n := sqn
		mu.Unlock()
		rand := make([]byte, 16)
		for i := range rand {
			rand[i] = byte(n) + byte(i*7)
		}
		sqnb := []byte{byte(n >> 40), byte(n >> 32), byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
		amf := []byte{0x80, 0}
		res, ck, ik, ak := m.F2345(rand)
		autn := make([]byte, 0, 16)
		for i := 0; i < 6; i++ {
			autn = append(autn, sqnb[i]^ak[i])
		}
		autn = append(append(autn, amf...), m.F1(rand, sqnb, amf)...)
		return ans(req).Result(d.ResultSuccess).Add(d.UserName.Str(imsi+"@"+testDomain), d.SIPNumberAuthItems.U32(1),
			d.SIPAuthDataItem.Group(d.SIPItemNumber.U32(1), d.SIPAuthenticationScheme.Str("Digest-AKAv1-MD5"),
				d.SIPAuthenticate.Raw(append(rand, autn...)), d.SIPAuthorization.Raw(res), d.ConfidentialityKey.Raw(ck), d.IntegrityKey.Raw(ik)))
	})
	node.Handle(app, d.CmdServerAssignment, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		if !known(req) {
			return ans(req).Experimental(d.Vendor3GPP, d.ExpErrorUserUnknown)
		}
		profile := `<?xml version="1.0"?><IMSSubscription><PrivateID>` + imsi + "@" + testDomain + `</PrivateID><ServiceProfile>` +
			`<PublicIdentity><Identity>sip:+` + msisdn + "@" + testDomain + `</Identity></PublicIdentity>` +
			`<PublicIdentity><Identity>tel:+` + msisdn + `</Identity></PublicIdentity></ServiceProfile></IMSSubscription>`
		return ans(req).Result(d.ResultSuccess).Add(d.UserName.Str(imsi+"@"+testDomain), d.CxUserData.Str(profile))
	})
	a, err := node.Listen("tcp", "127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	node.Start()
	t.Cleanup(func() { node.Close(context.Background()) })
	return &fakeHSS{addr: a.String()}
}

// TestSCSCFRegTemporaryIMPU: a handset without an ISIM registers its
// temporary public identity although the HSS profile lists only the
// subscriber's numbers, and is reachable on them; a public identity the
// profile does not list is still refused, also to the subscriber that
// authenticated, unless scscf.impu_check is log (REG-1).
func TestSCSCFRegTemporaryIMPU(t *testing.T) {
	const imsi = "001010000000001"
	unlisted := "sip:+447700900199@" + testDomain
	for _, mode := range []string{"", config.IMPUCheckLog} {
		t.Run("impu_check="+mode, func(t *testing.T) {
			hss := startNumbersOnlyHSS(t, imsi, alicePhone, unlisted)
			a, newUE := startIMS(t, hss, func(c *config.Config) { c.SCSCF.IMPUCheck = mode })
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			alice := newUE(imsi)
			if err := alice.Register(ctx, 600); err != nil {
				t.Fatalf("temporary public identity refused: %v", err)
			}
			for _, impu := range []string{alice.IMPU, "tel:+" + alicePhone, "sip:+" + alicePhone + "@" + testDomain} {
				if !scscfTrustRegistered(a, impu) {
					t.Fatalf("%s is not registered with the temporary public identity", impu)
				}
			}
			// Refreshing the registration works the same way.
			if err := alice.Register(ctx, 600); err != nil {
				t.Fatalf("re-registration refused: %v", err)
			}
			other := newUE(imsi)
			other.IMPU = unlisted
			err := other.Register(ctx, 600)
			if mode == config.IMPUCheckLog {
				if err != nil || !scscfTrustRegistered(a, unlisted) {
					t.Fatalf("impu_check log refused an unlisted identity: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "403") || scscfTrustRegistered(a, unlisted) {
				t.Fatalf("an identity the profile does not list was registered: %v", err)
			}
		})
	}
}
