package app

import (
	"context"
	"encoding/hex"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/aka"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// proofSecondNumber is Alice's second number in TestProofCalledNumber.
const proofSecondNumber = "447700900121"

// proofNumbersHSS runs an HSS whose subscribers (IMSI to their numbers,
// E.164 without '+') each have one implicit registration set: the
// temporary public identity (barred), then sip:+<n>@domain and tel:+<n>
// for each number in order, the first being the default identity. It
// answers registration (UAR, MAR, SAR) and location (LIR) by any of
// them, a number in any spelling. Only the address of the returned
// fakeHSS is set.
func proofNumbersHSS(t *testing.T, subs map[string][]string) *fakeHSS {
	t.Helper()
	node := d.NewNode(d.Config{OriginHost: "hss.test", OriginRealm: testDomain, AllowUnknownPeers: true,
		Logger: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))})
	app := d.AppSpec{ID: d.AppCx, Vendor: d.Vendor3GPP}
	ans := func(req *d.Message) *d.Message {
		a := req.Answer()
		a.Add(d.VendorSpecificApplicationID.Group(d.VendorID.U32(d.Vendor3GPP), d.AuthApplicationID.U32(d.AppCx)), d.AuthSessionState.U32(1))
		return a
	}
	lookup := func(req *d.Message) string {
		u, err := sip.ParseURI(req.Str(d.PublicIdentity))
		if err != nil {
			return ""
		}
		n := u.GlobalNumber()
		for imsi, numbers := range subs {
			if n == "" && strings.EqualFold(u.AOR(), "sip:"+imsi+"@"+testDomain) {
				return imsi
			}
			for _, x := range numbers {
				if n != "" && n == "+"+x {
					return imsi
				}
			}
		}
		return ""
	}
	var mu sync.Mutex
	var sqn uint64
	assigned := map[string]string{} // IMSI -> Server-Name
	node.Handle(app, d.CmdUserAuthorization, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		imsi := lookup(req)
		if imsi == "" {
			return ans(req).Experimental(d.Vendor3GPP, d.ExpErrorUserUnknown)
		}
		mu.Lock()
		name := assigned[imsi]
		mu.Unlock()
		if name != "" {
			return ans(req).Experimental(d.Vendor3GPP, d.ExpSubsequentRegistration).Add(d.ServerName.Str(name))
		}
		return ans(req).Experimental(d.Vendor3GPP, d.ExpFirstRegistration).Add(d.ServerCapabilities.Group(d.ServerName.Str("sip:scscf." + testDomain + ":26060")))
	})
	node.Handle(app, d.CmdMultimediaAuth, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		imsi := lookup(req)
		if imsi == "" {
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
		imsi := lookup(req)
		if imsi == "" {
			return ans(req).Experimental(d.Vendor3GPP, d.ExpErrorUserUnknown)
		}
		mu.Lock()
		switch req.U32(d.ServerAssignmentType) {
		case 1, 2:
			assigned[imsi] = req.Str(d.ServerName)
		case 4, 5:
			delete(assigned, imsi)
		}
		mu.Unlock()
		var b strings.Builder
		b.WriteString(`<?xml version="1.0"?><IMSSubscription><PrivateID>` + imsi + "@" + testDomain + `</PrivateID><ServiceProfile>`)
		b.WriteString(`<PublicIdentity><BarringIndication>1</BarringIndication><Identity>sip:` + imsi + "@" + testDomain + `</Identity></PublicIdentity>`)
		for _, n := range subs[imsi] {
			b.WriteString(`<PublicIdentity><Identity>sip:+` + n + "@" + testDomain + `</Identity></PublicIdentity>`)
			b.WriteString(`<PublicIdentity><Identity>tel:+` + n + `</Identity></PublicIdentity>`)
		}
		b.WriteString(`</ServiceProfile></IMSSubscription>`)
		return ans(req).Result(d.ResultSuccess).Add(d.UserName.Str(imsi+"@"+testDomain), d.CxUserData.Str(b.String()))
	})
	node.Handle(app, d.CmdLocationInfo, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		imsi := lookup(req)
		if imsi == "" {
			return ans(req).Experimental(d.Vendor3GPP, d.ExpErrorUserUnknown)
		}
		mu.Lock()
		name := assigned[imsi]
		mu.Unlock()
		if name == "" {
			return ans(req).Experimental(d.Vendor3GPP, d.ExpErrorIdentityNotRegistered)
		}
		return ans(req).Result(d.ResultSuccess).Add(d.ServerName.Str(name))
	})
	a, err := node.Listen("tcp", "127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	node.Start()
	t.Cleanup(func() { node.Close(context.Background()) })
	return &fakeHSS{addr: a.String()}
}

// proofNumbersTAS is startTAS against proofNumbersHSS.
func proofNumbersTAS(t *testing.T, subs map[string][]string) (*App, func(imsi string) *ua.UA) {
	t.Helper()
	a, newUE := startIMS(t, proofNumbersHSS(t, subs), func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "t", Proto: "udp", Address: "127.0.0.1:27060"})
		cfg.TAS.Enabled = true
		cfg.TAS.Listeners = []string{"t"}
		cfg.TAS.Media = config.TASMedia{Address: "127.0.0.1", PortMin: 46000, PortMax: 46999, Codecs: []string{"PCMA"}}
		cfg.TAS.Defaults.NoReply = config.D(5 * time.Second)
		off := false
		cfg.TAS.BuiltinVoice = &off
	})
	if a.T == nil {
		t.Fatal("the application server did not start")
	}
	return a, func(imsi string) *ua.UA {
		u := newUE(imsi)
		rtp := rtpSocket(t)
		u.MediaPort = rtp.LocalAddr().(*net.UDPAddr).Port
		u.MediaSDP = pcmaSDP
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register %s: %v", imsi, err)
		}
		return u
	}
}

// TestProofCalledNumber (R11B-TERM-IDENTITY): a subscriber with two
// numbers, called at either, transfers the call as the number she was
// called at, the served user the TAS checks the P-CSCF's proof against,
// whatever the caller wrote in To (a carrier writes its own host there,
// sip:+44...@carrier.example;user=phone, which is no identity of hers as
// registered). Her blind transfer is accepted (202) and carried out: the
// target is called with that number asserted and no account header, the
// other party moved, and she is released.
func TestProofCalledNumber(t *testing.T) {
	a, newUE := proofNumbersTAS(t, map[string][]string{
		"001010000000001": {alicePhone, proofSecondNumber},
		"001010000000002": {bobPhone},
		"001010000000003": {carolPhone},
	})
	alice, bob, carol := newUE("001010000000001"), newUE("001010000000002"), newUE("001010000000003")
	atAlice, atCarol := tasHVAnswer(alice), tasHVAnswer(carol)
	fromAlice, fromBob := tasHVWatch(alice), tasHVWatch(bob)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	toCarol := sip.Header{Name: sip.HdrReferTo, Value: "<tel:+" + carolPhone + ">"}
	for _, tc := range []struct{ what, dialled, number string }{
		{"called at her second number, To as a carrier writes it", "sip:+" + proofSecondNumber + "@carrier.example;user=phone", proofSecondNumber},
		{"called at her first number, To as a carrier writes it", "sip:+" + alicePhone + "@carrier.example;user=phone", alicePhone},
		{"called at her second number", "tel:+" + proofSecondNumber, proofSecondNumber},
	} {
		t.Run(tc.what, func(t *testing.T) {
			refused := proofSubscriberRefused(a)
			call, res, err := bob.Call(ctx, tc.dialled)
			if err != nil || res.StatusCode != 200 {
				t.Fatalf("Bob's call to Alice: %v %+v", err, res)
			}
			inv := atAlice.take(t, call.CallID, "Alice's INVITE")
			if called := inv.Get(sip.HdrPCalledPartyID); !strings.Contains(called, tc.number) {
				t.Fatalf("P-Called-Party-ID at Alice %q, want her number %s", called, tc.number)
			}
			ad := alice.Dialog(call.CallID)
			if ad == nil {
				t.Fatal("Alice has no dialog")
			}
			res, err = alice.Send(ctx, ad, sip.MethodRefer, "", nil, toCarol)
			if err != nil || res.StatusCode != 202 {
				t.Fatalf("Alice's REFER: %v %s, want 202 (%v refused as unproven)", err, statusOf(res), proofSubscriberRefused(a)-refused)
			}
			if got := tasHVResult(t, fromAlice.notes, call.CallID); got != "SIP/2.0 200 OK" {
				t.Fatalf("transfer outcome at Alice: %q", got)
			}
			fromBob.reinvites.take(t, call.CallID, "re-INVITE moving Bob")
			fromAlice.byes.take(t, call.CallID, "BYE releasing Alice")
			target := atCarol.take(t, "", "Carol's INVITE")
			if pai := target.Get(sip.HdrPAssertedIdentity); !strings.Contains(pai, tc.number) {
				t.Fatalf("P-Asserted-Identity at Carol %q, want Alice's number %s", pai, tc.number)
			}
			if v := target.Get(core.HdrAccount); v != "" {
				t.Fatalf("%s reached Carol: %q", core.HdrAccount, v)
			}
			cd := carol.Dialog(target.CallID())
			if cd == nil {
				t.Fatal("Carol has no dialog")
			}
			if res, err := carol.Hangup(ctx, cd); err != nil || res.StatusCode != 200 {
				t.Fatalf("Carol's BYE: %v %s", err, statusOf(res))
			}
			fromBob.byes.take(t, call.CallID, "BYE to Bob after Carol hung up")
		})
	}
}
