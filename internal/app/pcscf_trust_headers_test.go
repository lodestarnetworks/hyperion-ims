package app

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// handsetHiddenHeaders are what no handset is shown of another party or
// of the network (PCSCF-06).
var handsetHiddenHeaders = []string{sip.HdrPAccessNetworkInfo, "P-Profile-Key", sip.HdrPChargingVector, sip.HdrPChargingFunctionAddresses,
	sip.HdrPServedUser, sip.HdrPAssertedService, sip.HdrPVisitedNetworkID, "X-Hyperion-Account"}

// leaked lists the hidden headers m carries, in whatever spelling.
func leaked(m *sip.Message) []string {
	var out []string
	for _, h := range m.Headers {
		for _, n := range handsetHiddenHeaders {
			if strings.EqualFold(h.Name, n) {
				out = append(out, h.Name+": "+h.Value)
			}
		}
	}
	return out
}

// PCSCF-06: a handset learns nothing of the trust domain's about the
// other party, in requests or responses, initial or in a dialog: above
// all not its serving cell (P-Access-Network-Info), and not an identity it
// withholds.
func TestPCSCFTrustHeadersToHandset(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	startTrustIMS(t, hss, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	alice := trustUE(t, "001010000000001", "127.0.0.64:0", false)
	bob := trustUE(t, "001010000000002", "127.0.0.62:0", false)
	// bob's contact names no simulated handset: he answers by hand.
	bob.Contact = "sip:raw@" + bob.T.Local().String()
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
	}
	cell := sip.Header{Name: sip.HdrPAccessNetworkInfo, Value: "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=2341501234567890"}
	inside := []sip.Header{cell,
		{Name: "p-profile-key", Value: "<sip:key@" + testDomain + ">"},
		{Name: sip.HdrPChargingVector, Value: "icid-value=handset"},
		{Name: sip.HdrPChargingFunctionAddresses, Value: "ccf=cdf.example"},
		{Name: sip.HdrPVisitedNetworkID, Value: "visited.example"},
		{Name: "x-hyperion-account", Value: "4401;sig=00"}}
	// bob answers by hand, with his cell and the rest in every response,
	// withholding his identity when asked to.
	var withhold atomic.Bool
	got := make(chan *sip.Message, 4)
	bob.T.SetHandler(func(m *sip.Message) {
		if m.Method == sip.MethodAck {
			return
		}
		got <- m
		extra := append([]sip.Header{}, inside...)
		extra = append(extra, sip.Header{Name: sip.HdrContact, Value: "<" + bob.Contact + ">"},
			sip.Header{Name: sip.HdrPAssertedIdentity, Value: "<tel:+" + bobPhone + ">"})
		if withhold.Load() {
			extra = append(extra, sip.Header{Name: sip.HdrPrivacy, Value: "id"})
		}
		r := sip.NewResponse(m, 200, "OK", "bobtag")
		for _, v := range m.GetAll(sip.HdrRecordRoute) {
			r.Headers = append(r.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: v})
		}
		r.Headers = append(r.Headers, extra...)
		if m.Method == sip.MethodInvite {
			r.SetBody("application/sdp", bob.SDP(41000))
		}
		_ = bob.T.Send(r, m.Recv.Src)
	})
	expect := func(what string) *sip.Message {
		t.Helper()
		select {
		case m := <-got:
			return m
		case <-time.After(3 * time.Second):
			t.Fatalf("bob got no %s", what)
			return nil
		}
	}
	for _, w := range []bool{false, true} {
		withhold.Store(w)
		dlg, res, err := alice.CallWith(ctx, "tel:+"+bobPhone, inside...)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("call: %v %+v", err, res)
		}
		if l := leaked(expect("INVITE")); len(l) > 0 {
			t.Errorf("alice's INVITE reached bob with %v", l)
		}
		if l := leaked(res); len(l) > 0 {
			t.Errorf("bob's 200 reached alice with %v", l)
		}
		if pai := res.Get(sip.HdrPAssertedIdentity); w && pai != "" {
			t.Errorf("bob withheld his identity and alice was shown %q", pai)
		}
		info, err := alice.Send(ctx, dlg, sip.MethodInfo, "", nil, inside...)
		if err != nil || info.StatusCode != 200 {
			t.Fatalf("INFO: %v %+v", err, info)
		}
		if l := leaked(expect("INFO")); len(l) > 0 {
			t.Errorf("alice's INFO reached bob with %v", l)
		}
		if l := leaked(info); len(l) > 0 {
			t.Errorf("bob's answer to the INFO reached alice with %v", l)
		}
		if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
			t.Fatalf("BYE: %v %+v", err, bye)
		}
		expect("BYE")
	}
}
