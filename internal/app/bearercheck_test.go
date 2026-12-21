package app

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
)

// TestBearerCheck: the console's bearer check asks the policy server for a
// voice bearer with the request a call makes, releases it again, and
// reports a refusal or a bearer the network took back.
func TestBearerCheck(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	var mu sync.Mutex
	var flows []string
	var chargingID bool
	mode, aars, strs := "accept", 0, 0
	rxApp := d.AppSpec{ID: d.AppRx, Vendor: d.Vendor3GPP}
	hss.node.Handle(rxApp, d.CmdAA, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		mu.Lock()
		defer mu.Unlock()
		aars++
		flows = flows[:0]
		for _, mcd := range req.FindAll(d.MediaComponentDescription) {
			for _, sub := range mcd.ChildrenOf(d.MediaSubComponent) {
				for _, fd := range sub.ChildrenOf(d.FlowDescription) {
					flows = append(flows, fd.String())
				}
			}
		}
		chargingID = req.Has(d.AFChargingIdentifier)
		a := req.Answer()
		a.Add(d.SessionID.Str(req.SessionIDValue()))
		switch mode {
		case "refuse":
			return a.Result(5012)
		case "abort":
			sid, host, realm := req.SessionIDValue(), req.OriginHostValue(), req.OriginRealmValue()
			go func() {
				time.Sleep(150 * time.Millisecond)
				asr := d.NewRequest(d.CmdAbortSession, d.AppRx)
				asr.Add(d.SessionID.Str(sid), d.OriginHost.Str("hss.test"), d.OriginRealm.Str(testDomain),
					d.DestinationRealm.Str(realm), d.DestinationHost.Str(host), d.AuthApplicationID.U32(d.AppRx), d.AbortCause.U32(0))
				sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_, _ = hss.node.Send(sctx, asr)
			}()
		}
		return a.Result(d.ResultSuccess)
	})
	hss.node.Handle(rxApp, d.CmdSessionTermination, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		mu.Lock()
		strs++
		mu.Unlock()
		a := req.Answer()
		a.Add(d.SessionID.Str(req.SessionIDValue()))
		return a.Result(d.ResultSuccess)
	})
	off := false
	a, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.Diameter.Peers[0].Applications = []string{"Cx", "Rx"}
		cfg.PCSCF.Rx = config.Rx{Enabled: true, PCRFRealm: testDomain, PCRFHost: "hss.test", ChargingID: &off}
	})
	deadline := time.Now().Add(5 * time.Second)
	for a.DiameterNodes()["pcscf"].OpenPeers() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the P-CSCF's policy peer did not open")
		}
		time.Sleep(50 * time.Millisecond)
	}
	alice := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	contact := a.P.UEs("")[0].Contact

	res, err := a.P.CheckBearer(contact, 300*time.Millisecond)
	if err != nil || !res.OK || res.Result != "2001" || !strings.Contains(res.Text, "released again") {
		t.Fatalf("check with a policy server that accepts: %v %+v", err, res)
	}
	mu.Lock()
	got, n, id := strings.Join(flows, "|"), strs, chargingID
	mu.Unlock()
	// The request a call makes: RTP and RTCP, both directions, the
	// handset's address on its side, and no charging identifier when the
	// setting leaves it out.
	for _, want := range []string{"permit out 17 from 127.0.0.1 49170 to 127.0.0.1 50010", "permit in 17 from 127.0.0.1 50010 to 127.0.0.1 49170",
		"permit out 17 from 127.0.0.1 49171 to 127.0.0.1 50011", "permit in 17 from 127.0.0.1 50011 to 127.0.0.1 49171"} {
		if !strings.Contains(got, want) {
			t.Fatalf("flows asked for: %s (missing %q)", got, want)
		}
	}
	if n != 1 || id {
		t.Fatalf("%d releases, charging identifier sent: %v", n, id)
	}

	mu.Lock()
	mode = "refuse"
	mu.Unlock()
	res, err = a.P.CheckBearer(contact, 300*time.Millisecond)
	if err != nil || res.OK || res.Result != "5012" || !strings.Contains(res.Text, "refused") {
		t.Fatalf("check with a policy server that refuses: %v %+v", err, res)
	}
	mu.Lock()
	n = strs
	mu.Unlock()
	if n != 1 {
		t.Fatalf("a refused bearer was released (%d releases)", n)
	}

	mu.Lock()
	mode = "abort"
	mu.Unlock()
	start := time.Now()
	res, err = a.P.CheckBearer(contact, 3*time.Second)
	if err != nil || res.OK || !res.Released || time.Since(start) > 2*time.Second {
		t.Fatalf("check of a bearer the network takes back: %v %+v after %s", err, res, time.Since(start))
	}

	if _, err := a.P.CheckBearer("sip:nobody@127.0.0.9:5060", time.Second); err == nil {
		t.Fatal("a contact nobody registered was checked")
	}
}
