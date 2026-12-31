package app

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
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

// TestBearerFollowsEarlyChange: a phone changes its audio while the policy
// server has not answered the call's first request yet. The bearer follows the
// last change as soon as there is one, or it would go on letting the old ports
// through and nothing else.
func TestBearerFollowsEarlyChange(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	var mu sync.Mutex
	asked := map[string][]string{} // by session, the flows of each request
	released := 0
	answer := make(chan struct{})
	rxApp := d.AppSpec{ID: d.AppRx, Vendor: d.Vendor3GPP}
	hss.node.Handle(rxApp, d.CmdAA, func(ctx context.Context, _ *d.Peer, req *d.Message) *d.Message {
		var flows []string
		for _, mcd := range req.FindAll(d.MediaComponentDescription) {
			for _, sub := range mcd.ChildrenOf(d.MediaSubComponent) {
				for _, fd := range sub.ChildrenOf(d.FlowDescription) {
					flows = append(flows, fd.String())
				}
			}
		}
		sid := req.SessionIDValue()
		mu.Lock()
		first := asked[sid] == nil
		asked[sid] = append(asked[sid], strings.Join(flows, "|"))
		mu.Unlock()
		if first {
			select {
			case <-answer:
			case <-ctx.Done():
				return nil
			}
		}
		a := req.Answer()
		a.Add(d.SessionID.Str(sid))
		return a.Result(d.ResultSuccess)
	})
	hss.node.Handle(rxApp, d.CmdSessionTermination, func(_ context.Context, _ *d.Peer, req *d.Message) *d.Message {
		mu.Lock()
		released++
		mu.Unlock()
		a := req.Answer()
		a.Add(d.SessionID.Str(req.SessionIDValue()))
		return a.Result(d.ResultSuccess)
	})
	a, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.Diameter.Peers[0].Applications = []string{"Cx", "Rx"}
		cfg.PCSCF.Rx = config.Rx{Enabled: true, PCRFRealm: testDomain, PCRFHost: "hss.test"}
	})
	eventuallyApp(t, "the policy server", func() bool { return a.DiameterNodes()["pcscf"].OpenPeers() > 0 })
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
	}
	dlg, res, err := alice.Call(ctx, "tel:+447700900102")
	if err != nil {
		t.Fatalf("%v %v", statusOf(res), err)
	}
	requests := func(n int) func() bool {
		return func() bool {
			mu.Lock()
			defer mu.Unlock()
			for _, r := range asked {
				if len(r) != n {
					return false
				}
			}
			return len(asked) == 2
		}
	}
	eventuallyApp(t, "a request for each phone", requests(1))
	for _, port := range []int{41100, 41300} {
		if res, err := alice.Send(ctx, dlg, sip.MethodInvite, "application/sdp", alice.SDP(port)); err != nil || res.StatusCode != 200 {
			t.Fatalf("re-INVITE: %v %v", statusOf(res), err)
		}
	}
	if !requests(1)() {
		t.Fatal("a change was told before the policy server had answered the first request")
	}
	close(answer)
	eventuallyApp(t, "one change for each phone", requests(2))
	mu.Lock()
	for sid, r := range asked {
		if !strings.Contains(r[1], " 41300") || strings.Contains(r[1], " 41100") {
			t.Errorf("%s was told of %s, want the last port, 41300", sid, r[1])
		}
	}
	mu.Unlock()
	if _, err := alice.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}
	eventuallyApp(t, "the release of both", func() bool { mu.Lock(); defer mu.Unlock(); return released == 2 })
	if !requests(2)() {
		t.Error("the policy server was asked again")
	}
}
