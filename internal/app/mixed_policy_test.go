package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/n5"
	"lodestarnetworks.co.uk/hyperion-ims/internal/pcscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestMixedPolicyVoNR exercises both peers through one edge. Count unique
// sessions as well as commands: retrying the initial allocation on re-INVITE
// would leave a resource behind even if the two phones can hang up.
func TestMixedPolicyVoNR(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	type counts struct{ signalling, media, updates, released int }
	var mu sync.Mutex
	var lte, nr counts
	live := map[string]bool{}
	hss.node.Handle(rx.App, d.CmdAA, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		mu.Lock()
		defer mu.Unlock()
		sid := req.SessionIDValue()
		if avp := req.Find(d.FramedIPAddress); avp == nil || net.IP(avp.Data).String() != "127.0.0.1" {
			t.Error("wrong UE on Rx")
		}
		if live[sid] {
			lte.updates++
		} else if req.Has(d.AFSignallingProtocol) {
			lte.signalling++
		} else {
			lte.media++
		}
		live[sid] = true
		a := req.Answer()
		a.Add(d.SessionID.Str(sid))
		return a.Result(d.ResultSuccess)
	})
	hss.node.Handle(rx.App, d.CmdSessionTermination, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		mu.Lock()
		defer mu.Unlock()
		sid := req.SessionIDValue()
		if !live[sid] {
			t.Error("unexpected Rx release")
		}
		delete(live, sid)
		lte.released++
		a := req.Answer()
		a.Add(d.SessionID.Str(sid))
		return a.Result(d.ResultSuccess)
	})
	mux := http.NewServeMux()
	const path = "/npcf-policyauthorization/v1/app-sessions"
	mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
		var msg n5.AppSessionContext
		if json.NewDecoder(r.Body).Decode(&msg) != nil || msg.AscReqData == nil || msg.AscReqData.UEIPv4 != "127.0.0.2" || r.ProtoMajor != 2 {
			t.Error("wrong UE or protocol on N5")
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if _, ok := msg.AscReqData.MedComponents["0"]; ok {
			nr.signalling++
		} else {
			nr.media++
		}
		id := fmt.Sprintf("resource%d", nr.signalling+nr.media)
		live[id] = true
		w.Header().Set("Location", path+"/"+id)
		w.WriteHeader(201)
		_, _ = w.Write([]byte("{}"))
	})
	mux.HandleFunc("PATCH "+path+"/{id}", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !live[r.PathValue("id")] {
			t.Error("unexpected N5 update")
		}
		nr.updates++
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST "+path+"/{id}/delete", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		id := r.PathValue("id")
		if !live[id] {
			t.Error("unexpected N5 release")
		}
		nr.released++
		delete(live, id)
		w.WriteHeader(204)
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proto := new(http.Protocols)
	proto.SetUnencryptedHTTP2(true)
	srv := &http.Server{Protocols: proto, Handler: mux}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	a, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.PCSCF.OwnAddresses = true
		cfg.PCSCF.NAT = false
		cfg.Diameter.Peers[0].Applications = []string{"Cx", "Rx"}
		cfg.PCSCF.Rx = config.Rx{Enabled: true, Interface: "mixed", SignallingAAR: true, PCRFHost: "hss.test", PCRFRealm: testDomain,
			PCF: "http://" + l.Addr().String(), NotifyListen: "127.0.0.1:27785", NotifyURI: "http://127.0.0.1:27785",
			LTEPools: []string{"127.0.0.1/32"}, NRPools: []string{"127.0.0.2/32"}}
	})
	wait := func(want counts) {
		t.Helper()
		// The P-CSCF keeps the registration for a five-second release
		// grace to allow a protected final response through.
		deadline := time.Now().Add(10 * time.Second)
		for {
			mu.Lock()
			left, right, n := lte, nr, len(live)
			mu.Unlock()
			if left == want && right == want && n == 2*(want.signalling+want.media-want.released) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("wanted %+v on each peer, Rx %+v, N5 %+v, live %d", want, left, right, n)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for a.DiameterNodes()["pcscf"].OpenPeers() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no synthetic PCRF")
		}
		time.Sleep(10 * time.Millisecond)
	}
	alice := newUE("001010000000001")
	tr, err := ua.Listen("127.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	bob, err := ua.New(tr, ua.Config{IMSI: "001010000000002", Domain: testDomain, K: testK, OPc: testOPc, PCSCF: netip.MustParseAddrPort("127.0.0.1:25060")})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
	}
	wait(counts{signalling: 1})
	// The policy servers have counted the sessions before the P-CSCF has their
	// answers.
	eventuallyApp(t, "both phones' policy sessions", func() bool {
		return !slices.ContainsFunc(a.P.UEs(""), func(u pcscf.UE) bool {
			return u.PolicyAccess == "" || !strings.HasPrefix(u.RxSession, u.PolicyAccess+"|")
		})
	})
	// A contradictory handset header cannot select the other peer.
	dlg, _, err := alice.CallWith(ctx, "tel:+447700900102", sip.Header{Name: sip.HdrPAccessNetworkInfo, Value: "3GPP-NR-FDD"})
	if err != nil {
		t.Fatal(err)
	}
	wait(counts{signalling: 1, media: 1})
	reply, err := alice.Send(ctx, dlg, sip.MethodInvite, "application/sdp", alice.SDP(41100))
	if err != nil || reply.StatusCode != 200 {
		t.Fatalf("re-INVITE %v %v", reply, err)
	}
	wait(counts{signalling: 1, media: 1, updates: 1})
	if _, err := alice.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}
	wait(counts{signalling: 1, media: 1, updates: 1, released: 1})
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 0); err != nil {
			t.Fatal(err)
		}
	}
	wait(counts{signalling: 1, media: 1, updates: 1, released: 2})
	// The P-CSCF forgets the session when it has the PCF's answer.
	eventuallyApp(t, "the end of the local N5 state", func() bool { return a.P.N5.Sessions() == 0 })
}
