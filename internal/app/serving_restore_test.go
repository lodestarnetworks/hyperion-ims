package app

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/reginfo"
	"lodestarnetworks.co.uk/hyperion-ims/internal/scscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// Retain even a withdrawn backup so the stale-peer case really exercises
// the live P-CSCF check. No registrar or checkpoint is shared with the peer.
type servingHSS struct {
	mu            sync.Mutex
	backup        *d.AVP
	stores, reads int
	mode          string
}

func (h *servingHSS) answer(req, ans *d.Message, imsi, msisdn string) bool {
	f := req.Find(d.SupportedFeatures)
	if f == nil || f.Child(d.VendorID).Uint32() != d.Vendor3GPP || f.Child(d.FeatureListID).Uint32() != 1 ||
		f.Child(d.FeatureList).Uint32() != 4 || req.Str(d.DestinationHost) != "hss.test" || req.Find(d.SARFlags) != nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.mode != "unsupported" {
		ans.Add(f)
	}
	switch req.U32(d.ServerAssignmentType) {
	case 1, 2:
		if h.mode != "stale" || h.backup == nil {
			h.backup = req.Find(d.SCSCFRestorationInfo)
		}
		h.stores++
	case 3:
		h.reads++
		if h.backup != nil {
			if h.mode == "unsupported" {
				return false
			}
			if h.mode == "expired" {
				h.backup = d.SCSCFRestorationInfo.Group(h.backup.Child(d.UserName), h.backup.Child(d.RestorationInfo), h.backup.Child(d.SIPAuthenticationScheme), d.RegistrationTimeOut.Time(time.Now().Add(-time.Second)))
			}
			if h.mode == "wrong-path" {
				info := h.backup.Child(d.RestorationInfo)
				changed := d.RestorationInfo.Group(d.Path.Str("<sip:other@127.0.0.1:25060;lr>"), info.Child(d.Contact), info.Child(d.InitialCSeqSequenceNumber), info.Child(d.CallIDSIPHeader))
				h.backup = d.SCSCFRestorationInfo.Group(h.backup.Child(d.UserName), changed, h.backup.Child(d.SIPAuthenticationScheme), h.backup.Child(d.RegistrationTimeOut))
			}
			if h.mode == "mismatched-profile" {
				imsi = "001010000000003"
			}
			ans.Experimental(d.Vendor3GPP, d.ExpErrorInAssignmentType).Add(h.backup, d.CxUserData.Str(profile(imsi, msisdn)))
			return true
		}
	}
	return false
}

func TestServingRestoration(t *testing.T) {
	testServingCases(t, true, []string{"cold", "refresh", "withdrawn", "mismatched-profile", "wrong-path", "stale", "expired", "unsupported", "unavailable", "revoked"})
}

func TestServingRestorationDisabled(t *testing.T) {
	testServingCases(t, false, []string{"disabled"})
}

// Keep one edge and HSS running. Each case gets a fresh authenticated
// REGISTER and an independent serving function with an empty registrar.
func testServingCases(t *testing.T, enabled bool, modes []string) {
	peer := &servingHSS{}
	hss := &fakeHSS{serving: peer}
	hss.start(t)
	a, ue := startIMS(t, hss, func(c *config.Config) {
		c.SCSCF.ServingRestoration = enabled
		c.SCSCF.HSSHost = "hss.test"
		c.PCSCF.Subscribe = false
	})
	bob := ue("001010000000002")
	for i, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			peer.mu.Lock()
			peer.mode, peer.stores, peer.reads, peer.backup = mode, 0, 0, nil
			peer.mu.Unlock()
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			var delivered atomic.Int32
			bob.SetOnInvite(func(*ua.Dialog, *sip.Message) (int, []byte) {
				delivered.Add(1)
				return 200, pcmaSDP(41810)
			})
			if err := bob.Register(ctx, 600); err != nil {
				t.Fatal(err)
			}
			wantStores := 1
			if mode == "refresh" || mode == "stale" {
				ttl := 900
				if mode == "stale" {
					ttl = 600
				}
				if err := bob.Register(ctx, ttl); err != nil {
					t.Fatal(err)
				}
				wantStores++
			}
			if mode == "withdrawn" {
				if err := bob.Register(ctx, 0); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "disabled" {
				wantStores = 0
			}
			peer.mu.Lock()
			stores, backup := peer.stores, peer.backup
			peer.mu.Unlock()
			if stores != wantStores || (stores != 0 && backup == nil) {
				t.Fatalf("stored %d backups, want %d", stores, wantStores)
			}

			// Fresh serving function and empty registrar, reusing only the
			// established Diameter transport and the still-running edge.
			cold := scscf.New(a.Env, d.NewNode(d.Config{OriginHost: "standby.test", OriginRealm: testDomain, Logger: a.Log}))
			if mode != "unavailable" {
				cold.Cx.Node = a.S.Cx.Node
			}
			cold.Node = a.Engine.NewNode(cold, scscf.NodeConfig(a.Env.Cfg()))
			l, err := a.TM.Listen(transport.ListenerConfig{Name: "cold-" + mode, Proto: "UDP", Addr: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(26960+i)), Workers: 1}, cold.Node.Handler())
			if err != nil {
				t.Fatal(err)
			}
			cold.Node.SetListeners([]*transport.Listener{l})
			target := "tel:+" + bobPhone
			before := len(a.Events.Recent(5, "reg.serving_restored", target))
			if _, ok := cold.Reg.Get(target); ok {
				t.Fatal("cold registrar was populated")
			}
			if mode == "revoked" {
				cold.Reg.Remove(target)
			}
			invite := func() *sip.Message {
				t.Helper()
				m := proxy.NewRequest(sip.MethodInvite, target, "<sip:alice@"+testDomain+">;tag=caller", "<"+target+">", sip.NewCallID(testDomain), 1)
				m.Add(sip.HdrContact, "<sip:caller@127.0.0.1:24060>")
				m.SetBody("application/sdp", pcmaSDP(41800))
				resp, err := a.I.Node.SendRequestTo(m, transport.Target{Proto: "UDP", Addr: l.Cfg.Addr}, 5*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				return resp
			}
			resp := invite()
			peer.mu.Lock()
			reads := peer.reads
			peer.mu.Unlock()
			wantReads := 1
			if mode == "disabled" || mode == "unavailable" {
				wantReads = 0
			}
			if reads != wantReads {
				t.Fatalf("restoration probes %d, SIP %d %s", reads, resp.StatusCode, resp.Reason)
			}
			rec, ok := cold.Reg.Get(target)
			events := a.Events.Recent(5, "reg.serving_restored", target)
			if mode != "cold" && mode != "refresh" {
				if len(events) != before || resp.StatusCode != 480 || delivered.Load() != 0 || (ok && rec.State == "registered") {
					t.Fatalf("unsafe recovery: SIP %d, delivered %d, record %+v", resp.StatusCode, delivered.Load(), rec)
				}
				return
			}
			if len(events) != before+1 || resp.StatusCode != 200 || delivered.Load() != 1 || !ok || rec.State != "registered" || len(rec.Contacts) != 1 {
				t.Fatalf("SIP %d %s, delivered %d, record %+v", resp.StatusCode, resp.Reason, delivered.Load(), rec)
			}
			c := rec.Contacts[0]
			if c.URI != bob.Contact || len(c.Path) != 1 || c.Path[0] != backup.Child(d.RestorationInfo).Child(d.Path).String() ||
				c.Expires.After(backup.Child(d.RegistrationTimeOut).Time()) || rec.Subscription() == nil || !rec.IsBarred(bob.IMPU) {
				t.Fatalf("restored wrong contact, lifetime or profile: %+v", c)
			}
			// No lost dialog is invented. A fresh authorised subscription
			// must receive the recovered registration with its real CSeq.
			watcher, notes := dialogPeer(t, "127.0.0.1:0", "watcher")
			id := "sip:+" + bobPhone + "@" + testDomain
			sub := proxy.NewRequest(sip.MethodSubscribe, id, "<"+id+">;tag=watch", "<"+id+">", sip.NewCallID(testDomain), 1)
			sub.Add(sip.HdrEvent, "reg")
			sub.Add(sip.HdrExpires, "60")
			sub.Add(sip.HdrContact, "<sip:watcher@"+watcher.Local().String()+">")
			subResp, err := a.I.Node.SendRequestTo(sub, transport.Target{Proto: "UDP", Addr: l.Cfg.Addr}, 3*time.Second)
			if err != nil || subResp.StatusCode != 200 {
				t.Fatalf("new subscription: %v, %v", subResp, err)
			}
			select {
			case note := <-notes:
				doc, err := reginfo.Parse(note.Body)
				if err != nil || note.Method != sip.MethodNotify || note.CallID() != sub.CallID() {
					t.Fatalf("unexpected notification: %v", err)
				}
				for _, r := range doc.Registrations {
					if r.AOR == id && r.State == "active" && len(r.Contacts) == 1 && r.Contacts[0].URI == c.URI &&
						r.Contacts[0].CSeq == c.CSeq && r.Contacts[0].CallID == c.CallID && r.Contacts[0].Event == "registered" {
						// A fresh registration on the original function invalidates
						// the cached route, even to the same address and device.
						if err := bob.Register(ctx, 600); err != nil {
							t.Fatal(err)
						}
						if next := invite(); next.StatusCode != 480 || delivered.Load() != 1 {
							t.Fatalf("used superseded edge proof: SIP %d, delivered %d", next.StatusCode, delivered.Load())
						}
						return
					}
				}
				t.Fatal("restored binding missing from notification")
			case <-time.After(2 * time.Second):
				t.Fatal("missing registration notification")
			}
		})
	}
}
