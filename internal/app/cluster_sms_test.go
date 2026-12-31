package app

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sms"
	"lodestarnetworks.co.uk/hyperion-ims/internal/smsc"
	"lodestarnetworks.co.uk/hyperion-ims/internal/trace"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// restartNode starts a stopped node again from its own data directory.
func restartNode(t *testing.T, old *App, peers ...string) *App {
	t.Helper()
	cfg := *old.Env.Cfg()
	cfg.Cluster.Peers = peers
	a, err := New(&cfg, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := a.Start(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); cancel() })
	return a
}

// TestClusterSMS: the SMS servers of two cores, at two sites, hold the
// queue of texts waiting for handsets together.
//
//   - A text taken in Manchester for a handset that is away is copied to
//     London sealed: neither its words nor its numbers can be read from
//     the copy.
//   - The handset registers through London. Manchester, which holds the
//     text, is told and delivers it at once; the handset's delivery report
//     reaches London, which passes it to Manchester, so the text is not
//     sent again.
//   - Manchester stops with a text waiting: London takes it over and
//     delivers it when its handset registers.
//   - Manchester comes back with that text still on its disk, and does
//     not send it a second time.
func TestClusterSMS(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	adopt, hold := smsAdoptAfter, smsc.ShareHoldoff
	smsAdoptAfter, smsc.ShareHoldoff = 300*time.Millisecond, 2*time.Second
	t.Cleanup(func() { smsAdoptAfter, smsc.ShareHoldoff = adopt, hold })
	withSMS := func(port int) func(*config.Config) {
		return func(cfg *config.Config) {
			cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "m", Proto: "udp", Address: fmt.Sprintf("127.0.0.1:%d", port)})
			cfg.SMS.Enabled = true
			cfg.SMS.Listeners = []string{"m"}
			cfg.Trace.Enabled = true
		}
	}
	man := clusterNode(t, hss, "man-1", "manchester", "core", 24571, nil, withSMS(24575))
	lon := clusterNode(t, hss, "lon-1", "london", "core", 24581, man, withSMS(24585))
	edge := clusterNode(t, hss, "edge-1", "london", "edge", 25571, man)
	for _, a := range []*App{man, lon, edge} {
		eventuallyApp(t, a.Cluster.Name()+" sees the cluster", func() bool {
			return a.Cluster.Alive("man-1") && a.Cluster.Alive("lon-1") && a.Cluster.Alive("edge-1")
		})
	}
	if man.SMS == nil || lon.SMS == nil {
		t.Fatal("the SMS servers did not start")
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("London's SMS server: %+v", lon.SMS.Status())
			_, holders := func() ([]string, []string) {
				var ids, hs []string
				for _, it := range lon.Cluster.Items(NSSMS) {
					ids, hs = append(ids, it.Key), append(hs, fmt.Sprintf("%s del=%v", it.Node, it.Del))
				}
				return ids, hs
			}()
			t.Logf("London's view of waiting texts: %v", holders)
			for _, it := range lon.Cluster.Items(NSSMSD) {
				t.Logf("  finished: %s", it.Data)
			}
			// London's SIP ladder (first lines only).
			es := lon.Trace.Recent(trace.Filter{Limit: 60})
			for i := len(es) - 1; i >= 0; i-- {
				dir := "<-"
				if es[i].Out {
					dir = "->"
				}
				t.Logf("  %s %s %s %s %s", es[i].Time.Format("05.000"), es[i].Local, dir, es[i].Remote, es[i].Summary)
			}
		}
	})
	phone := func(imsi string) *smsPhone {
		tr, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		u, err := ua.New(tr, ua.Config{IMSI: imsi, Domain: testDomain, K: testK, OPc: testOPc, PCSCF: netip.MustParseAddrPort("127.0.0.1:25571")})
		if err != nil {
			t.Fatal(err)
		}
		u.Cfg.ContactParams = ";+g.3gpp.smsip"
		p := &smsPhone{t: t, u: u, got: make(chan smsIn, 64)}
		u.SetOnMessage(func(m *sip.Message) int {
			if strings.EqualFold(m.Get(sip.HdrContentType), smsc.Type) {
				if rp, err := sms.ParseRP(m.Body); err == nil {
					p.got <- smsIn{rp, m}
				}
			}
			return 200
		})
		return p
	}
	bob, carol := phone("001010000000002"), phone("001010000000003")
	// waiting lists the texts the cluster knows to be waiting, as node a sees them.
	waiting := func(a *App) (ids []string, holders []string) {
		for _, it := range a.Cluster.Items(NSSMS) {
			if !it.Del {
				ids, holders = append(ids, it.Key), append(holders, it.Node)
			}
		}
		return ids, holders
	}

	// 1. A text for Bob, who is away, is taken in Manchester.
	const first = "Your parcel is at the door"
	if err := man.SMS.Notice("Lodestar", bobPhone, first); err != nil {
		t.Fatal(err)
	}
	var id string
	eventuallyApp(t, "the text's copy in London", func() bool {
		ids, holders := waiting(lon)
		if len(ids) == 1 && holders[0] == "man-1" {
			id = ids[0]
		}
		return id != ""
	})
	it, _ := lon.Cluster.Get(NSSMS, id)
	if raw := string(it.Data); strings.Contains(raw, "parcel") || strings.Contains(raw, bobPhone) || len(raw) < 40 {
		t.Fatalf("the copy of a waiting text must be sealed: %q", raw)
	}
	if st := lon.SMS.Status(); st.Queued != 0 {
		t.Fatalf("London must not deliver a text Manchester holds: %+v", st)
	}

	// 2. Bob registers through the London edge. Manchester delivers.
	bob.register()
	if r, ok := lon.S.Reg.Get("tel:+" + bobPhone); !ok || r.State != "registered" || len(r.Contacts) != 1 {
		t.Fatal("Bob should be served by the London core (the edge's site)")
	}
	in := bob.next("the text after Bob registered in London")
	if _, ud := deliverOf(t, in); ud.Text != first {
		t.Fatalf("Bob was sent %q", ud.Text)
	}
	if r, ok := lon.S.Reg.Get("sip:+" + bobPhone + "@" + testDomain); !ok || r.State != "registered" || len(r.Contacts) != 1 {
		t.Fatal("Bob's originating identity lost its London binding before his report")
	}
	bob.ack(in.rp.Ref)
	// The report went to London and was passed on: delivered, once.
	eventuallyApp(t, "the text finished in Manchester", func() bool {
		st := man.SMS.Status()
		ids, _ := waiting(lon)
		return st.Delivered == 1 && st.Queued == 0 && len(ids) == 0
	})
	if st := lon.SMS.Status(); st.Counts["report/passed_on"] == 0 {
		t.Errorf("London should have passed Bob's report to Manchester: %v", st.Counts)
	}
	bob.quiet("after Bob's report", 1500*time.Millisecond)
	eventuallyApp(t, "what became of the text, asked in London", func() bool {
		d, ok := lon.Cluster.Get(NSSMSD, id)
		return ok && strings.Contains(string(d.Data), `"delivered"`)
	})

	// 3. A text for Carol, who is away, waits in Manchester; Manchester stops.
	const second = "Second message"
	if err := man.SMS.Notice("Lodestar", carolPhone, second); err != nil {
		t.Fatal(err)
	}
	eventuallyApp(t, "the second text's copy in London", func() bool {
		ids, holders := waiting(lon)
		return len(ids) == 1 && holders[0] == "man-1"
	})
	man.Close()
	eventuallyApp(t, "London takes the text over", func() bool {
		_, holders := waiting(lon)
		return lon.SMS.Status().Queued == 1 && len(holders) == 1 && holders[0] == "lon-1"
	})
	carol.register()
	in = carol.next("the text London took over")
	if _, ud := deliverOf(t, in); ud.Text != second {
		t.Fatalf("Carol was sent %q", ud.Text)
	}
	carol.ack(in.rp.Ref)
	eventuallyApp(t, "the second text finished in London", func() bool {
		st := lon.SMS.Status()
		return st.Delivered == 1 && st.Queued == 0
	})

	// 4. Manchester comes back with the text still on its disk.
	// It holds what it finds there until the cluster has been heard
	// (ShareHoldoff), and by then knows London delivered it.
	back := time.Now()
	man2 := restartNode(t, man, lon.Cluster.Addr())
	if st := man2.SMS.Status(); st.Queued != 1 {
		t.Fatalf("Manchester should find the text on its disk: %+v", st)
	}
	eventuallyApp(t, "Manchester back in the cluster", func() bool { return lon.Cluster.Alive("man-1") && man2.Cluster.Alive("lon-1") })
	eventuallyApp(t, "Manchester drops the text London delivered", func() bool { return man2.SMS.Status().Queued == 0 })
	time.Sleep(time.Until(back.Add(smsc.ShareHoldoff + 200*time.Millisecond)))
	carol.quiet("after Manchester came back", 1500*time.Millisecond)
	if st := man2.SMS.Status(); st.Delivered != 0 || st.Counts["mt/released"] != 1 {
		t.Errorf("Manchester after its return: %+v", st)
	}
}
