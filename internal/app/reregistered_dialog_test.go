package app

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestRemoteHangupAfterReregistration: a handset re-authenticates during a
// call and comes back with other ports and security associations, as
// handsets do every time (a Pixel, hourly, on the edge proxy). With
// pcscf.own_addresses the registration the call began on is removed
// shortly after. The far end's hang-up must then reach the handset on its
// new registration, not be lost with the old one.
func TestRemoteHangupAfterReregistration(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	app, _ := startIMSWith(t, hss, func(cfg *config.Config) {
		cfg.PCSCF.IPsec = config.IPsec{Enabled: true, Addresses: []config.IPsecAddress{
			{Address: "127.0.0.1", PortC: 25100, PortS: 25101, SPIMin: 65536, SPIMax: 66535},
		}}
		cfg.PCSCF.OwnAddresses = true
	}, func(a *App) { a.IPsec.Disabled = true })
	app.P.SetSupersedeGrace(150 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	register := func(imsi, bind string) *ua.UA {
		t.Helper()
		tr, err := ua.Listen(bind)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		u, err := ua.New(tr, ua.Config{IMSI: imsi, Domain: testDomain, K: testK, OPc: testOPc, SecAgree: true, PCSCF: netip.MustParseAddrPort("127.0.0.1:25060")})
		if err != nil {
			t.Fatal(err)
		}
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
		return u
	}
	first := register("001010000000001", "127.0.0.2:0")
	peer := register("001010000000002", "127.0.0.3:0")
	first.Contact = "sip:+447700900101@" + first.T.Local().String()
	incoming := make(chan *ua.Dialog, 1)
	peer.SetOnInvite(func(d *ua.Dialog, m *sip.Message) (int, []byte) {
		incoming <- d
		return 200, pcmaSDP(41300)
	})
	if _, _, err := first.Call(ctx, "tel:+447700900102"); err != nil {
		t.Fatal(err)
	}
	var dialog *ua.Dialog
	select {
	case dialog = <-incoming:
	case <-ctx.Done():
		t.Fatal("peer never rang")
	}

	// The handset registers anew, mid-call.
	second := register("001010000000001", "127.0.0.2:0")
	delivered := make(chan netip.AddrPort, 4)
	handle := func(u *ua.UA, code int) {
		u.T.SetHandler(func(m *sip.Message) {
			if m.Method == sip.MethodBye {
				delivered <- u.T.Local()
				if m.Recv.Src.Port() != 25100 {
					t.Errorf("BYE source port %d, want protected client port 25100", m.Recv.Src.Port())
				}
			}
			u.T.Respond(m, code, sip.ReasonPhrase(code), "")
		})
	}
	handle(first, 481)
	handle(second, 200)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if n, secured := app.P.Count(); n == 2 && secured == 2 {
			break
		}
		if time.Now().After(deadline) {
			n, secured := app.P.Count()
			t.Fatalf("the earlier registration was not removed: %d handsets, %d protected", n, secured)
		}
		time.Sleep(20 * time.Millisecond)
	}

	reply, err := peer.Hangup(ctx, dialog)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-delivered:
		if got != second.T.Local() || reply.StatusCode != 200 {
			t.Fatalf("the hang-up reached %s (new registration %s, earlier %s) and was answered %d", got, second.T.Local(), first.T.Local(), reply.StatusCode)
		}
	case <-ctx.Done():
		t.Fatal("the hang-up reached the handset on neither registration")
	}
}
