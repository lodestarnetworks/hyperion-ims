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

// Two registrations can survive a handset reconnect on the same access IP.
// Its INVITE advertises a telephone Contact, while REGISTER used the IMSI.
// A far-end hang-up must use the dialog handset's current protected port.
func TestRemoteHangupToReregisteredMobile(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	app, _ := startIMSWith(t, hss, func(cfg *config.Config) {
		cfg.PCSCF.IPsec = config.IPsec{Enabled: true, Addresses: []config.IPsecAddress{
			{Address: "127.0.0.1", PortC: 25100, PortS: 25101, SPIMin: 65536, SPIMax: 66535},
		}}
	}, func(a *App) { a.IPsec.Disabled = true })
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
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
	stale := register("001010000000001", "127.0.0.2:0")
	current := register("001010000000001", "127.0.0.2:0")
	peer := register("001010000000002", "127.0.0.3:0")
	if n, secured := app.P.Count(); n != 3 || secured != 3 {
		t.Fatalf("expected three negotiated protected registrations, got %d/%d", n, secured)
	}
	current.Contact = "sip:+447700900101@" + current.T.Local().String()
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
	handle(stale, 481)
	handle(current, 200)
	incoming := make(chan *ua.Dialog, 1)
	peer.SetOnInvite(func(d *ua.Dialog, m *sip.Message) (int, []byte) {
		incoming <- d
		return 200, pcmaSDP(41300)
	})
	if _, _, err := current.Call(ctx, "tel:+447700900102"); err != nil {
		t.Fatal(err)
	}
	var dialog *ua.Dialog
	select {
	case dialog = <-incoming:
	case <-ctx.Done():
		t.Fatal("peer never rang")
	}
	reply, err := peer.Hangup(ctx, dialog)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-delivered:
		if got != current.T.Local() || reply.StatusCode != 200 {
			t.Fatalf("remote BYE reached %s (current %s, stale %s), returned %d", got, current.T.Local(), stale.T.Local(), reply.StatusCode)
		}
	case <-ctx.Done():
		t.Fatal("no downlink BYE on either handset transport")
	}
}
