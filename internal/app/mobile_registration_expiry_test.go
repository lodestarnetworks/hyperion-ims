package app

import (
	"context"
	"strconv"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/trace"
)

func TestEdgeMobileRegistrationExpiry(t *testing.T) {
	site, err := config.Load("testdata/edge.yaml")
	if err != nil {
		t.Fatal(err)
	}
	hss := &fakeHSS{}
	hss.start(t)
	app, newUE := startIMS(t, hss, func(c *config.Config) {
		c.SCSCF.Registration = site.SCSCF.Registration
		c.Trace.Enabled = true
	})
	phone := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, tc := range []struct{ requested, want int }{{600000, 3600}, {300, 300}} {
		if err := phone.Register(ctx, tc.requested); err != nil {
			t.Fatal(err)
		}
		proxy := app.P.UEs(phone.IMPI)
		if len(proxy) != 1 {
			t.Fatalf("P-CSCF has %d bindings", len(proxy))
		}
		record, ok := app.S.Reg.Get(phone.IMPU)
		if !ok || len(record.Contacts) != 1 {
			t.Fatal("S-CSCF has no unique contact for the handset")
		}
		granted := -1
		for _, e := range app.Trace.Recent(trace.Filter{}) {
			if !e.Out || e.Remote != phone.T.Local().String() {
				continue
			}
			m, err := sip.Parse([]byte(e.Text))
			if err != nil || m.StatusCode != 200 || m.CSeqMethod() != sip.MethodRegister {
				continue
			}
			contact, err := sip.ParseAddr(m.Get(sip.HdrContact))
			if err != nil {
				t.Fatal(err)
			}
			expiry, _ := contact.Param("expires")
			granted, err = strconv.Atoi(expiry)
			if err != nil {
				t.Fatal(err)
			}
			break
		}
		if granted < tc.want-2 || granted > tc.want {
			t.Fatalf("UE requested %ds, received %ds, want about %ds", tc.requested, granted, tc.want)
		}
		if d := proxy[0].Expires.Sub(proxy[0].Refreshed); d != time.Duration(granted)*time.Second {
			t.Fatalf("P-CSCF stored %s, UE received %ds", d, granted)
		}
		if delta := record.Contacts[0].Expires.Sub(proxy[0].Expires).Abs(); delta > 2*time.Second {
			t.Fatalf("S-CSCF and P-CSCF expiration timestamps differ by %s", delta)
		}
		t.Logf("UE requested %ds, REGISTER 200 OK granted %ds, both registrars agree", tc.requested, granted)
	}
}
