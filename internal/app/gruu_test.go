package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestGRUU: a UE that supports GRUUs gets a public and a temporary one
// at registration (TS 24.229 §5.4.7A); calls to either reach that device,
// and a GRUU of a device that is not registered gets 480.
func TestGRUU(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	_, newUE := startIMS(t, hss, nil)
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
	}
	wantPub := "sip:+447700900101@" + testDomain + ";gr=urn:gsma:imei:35693803-000000-1"
	if alice.PubGRUU != wantPub || !strings.HasPrefix(alice.TempGRUU, "sip:tgruu.") || !strings.HasSuffix(alice.TempGRUU, "@"+testDomain+";gr") {
		t.Fatalf("GRUUs: pub %q temp %q", alice.PubGRUU, alice.TempGRUU)
	}
	// The reg event tells the device its GRUUs as well (RFC 5628).
	bodies := make(chan string, 4)
	alice.OnNotify = func(m *sip.Message) {
		bodies <- m.Get(sip.HdrEvent) + " | " + m.Get(sip.HdrContentType) + " | " + m.Get(sip.HdrSubscriptionState) + "\n" + string(m.Body)
	}
	if res, err := alice.SubscribeReg(ctx); err != nil || res.StatusCode != 200 {
		t.Fatalf("reg SUBSCRIBE: %v %+v", err, res)
	}
	select {
	case b := <-bodies:
		if !strings.Contains(b, "pub-gruu") || !strings.Contains(b, `uri="`+wantPub+`"`) || !strings.Contains(b, "temp-gruu") ||
			!strings.Contains(b, "urn:ietf:params:xml:ns:gruuinfo") {
			t.Fatalf("reginfo without the GRUUs:\n%s", b)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no reg event NOTIFY")
	}
	// A refresh keeps the temporary GRUU.
	temp := alice.TempGRUU
	if err := alice.Register(ctx, 600); err != nil || alice.TempGRUU != temp {
		t.Fatalf("refresh: %v, temp GRUU %q then %q", err, temp, alice.TempGRUU)
	}
	rang := make(chan string, 4)
	alice.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		rang <- inv.RequestURI
		return 200, pcmaSDP(alice.MediaPort)
	})
	for _, g := range []string{alice.PubGRUU, alice.TempGRUU} {
		dlg, res, err := bob.Call(ctx, g)
		if err != nil {
			t.Fatalf("call to %s: %v %+v", g, err, res)
		}
		select {
		case <-rang:
		case <-time.After(3 * time.Second):
			t.Fatalf("call to %s did not reach Alice", g)
		}
		_, _ = bob.Hangup(ctx, dlg)
	}
	other := strings.Replace(alice.PubGRUU, "000000-1", "000000-9", 1)
	if _, res, err := bob.Call(ctx, other); err == nil || res == nil || res.StatusCode != 480 {
		t.Fatalf("GRUU of an unregistered device: %v %+v", err, res)
	}
}
