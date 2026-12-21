package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
)

func TestSubscriberUSSI(t *testing.T) {
	a, newUE := startTAS(t, func(c *config.Config) {
		c.PCSCF.Media = "builtin"
		c.PCSCF.Transcode = true
		c.Media.Builtin.Address = "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 33000, 33999
		c.TAS.USSD = []config.USSDCode{
			{Code: "*123#", Name: "Lodestar", App: "subscriber-menu"},
			{Code: "*100#", Name: "My number", App: "my-number"},
			{Code: "*#100#", Name: "My number", App: "my-number"},
			{Code: "*121#", Name: "Voicemail", App: "voicemail-status"},
			{Code: "*123*3#", Name: "Call settings", App: "call-settings"},
		}
	})
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	infos, byes := make(chan *sip.Message, 4), make(chan *sip.Message, 8)
	alice.SetHooks(func(m *sip.Message) { infos <- m }, func(m *sip.Message) { byes <- m })
	bob.SetHooks(nil, func(m *sip.Message) { byes <- m })
	await := func(ch chan *sip.Message, want string) {
		t.Helper()
		select {
		case m := <-ch:
			if m.ContentType() != sip.USSDType || !strings.Contains(string(m.Body), want) {
				t.Fatalf("want %q in %s", want, m.Body)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timeout waiting for %q", want)
		}
	}
	if err := a.T.Boxes.Add(alicePhone, tas.Message{}, mrf.Audio{Rate: 8000, PCM: make([]int16, 8000)}, 5); err != nil {
		t.Fatal(err)
	}
	setServices(t, a, alicePhone, func(s *tas.Services) { s.CallWaiting = false })
	for _, tc := range []struct{ code, want string }{
		{"*100#", "Your number is +" + alicePhone}, {"*#100#", "Your number is +" + alicePhone},
		{"*121#", "New messages: 1"}, {"*123*3#", "Call waiting is off."}, {"*999#", "not recognised"},
	} {
		uri, ct, body := ussiRequest(tc.code)
		_, res, err := alice.InviteBody(ctx, uri, ct, body, ussiHeaders...)
		if err != nil || !res.HasOption(sip.HdrAccept, "multipart/mixed") {
			t.Fatalf("%s failed: %v", tc.code, err)
		}
		await(byes, tc.want)
	}
	uri, ct, body := ussiRequest("*121#")
	if _, _, err := bob.InviteBody(ctx, uri, ct, body, ussiHeaders...); err != nil {
		t.Fatal(err)
	}
	await(byes, "New messages: 0")
	uri, ct, body = ussiRequest("*123#")
	if _, _, err := alice.InviteBody(ctx, uri, ct, body); err != nil {
		t.Fatal(err)
	}
	await(byes, "*121# Voicemail")
	d, _, err := alice.InviteBody(ctx, uri, ct, body, ussiHeaders...)
	if err != nil {
		t.Fatal(err)
	}
	await(infos, "1. My number")
	if len(a.relay.Load().Sessions()) != 0 || a.T.Media().Active() != 0 {
		t.Fatal("USSI allocated media")
	}
	answer := func(choice, pkg string, want int) {
		t.Helper()
		xml := "<ussd-data><language>en</language><ussd-string>" + choice + "</ussd-string></ussd-data>"
		r, err := alice.Send(ctx, d, sip.MethodInfo, sip.USSDType, []byte(xml),
			sip.Header{Name: sip.HdrInfoPackage, Value: pkg}, sip.Header{Name: sip.HdrContentDisposition, Value: "info-package"})
		if err != nil || r.StatusCode != want || len(r.Body) != 0 {
			t.Fatalf("INFO %d: %v %+v", want, err, r)
		}
	}
	answer("1", "not-ussd", 469)
	answer("9", sip.USSDPackage, 200)
	await(infos, "Choose 1")
	answer("2", sip.USSDPackage, 200)
	await(byes, "New messages: 1")
	if n, _ := a.T.Boxes.Counts(alicePhone); n != 1 {
		t.Fatal("message status changed")
	}
	d, _, err = alice.InviteBody(ctx, uri, ct, body, ussiHeaders...)
	if err != nil {
		t.Fatal(err)
	}
	await(infos, "3. Call settings")
	if _, err := alice.Hangup(ctx, d); err != nil {
		t.Fatal(err)
	}
	eventuallyApp(t, "USSI teardown", func() bool { return a.T.Status().Calls == 0 && a.Calls.LiveCount() == 0 })
}
