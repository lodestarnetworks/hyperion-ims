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

// Direct OPTIONS are answered by the registrar, while a request carrying a
// further proxy route must be authenticated before it is forwarded. Exercise
// that distinction on the wire using the example registrar alias list.
func TestHomeVoiceIngressRoutes(t *testing.T) {
	example, err := config.Load("testdata/edge.yaml")
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddrPort("127.0.0.1:28060")
	domain := example.Accounts.Domain
	startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: addr.String()})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Realm: "lodestar", Domain: domain, Aliases: example.Accounts.Aliases}
	})
	tr, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	legacy := "<sips:" + domain + ":15661;lr>"
	foreign := "<sips:other.invalid:15661;lr>"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, tc := range []struct {
		routes []string
		code   int
	}{
		{[]string{legacy}, 200},
		{[]string{"<sips:" + domain + ":5061;lr>"}, 200},
		{[]string{"<sip:" + domain + ":5060;lr>"}, 200},
		{[]string{foreign}, 407},
		{[]string{legacy, foreign}, 407},
		{[]string{"<sips:" + domain + ":59999;lr>"}, 407},
	} {
		m := &sip.Message{Method: "OPTIONS", RequestURI: "sips:desk@" + domain + ":15661"}
		m.Set(sip.HdrFrom, "<sip:desk@"+domain+">;tag=desk")
		m.Set(sip.HdrTo, "<sips:desk@"+domain+":15661>")
		m.Set(sip.HdrCallID, sip.NewCallID("phone.test"))
		m.Set(sip.HdrCSeq, "1 OPTIONS")
		m.Set(sip.HdrMaxForwards, "70")
		for _, r := range tc.routes {
			m.Add(sip.HdrRoute, r)
		}
		res, err := tr.Do(ctx, m, addr, nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != tc.code {
			t.Fatalf("routes %v: got %d, want %d", tc.routes, res.StatusCode, tc.code)
		}
	}
}
