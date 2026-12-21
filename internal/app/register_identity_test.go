package app

import (
	"context"
	"crypto/md5"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

func TestAuthenticatedRegisterIdentities(t *testing.T) {
	edge := netip.MustParseAddrPort("127.0.0.1:28060")
	app, _ := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: edge.String()})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: "lodestar"}
	})
	num := "442079460123"
	named := "office.desk"
	numberAlias := "442079460124"
	for _, u := range []accounts.User{{Username: num, Number: num}, {Username: named, Number: numberAlias}} {
		u.HA1 = accounts.HA1(u.Username, "lodestar", deskPass)
		u.Enabled = true
		if err := app.A.Users.Put(u); err != nil {
			t.Fatal(err)
		}
	}
	phone, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer phone.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, tc := range []struct {
		login, from, to string
		want            int
	}{
		{num, num, num, 200}, {num, "+" + num, "+" + num, 200}, {num, num, "+" + num, 200},
		{named, named, named, 200}, {named, "+" + numberAlias, named, 200}, {named, named, numberAlias, 200},
		{num, named, num, 403}, {num, num, named, 403},
	} {
		r := &sip.Message{Method: "REGISTER", RequestURI: "sip:" + voiceDomain}
		r.Set(sip.HdrFrom, "<sip:"+tc.from+"@"+voiceDomain+">;tag=desk")
		r.Set(sip.HdrTo, "<sip:"+tc.to+"@"+voiceDomain+">")
		r.Set(sip.HdrContact, "<sip:desk@"+phone.Local().String()+">")
		r.Set(sip.HdrCallID, sip.NewCallID("phone.test"))
		r.Set(sip.HdrCSeq, "1 REGISTER")
		r.Set(sip.HdrMaxForwards, "70")
		r.Set(sip.HdrExpires, "180")
		reply, err := phone.Do(ctx, r, edge, nil)
		if err != nil || reply.StatusCode != 401 {
			t.Fatalf("challenge: %v (%v)", reply, err)
		}
		ch, err := sip.ParseAuth(reply.Get(sip.HdrWWWAuthenticate))
		if err != nil {
			t.Fatal(err)
		}
		nonce := ch.Get("nonce")
		ha1 := accounts.HA1(tc.login, "lodestar", deskPass)
		answer := sip.DigestResponse(md5.New, ha1, r.Method, r.RequestURI, nonce, "00000001", "desk", "auth", nil)
		r.Del(sip.HdrVia)
		r.Set(sip.HdrCSeq, "2 REGISTER")
		r.Set(sip.HdrAuthorization, fmt.Sprintf(`Digest username="%s", realm="lodestar", nonce="%s", uri="%s", response="%s", algorithm=MD5, qop=auth, nc=00000001, cnonce="desk"`, tc.login, nonce, r.RequestURI, answer))
		reply, err = phone.Do(ctx, r, edge, nil)
		if err != nil {
			t.Fatal(err)
		}
		if reply.StatusCode != tc.want {
			t.Fatalf("REGISTER login %s From %s To %s got %d want %d", tc.login, tc.from, tc.to, reply.StatusCode, tc.want)
		}
	}
	for _, u := range []string{num, named} {
		if b := app.A.Bindings(u); len(b) != 1 || b[0].User != u {
			t.Fatalf("canonical binding for %s: %d", u, len(b))
		}
	}
}
