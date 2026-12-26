package app

import (
	"context"
	"crypto/md5"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestAccountDigestCountsOnce: a phone's Digest answer is good for its own
// request, once. Sent again, from the phone's address or another, it gets
// a new challenge with stale=true, which the phone answers at once and a
// copier cannot; an answer computed for one Request-URI does not place a
// call to another; and a REGISTER answering the same nonce as the binding
// it would change, but not newer, is refused (RFC 3261 §10.3), while one
// answering a new challenge, as a phone that restarted counting from 1
// does, registers.
func TestAccountDigestCountsOnce(t *testing.T) {
	edge := netip.MustParseAddrPort("127.0.0.1:28060")
	app, _ := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: edge.String()})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: "lodestar"}
	})
	ha1 := accounts.HA1(deskNumber, "lodestar", deskPass)
	if err := app.A.Users.Put(accounts.User{Username: deskNumber, Number: deskNumber, Enabled: true, PSTN: true, HA1: ha1}); err != nil {
		t.Fatal(err)
	}
	phone, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer phone.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	callID := sip.NewCallID("phone.test")
	aor := "<sip:" + deskNumber + "@" + voiceDomain + ">"
	send := func(tr *ua.Transport, method, ruri, call string, cseq int, contact, hdr, auth string) *sip.Message {
		t.Helper()
		m := &sip.Message{Method: method, RequestURI: ruri}
		m.Set(sip.HdrFrom, aor+";tag=desk")
		m.Set(sip.HdrTo, aor)
		if method != sip.MethodRegister {
			m.Set(sip.HdrTo, "<"+ruri+">")
		}
		m.Set(sip.HdrContact, "<sip:"+contact+"@"+tr.Local().String()+">")
		m.Set(sip.HdrCallID, call)
		m.Set(sip.HdrCSeq, fmt.Sprintf("%d %s", cseq, method))
		m.Set(sip.HdrMaxForwards, "70")
		if method == sip.MethodRegister {
			m.Set(sip.HdrExpires, "180")
		}
		if auth != "" {
			m.Set(hdr, auth)
		}
		short, stop := context.WithTimeout(ctx, 3*time.Second)
		defer stop()
		reply, err := tr.Do(short, m, edge, nil)
		if err != nil {
			t.Fatalf("%s %s: %v", method, ruri, err)
		}
		return reply
	}
	answerCount := func(ch *sip.Message, hdr, method, uri, nc string) string {
		t.Helper()
		c, err := sip.ParseAuth(ch.Get(hdr))
		if err != nil {
			t.Fatalf("challenge %d: %v", ch.StatusCode, err)
		}
		nonce := c.Get("nonce")
		resp := sip.DigestResponse(md5.New, ha1, method, uri, nonce, nc, "0a4f113b", "auth", nil)
		return fmt.Sprintf(`Digest username="%s", realm="lodestar", nonce="%s", uri="%s", response="%s", algorithm=MD5, qop=auth, nc=%s, cnonce="0a4f113b"`,
			deskNumber, nonce, uri, resp, nc)
	}
	answer := func(ch *sip.Message, hdr, method, uri string) string {
		t.Helper()
		return answerCount(ch, hdr, method, uri, "00000001")
	}
	stale := func(m *sip.Message, hdr string) bool {
		return m.StatusCode/100 == 4 && strings.Contains(m.Get(hdr), "stale=true")
	}
	contacts := func() []string {
		var out []string
		for _, b := range app.A.Bindings(deskNumber) {
			out = append(out, b.Contact)
		}
		return out
	}
	registrar := "sip:" + voiceDomain
	www, auth := sip.HdrWWWAuthenticate, sip.HdrAuthorization

	ch := send(phone, sip.MethodRegister, registrar, callID, 1, "desk", "", "")
	if ch.StatusCode != 401 {
		t.Fatalf("first REGISTER: %d", ch.StatusCode)
	}
	creds := answer(ch, www, sip.MethodRegister, registrar)
	if r := send(phone, sip.MethodRegister, registrar, callID, 2, "desk", auth, creds); r.StatusCode != 200 {
		t.Fatalf("answered REGISTER: %d", r.StatusCode)
	}
	// The same credentials again, with another Contact and a higher CSeq,
	// as someone who copied them would send them.
	r := send(phone, sip.MethodRegister, registrar, callID, 7, "copier", auth, creds)
	if !stale(r, www) {
		t.Fatalf("copied REGISTER: %d %q", r.StatusCode, r.Get(www))
	}
	if other, err := ua.Listen("127.0.0.6:0"); err == nil {
		r := send(other, sip.MethodRegister, registrar, callID, 8, "copier", auth, creds)
		other.Close()
		if !stale(r, www) {
			t.Fatalf("copied REGISTER from another address: %d", r.StatusCode)
		}
	}
	if c := contacts(); len(c) != 1 || !strings.HasPrefix(c[0], "sip:desk@") {
		t.Fatalf("contacts after the copies: %v", c)
	}
	// The phone answers the new challenge at once.
	ch = r
	if r := send(phone, sip.MethodRegister, registrar, callID, 9, "desk", auth, answer(ch, www, sip.MethodRegister, registrar)); r.StatusCode != 200 {
		t.Fatalf("REGISTER answering the stale challenge: %d", r.StatusCode)
	}
	// A REGISTER under the same Call-ID and nonce that is not newer, as
	// one delayed in the network would be, changes nothing.
	if r := send(phone, sip.MethodRegister, registrar, callID, 4, "desk", auth, answerCount(ch, www, sip.MethodRegister, registrar, "00000002")); r.StatusCode != 400 {
		t.Fatalf("REGISTER with an old CSeq: %d", r.StatusCode)
	}
	if b := app.A.Bindings(deskNumber); len(b) != 1 || b[0].CSeq != 9 {
		t.Fatalf("binding after the old CSeq: %+v", b)
	}
	// The phone restarts and counts from 1 again under the same Call-ID:
	// it answers a new challenge, and registers.
	ch = send(phone, sip.MethodRegister, registrar, callID, 1, "desk", "", "")
	if r := send(phone, sip.MethodRegister, registrar, callID, 2, "desk", auth, answer(ch, www, sip.MethodRegister, registrar)); r.StatusCode != 200 {
		t.Fatalf("REGISTER of a phone that restarted: %d", r.StatusCode)
	}
	if b := app.A.Bindings(deskNumber); len(b) != 1 || b[0].CSeq != 2 {
		t.Fatalf("binding after the phone restarted: %+v", b)
	}
	// An answer for a call to one number does not call another.
	proxyHdr, proxyAuth := sip.HdrProxyAuthenticate, sip.HdrProxyAuthorization
	cheap := "sip:+441632960001@" + voiceDomain
	inv := sip.NewCallID("phone.test")
	ch = send(phone, sip.MethodInvite, cheap, inv, 1, "desk", "", "")
	if ch.StatusCode != 407 {
		t.Fatalf("INVITE: %d", ch.StatusCode)
	}
	creds = answer(ch, proxyHdr, sip.MethodInvite, cheap)
	if r := send(phone, sip.MethodInvite, "sip:+449099879999@"+voiceDomain, sip.NewCallID("phone.test"), 1, "desk", proxyAuth, creds); r.StatusCode != 400 {
		t.Fatalf("INVITE to another number with the answer for %s: %d", cheap, r.StatusCode)
	}
	for _, c := range append(app.Calls.Live(), app.Calls.Recent(50, "")...) {
		if strings.Contains(c.Callee, "9099879999") {
			t.Fatalf("the refused INVITE became a call: %+v", c)
		}
	}
}
