package app

import (
	"bufio"
	"crypto/md5"
	"crypto/tls"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Authenticate a fresh REGISTER over the given real TLS flow. Two separate
// connections may legitimately present the same private Contact URI.
func registerFlow(t *testing.T, c net.Conn, contact string) {
	t.Helper()
	r := &sip.Message{Method: "REGISTER", RequestURI: "sip:" + voiceDomain}
	id := "<sip:" + deskNumber + "@" + voiceDomain + ">"
	r.Set(sip.HdrFrom, id+";tag=desk")
	r.Set(sip.HdrTo, id)
	r.Set(sip.HdrContact, "<sip:"+contact+"@192.0.2.5:5061;transport=tls>")
	r.Set(sip.HdrCallID, sip.NewCallID("desk.test"))
	r.Set(sip.HdrMaxForwards, "70")
	r.Set(sip.HdrExpires, "180")
	rd := bufio.NewReader(c)
	send := func(seq int, want int) *sip.Message {
		t.Helper()
		r.Set(sip.HdrCSeq, fmt.Sprintf("%d REGISTER", seq))
		r.Set(sip.HdrVia, "SIP/2.0/TLS "+c.LocalAddr().String()+";branch="+sip.NewBranch())
		if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(r.Bytes()); err != nil {
			t.Fatal(err)
		}
		var data strings.Builder
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			data.WriteString(line)
			if line == "\r\n" {
				break
			}
		}
		resp, err := sip.Parse([]byte(data.String()))
		if err != nil || resp.StatusCode != want {
			t.Fatalf("REGISTER response %v, %v; want %d", resp, err, want)
		}
		return resp
	}
	ch, err := sip.ParseAuth(send(1, 401).Get(sip.HdrWWWAuthenticate))
	if err != nil {
		t.Fatal(err)
	}
	nonce := ch.Get("nonce")
	hash := sip.DigestResponse(md5.New, accounts.HA1(deskNumber, "lodestar", deskPass), r.Method, r.RequestURI, nonce, "00000001", "desk", "auth", nil)
	r.Set(sip.HdrAuthorization, fmt.Sprintf(`Digest username="%s", realm="lodestar", nonce="%s", uri="%s", response="%s", algorithm=MD5, qop=auth, nc=00000001, cnonce="desk"`, deskNumber, nonce, r.RequestURI, hash))
	send(2, 200)
}

func TestHomeVoiceTLSFlowReconnect(t *testing.T) {
	dir := t.TempDir()
	writeCert(t, dir, 1)
	const address = "127.0.0.1:28061"
	a, _ := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "desk", Proto: "tls", Address: address, TLSCert: filepath.Join(dir, "cert.pem"), TLSKey: filepath.Join(dir, "key.pem")})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"desk"}, Domain: voiceDomain, Realm: "lodestar", MaxContacts: 4}
	})
	if err := a.A.Users.Put(accounts.User{Username: deskNumber, Number: deskNumber, Enabled: true, HA1: accounts.HA1(deskNumber, "lodestar", deskPass)}); err != nil {
		t.Fatal(err)
	}
	connect := func() net.Conn {
		t.Helper()
		c, err := tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	old, replacement, other := connect(), connect(), connect()
	registerFlow(t, old, "desk")
	registerFlow(t, other, "second-phone")
	registerFlow(t, replacement, "desk")
	old.Close()
	waitCount := func(want int) {
		t.Helper()
		end := time.Now().Add(2 * time.Second)
		for time.Now().Before(end) {
			if len(a.A.Bindings(deskNumber)) == want {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("got %d live local contacts; want %d", len(a.A.Bindings(deskNumber)), want)
	}
	waitCount(2)
	other.Close()
	waitCount(1)
	if b := a.A.Bindings(deskNumber); len(b) != 1 || b[0].Received != replacement.LocalAddr().String() {
		t.Fatal("closed flow removed replacement")
	}
	replacement.Close()
	waitCount(0)
}
