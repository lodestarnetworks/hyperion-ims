package app

import (
	"context"
	"crypto/md5"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/guard"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestScannersGetOneAnswerThenNone: what the public registrar gives an
// address that has not proved who it is. On the edge proxy, scanners trying
// extension numbers each got a 100 Trying and then the same 407 seven
// times over (a challenge is repeated until it is acknowledged, and they
// never acknowledge), from an address a packet can forge, and were never
// banned because they asked slowly. Now: one answer to a request, with
// nothing in it that names the software; the same answer again only when
// the request comes again; and after enough requests that are challenged
// and never answered, nothing at all. A phone that answers its challenges
// is never counted against.
func TestScannersGetOneAnswerThenNone(t *testing.T) {
	edge := netip.MustParseAddrPort("127.0.0.1:28060")
	app, _ := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: edge.String()})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: "lodestar"}
	})
	// The outside world of this test is on loopback: count it.
	g := guard.New(guard.Config{Rate: 500, Burst: 500, Ban: time.Minute, Strikes: 4, StrikeWindow: time.Minute, MaxBan: time.Hour, UntrustLoopback: true})
	app.Engine.Guard.Store(g)
	desk := accounts.User{Username: "442079460123", Number: "442079460123", Enabled: true}
	desk.HA1 = accounts.HA1(desk.Username, "lodestar", deskPass)
	if err := app.A.Users.Put(desk); err != nil {
		t.Fatal(err)
	}

	scan, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.9:0")))
	if err != nil {
		t.Skipf("cannot bind 127.0.0.9: %v", err)
	}
	defer scan.Close()
	me := scan.LocalAddr().String()
	invite := func(n int) []byte {
		return []byte(fmt.Sprintf("INVITE sip:10%02d@%s SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=z9hG4bK-scan%d;rport\r\n"+
			"From: <sip:10%02d@127.0.0.1>;tag=s%d\r\nTo: <sip:10%02d@127.0.0.1>\r\nCall-ID: scan%d@127.0.0.9\r\nCSeq: 1 INVITE\r\n"+
			"Contact: <sip:10%02d@%s>\r\nMax-Forwards: 70\r\nUser-Agent: Linphone/3.12.0 (eXosip2/4.1.0)\r\nContent-Length: 0\r\n\r\n",
			n, edge, me, n, n, n, n, n, n, me))
	}
	// send writes one datagram and returns every answer that comes within wait.
	send := func(b []byte, wait time.Duration) []string {
		t.Helper()
		if _, err := scan.WriteToUDPAddrPort(b, edge); err != nil {
			t.Fatal(err)
		}
		var got []string
		buf := make([]byte, 4096)
		_ = scan.SetReadDeadline(time.Now().Add(wait))
		for {
			n, err := scan.Read(buf)
			if err != nil {
				return got
			}
			got = append(got, string(buf[:n]))
		}
	}

	// One request: one answer, a challenge, in the 1.8 s in which a 100
	// and three copies of it used to come.
	got := send(invite(1), 1800*time.Millisecond)
	if len(got) != 1 || !strings.HasPrefix(got[0], "SIP/2.0 407 ") {
		t.Fatalf("a stranger's INVITE got %d answers, want one 407:\n%s", len(got), strings.Join(got, "\n---\n"))
	}
	if strings.Contains(strings.ToLower(got[0]), "\r\nserver:") || strings.Contains(got[0], "Hyperion") {
		t.Errorf("the answer to a stranger names the software:\n%s", got[0])
	}
	// The same request again (its sender did not hear): the same answer, once.
	if got := send(invite(1), 700*time.Millisecond); len(got) != 1 || !strings.HasPrefix(got[0], "SIP/2.0 407 ") {
		t.Fatalf("the request sent again got %d answers, want the 407 once", len(got))
	}
	if g.Banned(netip.MustParseAddr("127.0.0.9")) {
		t.Fatal("banned after one request")
	}
	// It keeps trying other numbers and never answers a challenge: the
	// fourth unanswered challenge is not sent, and nothing is after it.
	for n := 2; n <= 3; n++ {
		if got := send(invite(n), 300*time.Millisecond); len(got) != 1 || !strings.HasPrefix(got[0], "SIP/2.0 407 ") {
			t.Fatalf("request %d got %d answers, want one 407", n, len(got))
		}
	}
	for n := 4; n <= 6; n++ {
		if got := send(invite(n), 400*time.Millisecond); len(got) != 0 {
			t.Fatalf("request %d, after four unanswered challenges, was answered:\n%s", n, got[0])
		}
	}
	bans := g.Bans()
	if len(bans) != 1 || bans[0].Address != "127.0.0.9" || bans[0].Reason != "challenge" {
		t.Fatalf("bans: %+v", bans)
	}

	// One that sends made-up credentials with its INVITE is refused in one
	// packet as well: no 100 Trying for a caller who is not known yet.
	liar, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.7:0")))
	if err != nil {
		t.Skipf("cannot bind 127.0.0.7: %v", err)
	}
	defer liar.Close()
	if _, err := liar.WriteToUDPAddrPort(invite(9), edge); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	_ = liar.SetReadDeadline(time.Now().Add(time.Second))
	n, err := liar.Read(buf)
	if err != nil || !strings.HasPrefix(string(buf[:n]), "SIP/2.0 407 ") {
		t.Fatalf("no challenge to learn a nonce from: %v", err)
	}
	nonce := ""
	if i := strings.Index(string(buf[:n]), `nonce="`); i >= 0 {
		nonce = string(buf[i+7 : n])
		nonce = nonce[:strings.IndexByte(nonce, '"')]
	}
	withCreds := strings.Replace(string(invite(10)), "Max-Forwards: 70\r\n", "Max-Forwards: 70\r\nProxy-Authorization: Digest username=\"1010\", realm=\"lodestar\", nonce=\""+nonce+
		"\", uri=\"sip:1010@127.0.0.1\", response=\"00000000000000000000000000000000\", algorithm=MD5\r\n", 1)
	if _, err := liar.WriteToUDPAddrPort([]byte(withCreds), edge); err != nil {
		t.Fatal(err)
	}
	var answers []string
	_ = liar.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
	for {
		n, err := liar.Read(buf)
		if err != nil {
			break
		}
		answers = append(answers, strings.SplitN(string(buf[:n]), "\r\n", 2)[0])
	}
	if len(answers) != 1 || !strings.HasPrefix(answers[0], "SIP/2.0 403 ") {
		t.Fatalf("an INVITE with made-up credentials was answered %v, want one 403", answers)
	}

	// A phone registers again and again, challenged every time and
	// answering every time: never counted against.
	phone, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer phone.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	register := func(tr *ua.Transport, password string, seq int) int {
		t.Helper()
		r := &sip.Message{Method: "REGISTER", RequestURI: "sip:" + voiceDomain}
		r.Set(sip.HdrFrom, "<sip:"+desk.Username+"@"+voiceDomain+">;tag=desk")
		r.Set(sip.HdrTo, "<sip:"+desk.Username+"@"+voiceDomain+">")
		r.Set(sip.HdrContact, "<sip:desk@"+tr.Local().String()+">")
		r.Set(sip.HdrCallID, sip.NewCallID("phone.test"))
		r.Set(sip.HdrCSeq, fmt.Sprintf("%d REGISTER", seq))
		r.Set(sip.HdrMaxForwards, "70")
		r.Set(sip.HdrExpires, "180")
		short, stop := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer stop()
		reply, err := tr.Do(short, r, edge, nil)
		if err != nil {
			return 0 // no answer
		}
		if reply.StatusCode != 401 {
			return reply.StatusCode
		}
		ch, err := sip.ParseAuth(reply.Get(sip.HdrWWWAuthenticate))
		if err != nil {
			t.Fatal(err)
		}
		nonce := ch.Get("nonce")
		answer := sip.DigestResponse(md5.New, accounts.HA1(desk.Username, "lodestar", password), r.Method, r.RequestURI, nonce, "00000001", "desk", "auth", nil)
		r.Del(sip.HdrVia)
		r.Set(sip.HdrCSeq, fmt.Sprintf("%d REGISTER", seq+1))
		r.Set(sip.HdrAuthorization, fmt.Sprintf(`Digest username="%s", realm="lodestar", nonce="%s", uri="%s", response="%s", algorithm=MD5, qop=auth, nc=00000001, cnonce="desk"`,
			desk.Username, nonce, r.RequestURI, answer))
		short2, stop2 := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer stop2()
		reply, err = tr.Do(short2, r, edge, nil)
		if err != nil {
			return 0
		}
		return reply.StatusCode
	}
	for i := 0; i < 12; i++ {
		if code := register(phone, deskPass, 1+2*i); code != 200 {
			t.Fatalf("registration %d of a phone that answers its challenges: %d", i+1, code)
		}
	}
	if g.Banned(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("a phone that answers its challenges was banned")
	}

	// A wrong password weighs two: refused the first time, and the
	// address is banned with the second (challenge 1, password 2, challenge 1).
	guesser, err := ua.Listen("127.0.0.8:0")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.8: %v", err)
	}
	defer guesser.Close()
	if code := register(guesser, "not-the-password", 1); code != 403 {
		t.Fatalf("a wrong password was answered %d, want 403", code)
	}
	if code := register(guesser, "not-the-password", 3); code != 0 {
		t.Fatalf("after its strikes ran out the guesser was still answered: %d", code)
	}
	if !g.Banned(netip.MustParseAddr("127.0.0.8")) {
		t.Fatal("an address that guesses passwords was not banned")
	}
}
