package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/dtls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// stunBinding builds an ICE connectivity check (RFC 8445) for the relay.
func stunBinding(user, pwd string) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b, 0x0001)
	binary.BigEndian.PutUint32(b[4:], 0x2112A442)
	copy(b[8:], "test-txid-01")
	attr := func(t uint16, v []byte) {
		h := make([]byte, 4)
		binary.BigEndian.PutUint16(h, t)
		binary.BigEndian.PutUint16(h[2:], uint16(len(v)))
		b = append(append(b, h...), v...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	attr(0x0006, []byte(user))
	attr(0x0025, nil) // USE-CANDIDATE
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-20+24))
	m := hmac.New(sha1.New, []byte(pwd))
	m.Write(b)
	attr(0x0008, m.Sum(nil))
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-20))
	return b
}

// TestWebRTCMedia: a browser's call (DTLS-SRTP, ICE, rtcp-mux) to a desk
// phone that speaks plain RTP: the relay answers the browser as an ICE-lite
// agent, completes DTLS with the certificate the browser's SDP names, and
// carries audio both ways.
func TestWebRTCMedia(t *testing.T) {
	a, _ := startTAS(t, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: "127.0.0.1:28060"})
		cfg.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: "lodestar", Media: "builtin"}
		cfg.Media.Builtin.Address = "127.0.0.1"
		cfg.Media.Builtin.PortMin, cfg.Media.Builtin.PortMax = 33300, 33399
	})
	for _, u := range []string{deskNumber, deskNoPSTN} {
		if err := a.A.Users.Put(accounts.User{Username: u, HA1: accounts.HA1(u, "lodestar", deskPass), Enabled: true, PSTN: true}); err != nil {
			t.Fatal(err)
		}
	}
	cert, _ := dtls.NewCertificate()
	browserRTP, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer browserRTP.Close()
	deskRTP := rtpSocket(t)
	bport := browserRTP.LocalAddr().(*net.UDPAddr).Port
	webrtcSDP := func(int) []byte {
		return []byte(fmt.Sprintf("v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\na=msid-semantic: WMS\r\n"+
			"m=audio %d UDP/TLS/RTP/SAVPF 111 8 101\r\nc=IN IP4 127.0.0.1\r\na=rtcp:9 IN IP4 0.0.0.0\r\n"+
			"a=candidate:1 1 udp 2122260223 127.0.0.1 %d typ host\r\na=ice-ufrag:brws\r\na=ice-pwd:browserpasswordbrowserpw\r\n"+
			"a=ice-options:trickle\r\na=fingerprint:%s\r\na=setup:actpass\r\na=mid:0\r\na=sendrecv\r\na=rtcp-mux\r\n"+
			"a=rtpmap:111 opus/48000/2\r\na=fmtp:111 minptime=10;useinbandfec=1\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\n",
			bport, bport, cert.Fingerprint))
	}
	phone := func(user string, sdpFn func(int) []byte, port int) *ua.UA {
		tr, _ := ua.Listen("127.0.0.1:0")
		t.Cleanup(tr.Close)
		u, _ := ua.New(tr, ua.Config{IMSI: user, Username: user, Domain: voiceDomain, Password: deskPass, PCSCF: netip.MustParseAddrPort("127.0.0.1:28060")})
		u.MediaSDP, u.MediaPort = sdpFn, port
		return u
	}
	browser := phone(deskNumber, webrtcSDP, bport)
	desk := phone(deskNoPSTN, pcmaSDP, deskRTP.LocalAddr().(*net.UDPAddr).Port)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, p := range []*ua.UA{browser, desk} {
		if err := p.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
	}
	offers := make(chan []byte, 2)
	desk.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		offers <- inv.Body
		return 200, pcmaSDP(deskRTP.LocalAddr().(*net.UDPAddr).Port)
	})
	dlg, res, err := browser.Call(ctx, "sip:"+deskNoPSTN+"@"+voiceDomain)
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	defer browser.Hangup(ctx, dlg)
	// The desk phone was offered plain RTP.
	offer := string(<-offers)
	if strings.Contains(offer, "UDP/TLS") || strings.Contains(offer, "fingerprint") || strings.Contains(offer, "ice-ufrag") || !strings.Contains(offer, "RTP/AVP") {
		t.Fatalf("the desk phone got WebRTC SDP:\n%s", offer)
	}
	// The browser got a WebRTC answer from an ICE-lite relay.
	ans, err := sdp.Parse(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	m := ans.Media[0]
	get := func(name string) string { v, _ := ans.Attr(m, name); return v }
	if m.Proto != "UDP/TLS/RTP/SAVPF" || get("setup") != "passive" || get("fingerprint") != media.WebRTCFingerprint() ||
		get("ice-ufrag") == "" || !strings.Contains(string(res.Body), "a=ice-lite") || !strings.Contains(string(res.Body), "a=rtcp-mux") ||
		!strings.Contains(string(res.Body), "typ host") {
		t.Fatalf("WebRTC answer:\n%s", res.Body)
	}
	relayAddr := sdpTarget(t, res.Body)
	// ICE: the browser's check is answered.
	if _, err := browserRTP.WriteToUDPAddrPort(stunBinding(get("ice-ufrag")+":brws", get("ice-pwd")), relayAddr); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = browserRTP.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := browserRTP.ReadFromUDPAddrPort(buf)
	if err != nil || n < 20 || binary.BigEndian.Uint16(buf) != 0x0101 {
		t.Fatalf("no ICE answer: %v %x", err, buf[:min(n, 40)])
	}
	// DTLS: the browser is the client (the relay answered passive).
	var mu sync.Mutex
	var dtlsIn = make(chan []byte, 64)
	rtpIn := make(chan []byte, 256)
	go func() {
		b := make([]byte, 2048)
		for {
			_ = browserRTP.SetReadDeadline(time.Now().Add(10 * time.Second))
			n, _, err := browserRTP.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			p := append([]byte(nil), b[:n]...)
			if p[0] >= 20 && p[0] <= 63 {
				dtlsIn <- p
			} else if p[0]>>6 == 2 {
				rtpIn <- p
			}
		}
	}()
	cli := dtls.New(dtls.Config{Cert: cert, Client: true, PeerFingerprint: get("fingerprint")}, func(p []byte) error {
		mu.Lock()
		defer mu.Unlock()
		_, err := browserRTP.WriteToUDPAddrPort(p, relayAddr)
		return err
	})
	go func() {
		for p := range dtlsIn {
			cli.Feed(p)
		}
	}()
	cli.Start()
	select {
	case <-cli.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("DTLS with the relay timed out")
	}
	keys, ok := cli.Keys()
	if !ok {
		t.Fatalf("DTLS with the relay: %v", cli.Err())
	}
	name, _, _ := dtls.ProfileSuite(keys.Profile)
	crypto := func(k, s []byte) string {
		return "1 " + name + " inline:" + base64.StdEncoding.EncodeToString(append(append([]byte(nil), k...), s...))
	}
	out, _ := media.NewSRTPSession(crypto(keys.LocalKey, keys.LocalSalt))
	in, _ := media.NewSRTPSession(crypto(keys.RemoteKey, keys.RemoteSalt))
	// Browser to desk phone: SRTP in, plain RTP out.
	deskSeen := make(chan []byte, 64)
	go func() {
		b := make([]byte, 2048)
		for {
			_ = deskRTP.SetReadDeadline(time.Now().Add(10 * time.Second))
			n, _, err := deskRTP.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			deskSeen <- append([]byte(nil), b[:n]...)
		}
	}()
	pkt := func(seq uint16, ssrc uint32, fill byte) []byte {
		p := make([]byte, 12+160)
		p[0], p[1] = 0x80, 8 // PCMA
		binary.BigEndian.PutUint16(p[2:], seq)
		binary.BigEndian.PutUint32(p[4:], uint32(seq)*160)
		binary.BigEndian.PutUint32(p[8:], ssrc)
		for i := 12; i < len(p); i++ {
			p[i] = fill
		}
		return p
	}
	deskTarget := sdpTarget(t, []byte(offer)) // the relay's side facing the desk phone
	for i := 0; i < 5; i++ {
		sp, err := out.ProtectRTP(nil, pkt(uint16(100+i), 0xB12345, 0x55))
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		_, _ = browserRTP.WriteToUDPAddrPort(sp, relayAddr)
		mu.Unlock()
		// The desk phone answers in plain RTP.
		_, _ = deskRTP.WriteToUDPAddrPort(pkt(uint16(200+i), 0xD35C, 0x66), deskTarget)
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case p := <-deskSeen:
		if len(p) != 172 || p[12] != 0x55 {
			t.Fatalf("the desk phone got %d bytes, payload %x", len(p), p[12])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no audio from the browser reached the desk phone")
	}
	select {
	case p := <-rtpIn:
		pt, err := in.UnprotectRTP(p)
		if err != nil || len(pt) != 172 || pt[12] != 0x66 {
			t.Fatalf("the browser got SRTP it cannot open: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no audio from the desk phone reached the browser")
	}
	// The console's view of a DTLS-SRTP call (this crashed the process
	// before: the listing read SDES keys a DTLS session does not have).
	var srtp string
	for _, si := range a.relay.Load().Sessions() {
		if si.SRTP != "" {
			srtp = si.SRTP
		}
	}
	if !strings.Contains(srtp, "DTLS-SRTP") {
		t.Fatalf("relay sessions show SRTP %q", srtp)
	}
}
