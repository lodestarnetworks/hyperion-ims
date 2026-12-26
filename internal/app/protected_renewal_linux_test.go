package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"lodestarnetworks.co.uk/hyperion-ims/internal/aka"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

func gmRead(r *bufio.Reader) (*sip.Message, error) {
	var wire bytes.Buffer
	size := 0
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if line == "\r\n" && wire.Len() == 0 {
			continue
		}
		wire.WriteString(line)
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(k, "Content-Length") {
			size, err = strconv.Atoi(strings.TrimSpace(v))
			if err != nil || size > 65535 || size < 0 {
				return nil, fmt.Errorf("invalid message size")
			}
		}
		if line == "\r\n" {
			break
		}
		if wire.Len() > 65535 {
			return nil, fmt.Errorf("oversized SIP test frame")
		}
	}
	if _, err := io.CopyN(&wire, r, int64(size)); err != nil {
		return nil, err
	}
	return sip.Parse(wire.Bytes())
}

func TestGmTCPAuthenticatedRenewalOverESP(t *testing.T) {
	const accessIP = "192.0.2.1"
	const mobileIP = "192.0.2.2"
	const impi = "001010000000001@" + testDomain
	const contact = "sip:001010000000001@" + mobileIP + ":25103;transport=tcp"
	nsName := os.Getenv("HYPERION_TEST_GM_NETNS")
	if nsName == "" {
		t.Skip("requires dedicated UE and P-CSCF network namespaces")
	}
	ueNS, err := netns.GetFromName(nsName)
	if err != nil {
		t.Fatal(err)
	}
	defer ueNS.Close()
	inUE := func(fn func() error) {
		t.Helper()
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		orig, err := netns.Get()
		if err != nil {
			t.Fatal(err)
		}
		defer orig.Close()
		if err = netns.Set(ueNS); err != nil {
			t.Fatal(err)
		}
		err = fn()
		if restoreErr := netns.Set(orig); restoreErr != nil {
			panic(restoreErr)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	var ueSec *ipsec.Manager
	var listener *net.TCPListener
	inUE(func() error {
		var e error
		ueSec, e = ipsec.NewManager(16000, 17000)
		if e != nil {
			return e
		}
		listener, e = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(mobileIP), Port: 25103})
		return e
	})
	defer listener.Close()
	dial := func(from, to int) *net.TCPConn {
		t.Helper()
		var conn *net.TCPConn
		inUE(func() error {
			var e error
			conn, e = net.DialTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(mobileIP), Port: from}, &net.TCPAddr{IP: net.ParseIP(accessIP), Port: to})
			return e
		})
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	mock := &fakeHSS{}
	mock.start(t)
	app, _ := startIMSWith(t, mock, func(c *config.Config) {
		c.PCSCF.Subscribe = false
		c.PCSCF.CoreListener = "p"
		c.Listeners = append(c.Listeners, config.Listener{Name: "access", Proto: "tcp", Address: accessIP + ":25060"})
		c.PCSCF.Listeners = append(c.PCSCF.Listeners, "access")
		c.PCSCF.IPsec = config.IPsec{Enabled: true, Addresses: []config.IPsecAddress{{Address: accessIP, PortC: 25100, PortS: 25101, PortCAlt: 25102, SPIMin: 18000, SPIMax: 19000}}}
	}, nil)
	k, _ := hex.DecodeString(testK)
	op, _ := hex.DecodeString(testOPc)
	m, err := aka.NewMilenage(k, op, true)
	if err != nil {
		t.Fatal(err)
	}
	sim := &aka.UE{M: m}
	callID := sip.NewCallID("refresh.test")
	n := 0
	exchange := func(c *net.TCPConn, offer, verify, authorization string) *sip.Message {
		t.Helper()
		n++
		msg := &sip.Message{Method: "REGISTER", RequestURI: "sip:" + testDomain}
		msg.Add(sip.HdrVia, "SIP/2.0/TCP "+c.LocalAddr().String()+";branch="+sip.NewBranch())
		msg.Add(sip.HdrFrom, "<sip:"+impi+">;tag=gmtest")
		msg.Add(sip.HdrTo, "<sip:"+impi+">")
		msg.Add(sip.HdrCallID, callID)
		msg.Add(sip.HdrCSeq, fmt.Sprintf("%d REGISTER", n))
		msg.Add(sip.HdrMaxForwards, "70")
		msg.Add(sip.HdrContact, "<"+contact+">;expires=3600")
		msg.Add(sip.HdrSupported, "path")
		msg.Add(sip.HdrRequire, "sec-agree")
		msg.Add(sip.HdrSecurityClient, offer)
		if verify != "" {
			msg.Add(sip.HdrSecurityVerify, verify)
		}
		msg.Add(sip.HdrAuthorization, authorization)
		if err := c.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(msg.Bytes()); err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(c)
		for {
			reply, err := gmRead(r)
			if err != nil {
				t.Fatal(err)
			}
			if reply.StatusCode >= 200 {
				return reply
			}
		}
	}
	// A fixed P-CSCF source port may send successive requests down the same
	// TCP connection. Record the peer port actually observed by this UE.
	type arrival struct {
		callID string
		port   int
	}
	arrivals := make(chan arrival, 8)
	go func() {
		for {
			conn, e := listener.AcceptTCP()
			if e != nil {
				return
			}
			go func() {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				for {
					conn.SetDeadline(time.Now().Add(6 * time.Second))
					msg, e := gmRead(reader)
					if e != nil {
						return
					}
					res := sip.NewResponse(msg, 200, "OK", "gm-test")
					if _, e = conn.Write(res.Bytes()); e != nil {
						return
					}
					arrivals <- arrival{msg.CallID(), conn.RemoteAddr().(*net.TCPAddr).Port}
				}
			}()
		}
	}()
	delivery := func(want int) {
		t.Helper()
		// The S-CSCF's side: a core address (the P-CSCF takes terminating
		// requests from the core alone).
		tr, e := ua.Listen("127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		defer tr.Close()
		q := &sip.Message{Method: "OPTIONS", RequestURI: contact}
		q.Add(sip.HdrMaxForwards, "70")
		q.Add(sip.HdrFrom, "<sip:s@"+testDomain+">;tag=gm-test")
		q.Add(sip.HdrTo, "<sip:"+impi+">")
		q.Add(sip.HdrRoute, "<sip:term@127.0.0.1:25060;lr>")
		q.Add(sip.HdrCSeq, "1 OPTIONS")
		q.Add(sip.HdrCallID, sip.NewCallID("gmdelivery"))
		ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		reply, e := tr.Do(ctx, q, netip.MustParseAddrPort("127.0.0.1:25060"), nil)
		if e != nil {
			t.Fatal(e)
		}
		arrived := <-arrivals
		if port := arrived.port; reply.StatusCode != 200 || port != want || arrived.callID != q.CallID() {
			t.Fatalf("downlink SIP %d, protected P client port %d want %d", reply.StatusCode, port, want)
		}
	}
	blank := `Digest username="` + impi + `", realm="` + testDomain + `", nonce="", uri="sip:` + testDomain + `", response=""`
	flow := dial(25108, 25060)
	previousServer := ""
	previousPort := 0
	nextMessage := func(c *net.TCPConn) {
		t.Helper()
		msg := &sip.Message{Method: "OPTIONS", RequestURI: "sip:" + accessIP + ":25101"}
		msg.Add(sip.HdrVia, "SIP/2.0/TCP "+c.LocalAddr().String()+";branch="+sip.NewBranch())
		msg.Add(sip.HdrMaxForwards, "70")
		msg.Add(sip.HdrFrom, "<sip:"+impi+">;tag=gm-test")
		msg.Add(sip.HdrTo, "<sip:"+accessIP+":25101>")
		msg.Add(sip.HdrCallID, sip.NewCallID("gm-use-new"))
		msg.Add(sip.HdrCSeq, "1 OPTIONS")
		if _, e := c.Write(msg.Bytes()); e != nil {
			t.Fatal(e)
		}
		reply, e := gmRead(bufio.NewReader(c))
		if e != nil {
			t.Fatal(e)
		}
		if reply.StatusCode != 200 || reply.CallID() != msg.CallID() {
			t.Fatalf("protected OPTIONS: %d", reply.StatusCode)
		}
	}
	for i, port := range []int{25104, 25105} {
		offer := ipsec.Mechanism{Alg: "hmac-sha-1-96", EAlg: "aes-cbc", SPIC: uint32(16020 + 2*i), SPIS: uint32(16021 + 2*i), PortC: port, PortS: 25103}
		chal := exchange(flow, offer.String(), previousServer, blank)
		if chal.StatusCode != 401 {
			t.Fatalf("round %d expected 401, got %d", i, chal.StatusCode)
		}
		server := chal.Get(sip.HdrSecurityServer)
		picks := ipsec.ParseMechanisms([]string{server})
		if len(picks) != 1 {
			t.Fatalf("round %d has no negotiated Security-Server", i)
		}
		pick := picks[0]
		if pick.PortS != 25101 || pick.PortC != 25100+2*i {
			t.Fatalf("round %d wrong negotiated P-CSCF ports: %d/%d", i, pick.PortC, pick.PortS)
		}
		auth, e := sip.ParseAuth(chal.Get(sip.HdrWWWAuthenticate))
		if e != nil {
			t.Fatal(e)
		}
		if auth.Get("ck") != "" || auth.Get("ik") != "" {
			t.Fatal("challenge retained authentication keys")
		}
		rand, autn, e := aka.SplitNonce(auth.Get("nonce"))
		if e != nil {
			t.Fatal(e)
		}
		res, ck, ik, _, e := sim.Answer(rand, autn)
		if e != nil {
			t.Fatal(e)
		}
		sa := &ipsec.SA{UE: netip.MustParseAddr(accessIP), PCSCF: netip.MustParseAddr(mobileIP), PortUC: pick.PortC, PortUS: pick.PortS, PortPC: port, PortPS: 25103, SPIUC: pick.SPIC, SPIUS: pick.SPIS, SPIPC: offer.SPIC, SPIPS: offer.SPIS, Alg: pick.Alg, EAlg: pick.EAlg, IK: ik, CK: ck}
		if e = ueSec.Install(sa); e != nil || !sa.Kernel {
			t.Fatalf("UE kernel SA installation failed: %v", e)
		}
		alg := auth.Get("algorithm")
		h := sip.DigestHash(alg)
		uri := "sip:" + testDomain
		nonce := auth.Get("nonce")
		cnonce := sip.NewTag()
		pwd := aka.Password(alg, res, ik, ck)
		ha := sip.DigestHA1(h, impi, auth.Get("realm"), pwd)
		response := sip.DigestResponse(h, ha, "REGISTER", uri, nonce, "00000001", cnonce, "auth", nil)
		answer := sip.Auth{Scheme: "Digest"}
		for k, v := range map[string]string{"username": impi, "realm": auth.Get("realm"), "nonce": nonce, "uri": uri, "response": response, "cnonce": cnonce} {
			answer.Set(k, v, true)
		}
		answer.Set("algorithm", alg, false)
		answer.Set("qop", "auth", false)
		answer.Set("nc", "00000001", false)
		flow = dial(port, pick.PortS)
		ok := exchange(flow, offer.String(), server, answer.String())
		if ok.StatusCode != 200 {
			t.Fatalf("round %d REGISTER returned %d", i, ok.StatusCode)
		}
		previousServer = server
		if i > 0 {
			rows := app.P.UEs(impi)
			if len(rows) != 1 || rows[0].NextSA == nil || rows[0].SA.PortPC != previousPort || rows[0].NextSA.PortPC != pick.PortC {
				t.Fatal("new agreement did not retain the prior outbound flow after the 200")
			}
			delivery(previousPort)
			nextMessage(flow)
		}
		delivery(pick.PortC)
		previousPort = pick.PortC
		st, e := netlink.XfrmStateList(netlink.FAMILY_V4)
		if e != nil {
			t.Fatal(e)
		}
		spis := map[int]bool{int(pick.SPIC): false, int(pick.SPIS): false, int(offer.SPIC): false, int(offer.SPIS): false}
		for _, s := range st {
			if _, match := spis[s.Spi]; match && s.Statistics.Packets > 0 {
				spis[s.Spi] = true
			}
		}
		for _, used := range spis {
			if !used {
				t.Fatalf("round %d did not pass ESP packets on all four new SAs", i)
			}
		}
		rows := app.P.UEs(impi)
		if len(rows) != 1 || rows[0].SA == nil || rows[0].SA.SPIPS != pick.SPIS {
			t.Fatal("current registration did not adopt new association")
		}
		if i > 0 && (rows[0].NextSA != nil || rows[0].RetiringSA == nil || time.Until(rows[0].RetireAt) < 125*time.Second) {
			t.Fatal("did not preserve the previous association for 64*T1 after take-up")
		}
		t.Logf("round %d: AKA challenge, protected 200, terminating request and reply; packet counters advanced on all four encrypted SAs", i+1)
	}
}
