package app

import (
	"context"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

var (
	spiSRe   = regexp.MustCompile(`spi-s=(\d+)`)
	mediaRe  = regexp.MustCompile(`(?m)^m=audio (\d+) `)
	connIPRe = regexp.MustCompile(`(?m)^c=IN IP([46]) (\S+)`)
)

// TestDualStackPCSCF: one P-CSCF on an IPv4 and an IPv6 address, as
// the edge proxy's two Kamailio P-CSCFs were. Each handset gets IPsec on the
// address it registered to, with that address's protected ports and SPI
// range (the SPI is also the security association's request id, which
// the firewall matches), and media on the relay interface of its family
// with that interface's own ports.
func TestDualStackPCSCF(t *testing.T) {
	if _, err := ua.Listen("[::1]:0"); err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMSWith(t, hss, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "p6", Proto: "udp", Address: "[::1]:25060"})
		cfg.PCSCF.Listeners = []string{"p", "p6"}
		cfg.PCSCF.CoreListener = "p"
		cfg.PCSCF.IPsec = config.IPsec{Enabled: true, Addresses: []config.IPsecAddress{
			{Address: "127.0.0.1", PortC: 25100, PortS: 25101, SPIMin: 65536, SPIMax: 66535},
			{Address: "::1", PortC: 25200, PortS: 25201, SPIMin: 67616, SPIMax: 68615},
		}}
		cfg.PCSCF.Media = "builtin"
		cfg.Media.Builtin.Address = "127.0.0.1"
		cfg.Media.Builtin.PortMin, cfg.Media.Builtin.PortMax = 46000, 46999
		cfg.Media.Builtin.Interfaces = []config.MediaInterface{
			{Name: "access", Address: "127.0.0.1"},
			{Name: "core", Address: "127.0.0.1"},
			{Name: "access6", Address: "::1", PortMin: 47100, PortMax: 47199},
		}
	}, func(a *App) {
		a.IPsec.Disabled = true // never touch the host's kernel IPsec state
	})
	if a.P == nil {
		t.Fatal("no P-CSCF")
	}
	alice := newUE("001010000000001")
	alice.Cfg.SecAgree = true
	tr6, err := ua.Listen("[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr6.Close)
	bob, err := ua.New(tr6, ua.Config{IMSI: "001010000000002", Domain: testDomain, K: testK, OPc: testOPc,
		PCSCF: netip.MustParseAddrPort("[::1]:25060"), SecAgree: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register %s: %v", u.IMPU, err)
		}
	}
	check := func(who string, u *ua.UA, portS string, lo, hi int) {
		t.Helper()
		ss := u.SecurityServer
		m := spiSRe.FindStringSubmatch(ss)
		if !strings.Contains(ss, ";port-s="+portS) || m == nil {
			t.Fatalf("%s: Security-Server %q", who, ss)
		}
		if spi, _ := strconv.Atoi(m[1]); spi < lo || spi >= hi {
			t.Fatalf("%s: SPI %d outside %d-%d", who, spi, lo, hi)
		}
		if u.Cfg.PCSCF.Port() != mustPort(portS) {
			t.Fatalf("%s: the handset talks to %v, not the protected port", who, u.Cfg.PCSCF)
		}
	}
	check("IPv4 handset", alice, "25101", 65536, 66535)
	check("IPv6 handset", bob, "25201", 67616, 68615)

	// Alice (IPv4) calls Bob (IPv6): each sees the relay on its own family,
	// in its interface's port range.
	got := make(chan *sip.Message, 1)
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		select {
		case got <- inv:
		default:
		}
		return 200, []byte("v=0\r\no=- 1 1 IN IP6 ::1\r\ns=-\r\nc=IN IP6 ::1\r\nt=0 0\r\nm=audio 41300 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n")
	})
	dlg, res, err := alice.Call(ctx, "tel:+447700900102")
	if err != nil {
		t.Fatalf("IPv4 to IPv6 call: %v %+v", err, res)
	}
	var inv *sip.Message
	select {
	case inv = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("the IPv6 handset did not ring")
	}
	media := func(who string, body []byte, fam, addr string, lo, hi int) {
		t.Helper()
		c, m := connIPRe.FindSubmatch(body), mediaRe.FindSubmatch(body)
		if c == nil || m == nil || string(c[1]) != fam || string(c[2]) != addr {
			t.Fatalf("%s: SDP from the relay:\n%s", who, body)
		}
		if p, _ := strconv.Atoi(string(m[1])); p < lo || p > hi {
			t.Fatalf("%s: relay port %d outside %d-%d", who, p, lo, hi)
		}
	}
	media("offer to the IPv6 handset", inv.Body, "6", "::1", 47100, 47199)
	media("answer to the IPv4 handset", res.Body, "4", "127.0.0.1", 46000, 46999)
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
}

func mustPort(s string) uint16 {
	n, _ := strconv.Atoi(s)
	return uint16(n)
}
