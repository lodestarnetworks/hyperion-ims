package app

import (
	"context"
	"encoding/xml"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// Exercise the negotiated SIP ports on loopback, with no kernel IPsec changes.
// The phone re-registers and uses a telephone Contact only for the USSI dialog.
func TestProtectedUSSI(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, _ := startIMSWith(t, hss, func(cfg *config.Config) {
		cfg.PCSCF.IPsec = config.IPsec{Enabled: true, Addresses: []config.IPsecAddress{
			{Address: "127.0.0.1", PortC: 25100, PortS: 25101, SPIMin: 65536, SPIMax: 66535},
		}}
		cfg.PCSCF.Media, cfg.PCSCF.Transcode = "builtin", true
		cfg.PCSCF.Rx.Enabled = true
		cfg.PCSCF.Rx.SignallingAAR = false
		cfg.Media.Builtin.Address = "127.0.0.1"
		cfg.Media.Builtin.PortMin, cfg.Media.Builtin.PortMax = 33000, 33999
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "t", Proto: "udp", Address: "127.0.0.1:27060"})
		cfg.TAS.Enabled = true
		cfg.TAS.Listeners = []string{"t"}
		cfg.TAS.Media = config.TASMedia{Address: "127.0.0.1", PortMin: 46000, PortMax: 46999, Codecs: []string{"PCMA"}}
		cfg.TAS.USSD = []config.USSDCode{{Code: "*100#", App: "my-number"}}
	}, func(a *App) { a.IPsec.Disabled = true })
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	register := func() *ua.UA {
		t.Helper()
		tr, err := ua.Listen("127.0.0.2:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		u, err := ua.New(tr, ua.Config{IMSI: "001010000000001", Domain: testDomain, K: testK, OPc: testOPc,
			SecAgree: true, PCSCF: netip.MustParseAddrPort("127.0.0.1:25060")})
		if err != nil {
			t.Fatal(err)
		}
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
		return u
	}
	stale, phone := register(), register()
	if n, secured := a.P.Count(); n != 2 || secured != 2 || phone.Cfg.PCSCF.Port() != 25101 {
		t.Fatalf("unexpected registrations %d/%d or P-CSCF port %v", n, secured, phone.Cfg.PCSCF)
	}
	phone.Contact = "sip:+" + alicePhone + "@" + phone.T.Local().String()
	byes := make(chan *sip.Message, 2)
	// The simulator dispatches the REGISTER user itself, so handle the
	// alternative telephone Contact at the transport.
	for _, u := range []*ua.UA{stale, phone} {
		u.T.SetHandler(func(m *sip.Message) {
			if m.Method != sip.MethodBye {
				u.T.Respond(m, 405, "Method Not Allowed", "")
				return
			}
			u.T.Respond(m, 200, "OK", "")
			select {
			case byes <- m:
			default:
			}
		})
	}

	// TS 24.390 §4.5.4.1. The media line is present, but requests no bearer.
	const mimeType = "application/vnd.3gpp.ussd+xml"
	const accept = mimeType + ", application/sdp, multipart/mixed"
	const body = "--ussi\r\nContent-Type: application/sdp\r\n\r\n" +
		"v=0\r\no=- 1 1 IN IP4 127.0.0.2\r\ns=-\r\nc=IN IP4 127.0.0.2\r\nt=0 0\r\n" +
		"m=audio 0 RTP/AVP 97\r\na=rtpmap:97 AMR/8000\r\n" +
		"\r\n--ussi\r\nContent-Type: " + mimeType + "\r\nContent-Disposition: render;handling=optional\r\n\r\n" +
		"<ussd-data><language>en</language><ussd-string>*100#</ussd-string></ussd-data>\r\n--ussi--\r\n"
	uri := "sip:*100%23;phone-context=" + testDomain + "@" + testDomain + ";user=dialstring"
	dialog, res, err := phone.InviteBody(ctx, uri, "multipart/mixed; boundary=ussi", []byte(body),
		sip.Header{Name: sip.HdrRecvInfo, Value: "g.3gpp.ussd"}, sip.Header{Name: sip.HdrAccept, Value: accept})
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 200 || !res.HasOption(sip.HdrRecvInfo, "g.3gpp.ussd") ||
		!strings.Contains(string(res.SDP()), "m=audio 0 RTP/AVP 97") {
		t.Errorf("unexpected USSI response %d, Recv-Info %q, SDP %q", res.StatusCode, res.Get(sip.HdrRecvInfo), res.SDP())
	}
	for _, typ := range strings.Split(accept, ", ") {
		if !res.HasOption(sip.HdrAccept, typ) {
			t.Errorf("USSI response missing %s in Accept %q", typ, res.Get(sip.HdrAccept))
		}
	}
	select {
	case bye := <-byes:
		if bye.Recv.Local != phone.T.Local() || bye.RequestURI != phone.Contact {
			t.Fatal("USSI BYE delivered to the old registration")
		}
		if bye.Recv.Src.Port() != 25100 || bye.CallID() != dialog.CallID || bye.FromTag() != dialog.RemoteTag || bye.ToTag() != dialog.LocalTag {
			t.Fatal("USSI BYE did not use the protected port and original dialog")
		}
		var data struct {
			XMLName  xml.Name `xml:"ussd-data"`
			Language string   `xml:"language"`
			Text     string   `xml:"ussd-string"`
		}
		if bye.ContentType() != mimeType || xml.Unmarshal(bye.Body, &data) != nil || data.Language != "en" || data.Text != "Your number is +"+alicePhone+"." {
			t.Fatalf("unexpected USSI BYE type %q body %q", bye.ContentType(), bye.Body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no USSI result on the handset")
	}
	// The P-CSCF records a pending Rx request synchronously, even if the
	// mock network has no PCRF and the dialog ends before a reply arrives.
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		for _, c := range a.Calls.Recent(10, "") {
			if c.CallID == dialog.CallID && c.Function == "pcscf" {
				if c.Media != "" || c.RxInitial != "" || c.Rx || c.Charged || c.Trunk != "" {
					t.Fatalf("USSI treated as a voice call, media=%q Rx=%q charged=%t trunk=%q", c.Media, c.RxInitial, c.Charged, c.Trunk)
				}
				return
			}
		}
	}
	t.Fatal("the USSI P-CSCF leg did not close")
}
