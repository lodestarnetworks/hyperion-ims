package smsc

import (
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sms"
)

// data is an 8-bit SMS-SUBMIT with user data ud (its header first when
// udhi).
func data(mr byte, pid, dcs byte, udhi bool, ud []byte) *sms.Submit {
	return &sms.Submit{MR: mr, DA: sms.Number("+447700900123"), PID: pid, DCS: dcs, UDHI: udhi, UDL: len(ud), UD: ud}
}

// specials are messages only the network may send a handset: a SIM OTA
// command, a silent SMS, a WAP push (OMA client provisioning), message
// waiting indications, each with the TP-Failure-Cause it is refused with.
var specials = []struct {
	name string
	sub  *sms.Submit
	fcs  byte
}{
	{"SIM data download (OTA)", data(1, 0x7F, 0xF6, true, []byte{0x02, 0x70, 0x00, 0x00, 0x10, 0x0D, 0, 0, 0, 0, 0, 0, 0xAA, 0xBB}), 0x8F},
	{"ME data download", data(2, 0x7D, 0x04, false, []byte{1, 2, 3}), 0x8F},
	{"silent (Type 0)", func() *sms.Submit { s := text(3, sms.Number("+447700900123"), "ping"); s.PID = 0x40; return s }(), 0x81},
	{"WAP push", data(4, 0, 0x04, true, []byte{0x06, 0x05, 0x04, 0x0B, 0x84, 0x23, 0xF0, 0x01, 0x06, 0x03, 0xC4, 0xAF}), 0xB0},
	{"WAP push (secure port)", data(5, 0, 0x04, true, []byte{0x06, 0x05, 0x04, 0x0B, 0x85, 0x23, 0xF0, 0x01, 0x06}), 0xB0},
	{"SIM toolkit header without the PID", data(6, 0, 0x04, true, []byte{0x02, 0x71, 0x00, 0x01, 0x02}), 0xB0},
	{"voicemail indication (header)", data(7, 0, 0x04, true, []byte{0x04, 0x01, 0x02, 0x80, 0x05, 0x41}), 0xB0},
	{"voicemail indication (coding)", func() *sms.Submit { s := text(8, sms.Number("+447700900123"), "vm"); s.DCS = 0xC8; return s }(), 0x90},
}

// TestSubmitSpecialRefused: subscribers may not send what only the
// network sends a handset. Each is answered with an RP-ERROR (RP-Cause 21)
// carrying an SMS-SUBMIT-REPORT and its TP-Failure-Cause, before any route
// that decodes the message sees it; it was delivered as if from the
// network's service centre (MSG-01). A raw route for other senders makes
// no difference (TestSubmitSpecialRawRoute for its own).
func TestSubmitSpecialRefused(t *testing.T) {
	ts := newTestServer(t, func(cfg *config.Config) {
		cfg.SMS.Routes = []config.SMSRoute{
			{Name: "raw", From: "^447700900002$", Action: "webhook", Raw: true, URL: "http://127.0.0.1:1/raw"},
			{Name: "deliver", Action: "deliver"},
		}
	})
	for i, tc := range specials {
		ref := byte(10 + i)
		sender := testSender
		ts.submitFrom(sender, ref, tc.sub)
		rp := ts.answer(sender, ref)
		if rp == nil || rp.Type != sms.RPErrorNet || rp.Cause != sms.CauseTransferRejected {
			t.Fatalf("%s: answered %+v", tc.name, rp)
		}
		if r := rp.UserData; len(r) < 3 || r[0] != 0x01 || r[1] != tc.fcs {
			t.Fatalf("%s: SMS-SUBMIT-REPORT % x, want TP-FCS %#x", tc.name, r, tc.fcs)
		}
	}
	if q := ts.queued(); len(q) != 0 {
		t.Fatalf("%d queued", len(q))
	}
	if n := ts.counted("mo/special_refused"); n != uint64(len(specials)) {
		t.Fatalf("%d counted", n)
	}
}

// TestSubmitSpecialRawRoute: a raw route hands the relay message as it
// came to the operator's own service, which judges what it carries. A
// SIM's proof of receipt (a response packet, TS 31.115: TP-PID (U)SIM data
// download, header element 0x71) from a handset the route serves reaches
// it, and the handset is acknowledged; it was refused before any route
// (SMS-1). The same message from a subscriber no raw route takes is still
// refused.
func TestSubmitSpecialRawRoute(t *testing.T) {
	posts := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		posts <- string(b)
	}))
	defer srv.Close()
	const device = "447700900002"
	ts := newTestServer(t, func(cfg *config.Config) {
		cfg.SMS.Routes = []config.SMSRoute{
			{Name: "ota", From: "^" + device + "$", Raw: true, Action: "webhook", URL: srv.URL + "/ota", Fields: []string{"from", "rpdu_hex"}},
			{Name: "deliver", Action: "deliver"},
		}
	})
	por := data(1, 0x7F, 0xF6, true, []byte{0x02, 0x71, 0x00, 0x00, 0x0A, 0x0A, 0xB0, 0x00, 0x10, 0, 0, 0, 0, 0x01, 0x00, 0x00})
	ts.submitFrom(device, 1, por)
	select {
	case body := <-posts:
		if !strings.HasPrefix(body, "from="+device+"&rpdu_hex=") || !strings.Contains(body, hex.EncodeToString(por.Bytes())) {
			t.Fatalf("the raw route's service got %q", body)
		}
	default:
		t.Fatal("the raw route's service did not get the proof of receipt")
	}
	ts.ackedFrom(device, 1)

	ts.submit(2, por)
	ts.refused(2, sms.CauseTransferRejected)
	if n := ts.counted("mo/special_refused"); n != 1 {
		t.Fatalf("%d refused", n)
	}
	if q := ts.queued(); len(q) != 0 {
		t.Fatalf("%d queued", len(q))
	}
}

// TestSubmitOrdinaryData: a long text (concatenation), and data for an
// application port other than WAP push, go as before.
func TestSubmitOrdinaryData(t *testing.T) {
	ts := newTestServer(t, nil)
	parts, err := sms.Split(strings.Repeat("abcdefghij", 20), 7, 3)
	if err != nil || len(parts) != 2 {
		t.Fatalf("%d parts, %v", len(parts), err)
	}
	for i, p := range parts {
		ts.submit(byte(1+i), &sms.Submit{MR: byte(1 + i), DA: sms.Number("+447700900123"), DCS: p.DCS, UDHI: p.UDHI, UDL: p.UDL, UD: p.UD})
		ts.acked(byte(1 + i))
	}
	ts.submit(3, data(3, 0, 0x04, true, []byte{0x06, 0x05, 0x04, 0x15, 0x7B, 0x00, 0x00, 0x01, 0x02}))
	ts.acked(3)
	if q := ts.queued(); len(q) != 3 {
		t.Fatalf("%d queued", len(q))
	}
}

// TestSubmitSpecialAllowed: sms.special_from names the operator's own
// senders (an OTA or provisioning platform) that may send them.
func TestSubmitSpecialAllowed(t *testing.T) {
	ts := newTestServer(t, func(cfg *config.Config) { cfg.SMS.SpecialFrom = "^" + testSender + "$" })
	for i, tc := range specials {
		ts.submit(byte(i), tc.sub)
		ts.acked(byte(i))
	}
	if q := ts.queued(); len(q) != len(specials) {
		t.Fatalf("%d queued", len(q))
	}
	ts.submitFrom("447700900002", 40, specials[0].sub)
	if rp := ts.answer("447700900002", 40); rp == nil || rp.Type != sms.RPErrorNet {
		t.Fatalf("another sender: %+v", rp)
	}
}

// TestSubmitMalformedHeaderRefused: a header that does not parse, such as
// a SIM toolkit element followed by one cut short, is refused as the
// special messages are (RP-Cause 21, TP-FCS 0xB0) by the routes that
// refuse them: what its elements ask of a handset is hidden, and a handset
// may act on those it can read. Its elements were checked only once the
// header parsed (SMS-6). A raw route takes it as it takes the special
// messages, for its service to judge.
func TestSubmitMalformedHeaderRefused(t *testing.T) {
	var posts atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { posts.Add(1) }))
	defer srv.Close()
	const device = "447700900002"
	ts := newTestServer(t, func(cfg *config.Config) {
		cfg.SMS.Routes = []config.SMSRoute{
			{Name: "ota", From: "^" + device + "$", Action: "webhook", Raw: true, URL: srv.URL, Fields: []string{"rpdu_hex"}},
			{Name: "service", Action: "webhook", URL: srv.URL},
		}
	})
	bad := data(1, 0, 0x04, true, []byte{0x04, 0x70, 0x00, 0x05, 0x02, 0x00})
	ts.submit(1, bad)
	rp := ts.answer(testSender, 1)
	if rp == nil || rp.Type != sms.RPErrorNet || rp.Cause != sms.CauseTransferRejected {
		t.Fatalf("answered %+v", rp)
	}
	if r := rp.UserData; len(r) < 3 || r[0] != 0x01 || r[1] != sms.FCSTPDUNotSupported {
		t.Fatalf("report % x", rp.UserData)
	}
	if n := posts.Load(); n != 0 || ts.counted("mo/special_refused") != 1 {
		t.Fatalf("%d posted, counts %v", n, ts.st.counts)
	}
	ts.submitFrom(device, 2, bad)
	ts.ackedFrom(device, 2)
	if n := posts.Load(); n != 1 {
		t.Fatalf("the raw route's service got %d posts", n)
	}
}
