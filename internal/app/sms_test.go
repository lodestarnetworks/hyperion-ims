package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sms"
	"lodestarnetworks.co.uk/hyperion-ims/internal/smsc"
	"lodestarnetworks.co.uk/hyperion-ims/internal/trace"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// scNumber is the service centre address handsets send their SMS to.
const scNumber = "+447700900000"

// smsPhone is a handset that takes SMS over IP: it registers with
// +g.3gpp.smsip and sees each relay message the network sends it.
type smsPhone struct {
	t   *testing.T
	u   *ua.UA
	got chan smsIn
}

type smsIn struct {
	rp *sms.RP
	m  *sip.Message
}

// startSMS runs the IMS with the SMS server (attached to every subscriber
// unless tweaked), returning a factory of handsets.
func startSMS(t *testing.T, tweak func(cfg *config.Config)) (*App, func(imsi string, smsip, register bool) *smsPhone) {
	t.Helper()
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "m", Proto: "udp", Address: "127.0.0.1:28070"})
		cfg.SMS.Enabled = true
		cfg.SMS.Listeners = []string{"m"}
		cfg.Trace.Enabled = true
		if tweak != nil {
			tweak(cfg)
		}
	})
	if a.SMS == nil {
		t.Fatal("the SMS server did not start")
	}
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		// The SIP ladder (first lines only) to see where a message went.
		es := a.Trace.Recent(trace.Filter{Limit: 400})
		for i := len(es) - 1; i >= 0; i-- {
			e := es[i]
			dir := "<-"
			if e.Out {
				dir = "->"
			}
			t.Logf("%s %s %s %s", e.Local, dir, e.Remote, e.Summary)
		}
	})
	return a, func(imsi string, smsip, register bool) *smsPhone {
		u := newUE(imsi)
		if smsip {
			u.Cfg.ContactParams = ";+g.3gpp.smsip"
		}
		p := &smsPhone{t: t, u: u, got: make(chan smsIn, 64)}
		u.SetOnMessage(func(m *sip.Message) int {
			if strings.EqualFold(m.Get(sip.HdrContentType), smsc.Type) {
				if rp, err := sms.ParseRP(m.Body); err == nil {
					p.got <- smsIn{rp, m}
				}
			}
			return 200
		})
		if register {
			p.register()
		}
		return p
	}
}

func (p *smsPhone) register() {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := p.u.Register(ctx, 600); err != nil {
		p.t.Fatalf("register %s: %v", p.u.IMPU, err)
	}
}

// send gives a relay message to the service centre, which takes the
// MESSAGE at once (202).
func (p *smsPhone) send(body []byte) {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := p.u.SendBody(ctx, sip.MethodMessage, "tel:"+scNumber, smsc.Type, body)
	if err != nil || res.StatusCode != 202 {
		p.t.Fatalf("MESSAGE to the service centre: %v %+v", err, res)
	}
}

func (p *smsPhone) submit(ref, mr byte, to, text string, srr bool) {
	p.t.Helper()
	parts, err := sms.Split(text, 1, 1)
	if err != nil {
		p.t.Fatal(err)
	}
	p.submitPart(ref, mr, to, parts[0], srr)
}

func (p *smsPhone) submitPart(ref, mr byte, to string, part sms.Part, srr bool) {
	p.t.Helper()
	sub := &sms.Submit{MR: mr, DA: sms.Number(to), DCS: part.DCS, UDHI: part.UDHI, UDL: part.UDL, UD: part.UD, StatusReport: srr,
		VPF: sms.VPFRelative, VP: []byte{167}}
	sc := sms.Number(scNumber)
	p.send((&sms.RP{Type: sms.RPDataMS, Ref: ref, DA: &sc, UserData: sub.Bytes()}).Bytes())
}

func (p *smsPhone) next(what string) smsIn {
	p.t.Helper()
	select {
	case in := <-p.got:
		return in
	case <-time.After(10 * time.Second):
		p.t.Fatalf("%s: nothing arrived", what)
	}
	return smsIn{}
}

func (p *smsPhone) quiet(what string, d time.Duration) {
	p.t.Helper()
	select {
	case in := <-p.got:
		p.t.Fatalf("%s: unexpected relay message (type %d)", what, in.rp.Type)
	case <-time.After(d):
	}
}

// ack acknowledges a message delivered to the handset.
func (p *smsPhone) ack(ref byte) { p.send((&sms.RP{Type: sms.RPAckMS, Ref: ref}).Bytes()) }

func deliverOf(t *testing.T, in smsIn) (*sms.Deliver, sms.UserData) {
	t.Helper()
	if in.rp.Type != sms.RPDataNet {
		t.Fatalf("expected an RP-DATA, got type %d", in.rp.Type)
	}
	d, err := sms.ParseDeliver(in.rp.UserData)
	if err != nil {
		t.Fatal(err)
	}
	ud, err := d.UserData()
	if err != nil {
		t.Fatal(err)
	}
	return d, ud
}

// TestSMSOverIP: handsets text each other through the SMS server (every
// subscriber attached, no HSS change): acknowledgements, status reports,
// concatenated UCS-2, a handset that is away and one whose memory is full.
func TestSMSOverIP(t *testing.T) {
	a, phone := startSMS(t, nil)
	alice := phone("001010000000001", true, true)
	bob := phone("001010000000002", true, true)

	text := "Tea at 5? £2 [ok] €"
	alice.submit(7, 42, "+"+bobPhone, text, true)
	in := alice.next("Alice's RP-ACK")
	if in.rp.Type != sms.RPAckNet || in.rp.Ref != 7 || len(in.rp.UserData) != 9 || in.rp.UserData[0] != 0x01 {
		t.Fatalf("RP-ACK %+v", in.rp)
	}
	if in.m.Get(sip.HdrServer) != "Hyperion SMSC" || in.m.Get(sip.HdrAcceptContact) != "*;+g.3gpp.smsip;require;explicit" {
		t.Fatalf("headers of the acknowledgement:\n%s", in.m.Bytes())
	}
	in = bob.next("Bob's message")
	d, ud := deliverOf(t, in)
	if d.OA.String() != "+"+alicePhone || ud.Text != text || !d.StatusReport || d.DCS != 0 {
		t.Fatalf("delivered %+v %q", d, ud.Text)
	}
	bob.ack(in.rp.Ref)
	in = alice.next("status report")
	sr, err := sms.ParseStatusReport(in.rp.UserData)
	if err != nil || sr.MR != 42 || sr.Status != sms.StatusDelivered || sr.RA.String() != "+"+bobPhone {
		t.Fatalf("status report %+v %v", sr, err)
	}
	alice.ack(in.rp.Ref)

	// A long message in UCS-2, as two parts: each part is delivered once
	// the one before it is acknowledged.
	long := strings.Repeat("Привет 😀 ", 10)
	parts, err := sms.Split(long, 99, 5)
	if err != nil || len(parts) != 2 {
		t.Fatalf("parts %d %v", len(parts), err)
	}
	for i, p := range parts {
		alice.submitPart(byte(10+i), byte(50+i), "+"+bobPhone, p, false)
		if in := alice.next("RP-ACK for a part"); in.rp.Type != sms.RPAckNet || in.rp.Ref != byte(10+i) {
			t.Fatalf("RP-ACK for part %d: %+v", i, in.rp)
		}
	}
	var joined strings.Builder
	for i := 0; i < 2; i++ {
		in := bob.next("a part")
		d, ud := deliverOf(t, in)
		c, ok := ud.Header.Concat()
		if !ok || c.Ref != 99 || c.Seq != i+1 || c.Parts != 2 || d.DCS != 8 {
			t.Fatalf("part %d: %+v %+v", i, c, d)
		}
		joined.WriteString(ud.Text)
		bob.ack(in.rp.Ref)
	}
	if joined.String() != long {
		t.Fatalf("reassembled %q", joined.String())
	}

	// Carol is away: her message waits, and goes when she registers (the
	// S-CSCF tells the server at once, not after the next retry).
	carol := phone("001010000000003", true, false)
	alice.submit(20, 60, "+"+carolPhone, "See you", false)
	alice.next("RP-ACK for Carol's message")
	time.Sleep(700 * time.Millisecond)
	carol.register()
	in = carol.next("Carol's message after she registered")
	if _, ud := deliverOf(t, in); ud.Text != "See you" {
		t.Fatalf("Carol got %q", ud.Text)
	}
	carol.ack(in.rp.Ref)

	// Bob's memory is full: the message waits for his RP-SMMA.
	alice.submit(21, 61, "+"+bobPhone, "Full?", false)
	alice.next("RP-ACK")
	in = bob.next("a message to a full phone")
	bob.send((&sms.RP{Type: sms.RPErrorMS, Ref: in.rp.Ref, Cause: sms.CauseMemoryExceeded}).Bytes())
	bob.quiet("while full", 1500*time.Millisecond)
	bob.send([]byte{sms.RPSMMA, 77})
	var smmaAck, again bool
	for i := 0; i < 2; i++ {
		in := bob.next("after the RP-SMMA")
		switch {
		case in.rp.Type == sms.RPAckNet && in.rp.Ref == 77:
			smmaAck = true
		case in.rp.Type == sms.RPDataNet:
			if _, ud := deliverOf(t, in); ud.Text != "Full?" {
				t.Fatalf("again: %q", ud.Text)
			}
			again = true
			bob.ack(in.rp.Ref)
		}
	}
	if !smmaAck || !again {
		t.Fatalf("after the RP-SMMA: acknowledged %v, delivered %v", smmaAck, again)
	}

	// Emergency numbers are refused at once (the default route).
	alice.submit(22, 62, "999", "help", false)
	if in := alice.next("an emergency number"); in.rp.Type != sms.RPErrorNet || in.rp.Cause != sms.CauseTransferRejected {
		t.Fatalf("emergency: %+v", in.rp)
	}
	eventuallyApp(t, "the queue to empty", func() bool {
		st := a.SMS.Status()
		return st.Queued == 0 && st.Delivered == 6
	})
	// The SIP trace keeps the headers and withholds every message body.
	n := 0
	for _, e := range a.Trace.Recent(trace.Filter{Limit: 2000}) {
		if strings.Contains(strings.ToLower(e.Text), "content-type: application/vnd.3gpp.sms") {
			n++
			if !strings.Contains(e.Text, "[SMS withheld: ") || strings.Contains(e.Text, "Tea at") {
				t.Fatalf("an SMS body in the trace:\n%s", e.Text)
			}
		}
	}
	if n < 10 {
		t.Fatalf("only %d SMS messages in the trace", n)
	}
}

// TestSMSRoutes: messages go to services over HTTP (the Lodestar
// durable-transport fields, Live Text's own, the relay message as it
// came), or are dropped or refused, as the routes say.
func TestSMSRoutes(t *testing.T) {
	type call struct{ path, auth, ctype, body string }
	calls := make(chan call, 16)
	var mu sync.Mutex
	status := map[string]int{"/live": 200, "/mo": 503, "/native": 200}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		calls <- call{r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Content-Type"), string(b)}
		mu.Lock()
		code := status[r.URL.Path]
		mu.Unlock()
		w.WriteHeader(code)
	}))
	defer srv.Close()
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, phone := startSMS(t, func(cfg *config.Config) {
		cfg.SMS.Routes = []config.SMSRoute{
			{Name: "native", From: "^" + carolPhone + "$", Raw: true, Action: "webhook", URL: srv.URL + "/native", TokenFile: tok,
				Fields: []string{"from", "sip_call_id", "rpdu_hex"}},
			{Name: "emergency", To: "^(999|112)$", Action: "drop"},
			{Name: "live", To: "^122$", SinglePart: true, TextOnly: true, MaxLength: 640, Action: "webhook", URL: srv.URL + "/live",
				Fields: []string{"sender=from", "destination=to", "call_id=sip_call_id", "cseq", "rp_ref=rp_reference", "tp_ref=tp_reference", "dcs", "pid", "text_b64"}},
			{Name: "refused", To: "^447700900199$", Action: "reject"},
			{Name: "transport", Action: "webhook", URL: srv.URL + "/mo", TokenFile: tok},
		}
	})
	nextCall := func(what string) call {
		t.Helper()
		select {
		case c := <-calls:
			return c
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: no webhook call", what)
		}
		return call{}
	}
	alice := phone("001010000000001", true, true)
	carol := phone("001010000000003", true, true)

	alice.submit(1, 1, "999", "help", false)
	alice.quiet("an emergency number (dropped)", 1500*time.Millisecond)

	alice.submit(5, 9, "122", "hello", false)
	c := nextCall("Live Text")
	if c.path != "/live" || c.auth != "" || c.ctype != "application/x-www-form-urlencoded" ||
		!strings.HasPrefix(c.body, "sender="+alicePhone+"&destination=122&call_id=") || !strings.HasSuffix(c.body, "&cseq=1&rp_ref=5&tp_ref=9&dcs=0&pid=0&text_b64=aGVsbG8") {
		t.Fatalf("Live Text got %+v", c)
	}
	if in := alice.next("RP-ACK after Live Text"); in.rp.Type != sms.RPAckNet || in.rp.Ref != 5 {
		t.Fatalf("%+v", in.rp)
	}

	alice.submit(6, 10, "+447700900199", "x", false)
	if in := alice.next("a refused destination"); in.rp.Type != sms.RPErrorNet || in.rp.Cause != 21 || in.rp.Ref != 6 {
		t.Fatalf("%+v", in.rp)
	}

	// The durable transport refuses once (503): no RP-ACK, the handset
	// tries again, and then it is taken.
	alice.submit(7, 11, "+"+bobPhone, "Hi Bob", false)
	c = nextCall("the transport")
	wantTail := "&rp_reference=7&tp_reference=11&dcs=0&pid=0&multipart_reference=&multipart_parts=&multipart_part="
	if c.path != "/mo" || c.auth != "Bearer s3cret" || !strings.HasPrefix(c.body, "from="+alicePhone+"&to="+bobPhone+"&text_b64=SGkgQm9i&sip_call_id=") ||
		!strings.HasSuffix(c.body, wantTail) {
		t.Fatalf("transport got %+v", c)
	}
	alice.quiet("after the transport refused", time.Second)
	mu.Lock()
	status["/mo"] = 200
	mu.Unlock()
	alice.submit(7, 11, "+"+bobPhone, "Hi Bob", false)
	nextCall("the transport, again")
	if in := alice.next("RP-ACK after the transport took it"); in.rp.Type != sms.RPAckNet || in.rp.Ref != 7 {
		t.Fatalf("%+v", in.rp)
	}

	// Carol's messages go as they came: the relay message, in hex.
	carol.submit(3, 4, "+"+bobPhone, "raw", false)
	c = nextCall("the raw route")
	if c.path != "/native" || !strings.HasPrefix(c.body, "from="+carolPhone+"&sip_call_id=") || !strings.Contains(c.body, "&rpdu_hex=0003") {
		t.Fatalf("raw route got %+v", c)
	}
	if in := carol.next("RP-ACK after the raw route"); in.rp.Type != sms.RPAckNet || in.rp.Ref != 3 {
		t.Fatalf("%+v", in.rp)
	}

	got := map[string]smsc.RouteStatus{}
	for _, r := range a.SMS.Status().Routes {
		got[r.Name] = r
	}
	if got["transport"].Taken != 1 || got["transport"].Failed != 1 || got["refused"].Rejected != 1 || got["emergency"].Dropped != 1 ||
		got["live"].Taken != 1 || got["native"].Taken != 1 || got["native"].From != "^"+carolPhone+"$" && got["native"].From != "(sender list)" {
		t.Fatalf("route counts %+v", got)
	}
}

// TestSMSDispatch: a durable SMS service sends through the endpoints of a
// kamailio-smsc deployment, with the same grammar, answers and result
// callbacks; and the server's own message API.
func TestSMSDispatch(t *testing.T) {
	results := make(chan string, 64)
	var resultAuth sync.Map
	rs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		resultAuth.Store(r.Header.Get("Authorization"), true)
		results <- r.URL.Path + "?" + string(b)
		w.WriteHeader(204)
	}))
	defer rs.Close()
	dir := t.TempDir()
	write := func(name, v string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	a, phone := startSMS(t, func(cfg *config.Config) {
		cfg.SMS.HTTP = config.SMSHTTP{Listen: "127.0.0.1:28090", TokenFile: write("api", "api-tok")}
		cfg.SMS.Dispatch = config.SMSDispatch{Enabled: true, TokenFile: write("dispatch", "dispatch-tok"),
			Destinations: "^4477009001[0-9]{2}$", PDUDestinations: "^" + bobPhone + "$",
			ResultURL: rs.URL + "/internal/durable-mt-result", ResultTokenFile: write("result", "Bearer result-tok"),
			Credential: config.SMSCredential{TokenFile: write("cred", "cred-tok"), Destinations: "^4477009001[0-9]{2}$",
				Pattern: `^LS U [a-z]{3,8} P [A-Za-z0-9]{8} 24h$`, Readiness: "test-readiness-v1"}}
	})
	bob := phone("001010000000002", true, true)
	base := "http://127.0.0.1:28090"
	do := func(method, path, auth, ctype, body string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, base+path, strings.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	const ct = "application/x-www-form-urlencoded"
	const auth = "Bearer dispatch-tok"
	op := "11111111-1111-4111-8111-111111111111"
	attempt := func(n int) string { return "22222222-2222-4222-8222-" + strings.Repeat(strconv.Itoa(n%10), 12) }
	mt := func(att string, ref int, to, text string, dcs int, extra string) string {
		return "operation_uuid=" + op + "&attempt_uuid=" + att + "&rp_reference=" + strconv.Itoa(ref) + "&from=447700900555&to=" + to +
			"&text_b64=" + base64.RawURLEncoding.EncodeToString([]byte(text)) + "&dcs=" + strconv.Itoa(dcs) + "&pid=0" + extra
	}
	nextResult := func(what string) string {
		t.Helper()
		select {
		case r := <-results:
			return r
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: no result callback", what)
		}
		return ""
	}
	const resultPath = "/internal/durable-mt-result?"

	for _, tc := range []struct {
		auth, ctype, body string
		want              int
	}{
		{"Bearer wrong", ct, mt(attempt(1), 17, bobPhone, "Hi", 0, ""), 403},
		{auth, "text/plain", mt(attempt(1), 17, bobPhone, "Hi", 0, ""), 403},
		{"", ct, mt(attempt(1), 17, bobPhone, "Hi", 0, ""), 403},
		{auth, ct, "to=" + bobPhone, 400},
		{auth, ct, mt(attempt(1), 17, "447700900999", "Hi", 0, ""), 400},                 // not an allowed destination
		{auth, ct, mt(attempt(1), 128, bobPhone, "Hi", 0, ""), 400},                      // references above 127 are not the service's
		{auth, ct, mt(attempt(1), 17, bobPhone, "naïve", 0, ""), 400},                    // not GSM 7-bit
		{auth, ct, mt(attempt(1), 17, bobPhone, "Hi", 0, "&multipart_reference=1"), 400}, // half a header
	} {
		if code, _ := do("POST", "/internal/durable-mt", tc.auth, tc.ctype, tc.body); code != tc.want {
			t.Fatalf("%q (%s): %d, want %d", tc.body, tc.auth, code, tc.want)
		}
	}

	// One attempt for Bob: 202, the message, the SIP outcome, then his
	// RP-ACK.
	if code, body := do("POST", "/internal/durable-mt", auth, ct, mt(attempt(1), 17, bobPhone, "Hello Bob", 0, "")); code != 202 || body != "Accepted" {
		t.Fatalf("durable-mt: %d %q", code, body)
	}
	in := bob.next("the dispatched message")
	d, ud := deliverOf(t, in)
	if in.rp.Ref != 17 || d.OA.String() != "+447700900555" || ud.Text != "Hello Bob" || in.rp.OA.String() != "+447700900555" {
		t.Fatalf("dispatched %+v %q (RP-OA %v)", d, ud.Text, in.rp.OA)
	}
	if r := nextResult("SIP outcome"); r != resultPath+"stage=sip_final&operation_uuid="+op+"&attempt_uuid="+attempt(1)+"&sip_code=200&event_type=1" {
		t.Fatalf("result %q", r)
	}
	if _, ok := resultAuth.Load("Bearer result-tok"); !ok {
		t.Fatal("the result callback must carry the result token")
	}
	// The reference stays with the message until Bob's report.
	if code, body := do("POST", "/internal/durable-mt", auth, ct, mt(attempt(2), 17, bobPhone, "Again", 0, "")); code != 409 || body != "Busy" {
		t.Fatalf("busy reference: %d %q", code, body)
	}
	bob.ack(17)
	if r := nextResult("RP-ACK"); r != resultPath+"stage=rp_ack&attempt_uuid="+attempt(1)+"&destination="+bobPhone+"&rp_reference=17" {
		t.Fatalf("result %q", r)
	}
	// (The server frees it once the service has taken the report.)
	eventuallyApp(t, "the reference to be freed by the RP-ACK", func() bool {
		code, _ := do("POST", "/internal/durable-mt", auth, ct, mt(attempt(3), 17, bobPhone, "Again", 0, ""))
		return code == 202
	})
	bob.ack(bob.next("again").rp.Ref)
	nextResult("SIP outcome")
	nextResult("RP-ACK")

	// Carol is not registered: the SIP outcome (480) frees the reference
	// for the service's next attempt.
	if code, _ := do("POST", "/internal/durable-mt", auth, ct, mt(attempt(4), 18, carolPhone, "Hi Carol", 0, "")); code != 202 {
		t.Fatalf("to Carol: %d", code)
	}
	if r := nextResult("480"); !strings.HasSuffix(r, "&attempt_uuid="+attempt(4)+"&sip_code=480&event_type=1") {
		t.Fatalf("result %q", r)
	}
	eventuallyApp(t, "the reference to be freed", func() bool {
		code, _ := do("POST", "/internal/durable-mt", auth, ct, mt(attempt(5), 18, carolPhone, "Hi Carol", 0, ""))
		if code == 202 {
			nextResult("480 again")
		}
		return code == 202
	})

	// One part of a two-part UCS-2 message, its header from the fields.
	if code, _ := do("POST", "/internal/durable-mt", auth, ct, mt(attempt(6), 19, bobPhone, "Привет 😀", 8, "&multipart_reference=42&multipart_parts=2&multipart_part=1")); code != 202 {
		t.Fatalf("multipart: %d", code)
	}
	in = bob.next("a part")
	d, ud = deliverOf(t, in)
	if c, ok := ud.Header.Concat(); !ok || c != (sms.Concat{Ref: 42, Parts: 2, Seq: 1}) || d.DCS != 8 || ud.Text != "Привет 😀" {
		t.Fatalf("part %+v %q", d, ud.Text)
	}
	bob.ack(19)
	nextResult("SIP outcome")
	nextResult("RP-ACK")

	// A relay message the service built goes as it is.
	part, _ := sms.EncodePart("PDU path", 0, nil)
	pdu := sms.DataToMS(20, sms.Number(scNumber), sms.NewDeliver(sms.Number("Lodestar"), 0, part, time.Now().UTC()).Bytes())
	pduForm := func(ref int, body []byte) string {
		return "operation_uuid=" + op + "&attempt_uuid=" + attempt(7) + "&rp_reference=" + strconv.Itoa(ref) + "&to=" + bobPhone + "&rpdu_hex=" + hex.EncodeToString(body)
	}
	if code, _ := do("POST", "/internal/durable-mt-pdu", auth, ct, pduForm(21, pdu)); code != 400 {
		t.Fatalf("a relay message with another reference: %d", code)
	}
	if code, _ := do("POST", "/internal/durable-mt-pdu", auth, ct, pduForm(20, pdu)); code != 202 {
		t.Fatalf("durable-mt-pdu: %d", code)
	}
	in = bob.next("the service's relay message")
	if !bytes.Equal(in.m.Body, pdu) {
		t.Fatalf("relay message changed: %X", in.m.Body)
	}
	bob.ack(20)
	nextResult("SIP outcome")
	nextResult("RP-ACK")

	// The one-shot credential message, from 150, and the readiness check.
	if code, body := do("GET", "/internal/credential-mt/readiness", "Bearer cred-tok", "", ""); code != 200 || body != "test-readiness-v1" {
		t.Fatalf("readiness: %d %q", code, body)
	}
	if code, _ := do("GET", "/internal/credential-mt/readiness", auth, "", ""); code != 403 {
		t.Fatalf("readiness with the wrong token: %d", code)
	}
	cred := "to=" + bobPhone + "&text_b64=" + base64.RawURLEncoding.EncodeToString([]byte("LS U alice P Ab3dEf7h 24h"))
	if code, _ := do("POST", "/internal/credential-mt", "Bearer cred-tok", ct, "to="+bobPhone+"&text_b64="+base64.RawURLEncoding.EncodeToString([]byte("free text"))); code != 400 {
		t.Fatalf("a credential message of another shape: %d", code)
	}
	if code, body := do("POST", "/internal/credential-mt", "Bearer cred-tok", ct, cred); code != 200 || body != "OK" {
		t.Fatalf("credential-mt: %d %q", code, body)
	}
	in = bob.next("the credential message")
	d, ud = deliverOf(t, in)
	if in.rp.Ref < 128 || d.OA.Value != "150" || d.DCS != 8 || ud.Text != "LS U alice P Ab3dEf7h 24h" {
		t.Fatalf("credential %d %+v %q", in.rp.Ref, d, ud.Text)
	}
	bob.ack(in.rp.Ref)
	select {
	case r := <-results:
		t.Fatalf("a credential message's report must not reach the durable service: %q", r)
	case <-time.After(500 * time.Millisecond):
	}

	// The server's own API: queued, delivered, its state on request.
	req := `{"from":"Lodestar","to":"+` + bobPhone + `","text":"API hello"}`
	if code, _ := do("POST", "/v1/messages", "Bearer wrong", "application/json", req); code != 401 {
		t.Fatalf("API without the token: %d", code)
	}
	code, body := do("POST", "/v1/messages", "Bearer api-tok", "application/json", req)
	var created struct {
		ID    string `json:"id"`
		Parts int    `json:"parts"`
	}
	if code != 202 || json.Unmarshal([]byte(body), &created) != nil || created.ID == "" || created.Parts != 1 {
		t.Fatalf("API: %d %s", code, body)
	}
	in = bob.next("the API's message")
	d, ud = deliverOf(t, in)
	if d.OA.TON != sms.TONAlphanumeric || d.OA.Value != "Lodestar" || ud.Text != "API hello" {
		t.Fatalf("API message %+v %q", d, ud.Text)
	}
	bob.ack(in.rp.Ref)
	eventuallyApp(t, "the API message's state", func() bool {
		code, body := do("GET", "/v1/messages/"+created.ID, "Bearer api-tok", "", "")
		return code == 200 && strings.Contains(body, `"state":"delivered"`) && !strings.Contains(body, "API hello")
	})
	if st := a.SMS.Status(); !st.Dispatch || !st.API {
		t.Fatalf("status %+v", st)
	}
}

// TestSMSHSSiFC: the server attached by iFCs in the HSS profile, as with
// any S-CSCF: MESSAGEs without a Server header go to it (so those it sends
// do not come back), and third-party REGISTERs tell it who is reachable.
func TestSMSHSSiFC(t *testing.T) {
	as := "sip:smsc." + testDomain + ":28070"
	extraIFCs.Store(`<InitialFilterCriteria><Priority>11</Priority><TriggerPoint><ConditionTypeCNF>0</ConditionTypeCNF>` +
		`<SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><Method>REGISTER</Method></SPT></TriggerPoint>` +
		`<ApplicationServer><ServerName>` + as + `</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer></InitialFilterCriteria>` +
		`<InitialFilterCriteria><Priority>20</Priority><TriggerPoint><ConditionTypeCNF>0</ConditionTypeCNF>` +
		`<SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><Method>MESSAGE</Method></SPT>` +
		`<SPT><ConditionNegated>1</ConditionNegated><Group>0</Group><SIPHeader><Header>Server</Header></SIPHeader></SPT></TriggerPoint>` +
		`<ApplicationServer><ServerName>` + as + `</ServerName><DefaultHandling>1</DefaultHandling></ApplicationServer></InitialFilterCriteria>`)
	t.Cleanup(func() { extraIFCs.Store("") })
	_, phone := startSMS(t, func(cfg *config.Config) {
		cfg.SMS.Attach = "hss"
		cfg.SMS.Name = as
		cfg.SCSCF.ISC.Enabled = true
		cfg.SCSCF.ThirdParty = true
	})
	alice := phone("001010000000001", true, true)
	bob := phone("001010000000002", true, true)
	alice.submit(1, 1, "+"+bobPhone, "via the HSS", false)
	if in := alice.next("RP-ACK"); in.rp.Type != sms.RPAckNet || in.rp.Ref != 1 {
		t.Fatalf("%+v", in.rp)
	}
	in := bob.next("Bob's message")
	if _, ud := deliverOf(t, in); ud.Text != "via the HSS" {
		t.Fatalf("Bob got %q", ud.Text)
	}
	bob.ack(in.rp.Ref)
	carol := phone("001010000000003", true, false)
	alice.submit(2, 2, "+"+carolPhone, "later", false)
	alice.next("RP-ACK")
	// Registering at once may overlap the first attempt (480): the
	// message must still go straight after, not at the next retry.
	carol.register()
	in = carol.next("Carol's message after she registered")
	if _, ud := deliverOf(t, in); ud.Text != "later" {
		t.Fatalf("Carol got %q", ud.Text)
	}
	carol.ack(in.rp.Ref)
}
