package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// ussiRequest builds what a VoLTE handset sends for a USSD string (TS
// 24.390): a multipart body with an SDP offer and the ussd-data document.
func ussiRequest(code string) (string, string, []byte) {
	const boundary = "hyperion-ussi"
	doc := `<?xml version="1.0" encoding="UTF-8"?><ussd-data><language>en</language><ussd-string>` + code + `</ussd-string></ussd-data>`
	body := "--" + boundary + "\r\nContent-Type: application/sdp\r\n\r\n" + string(pcmaSDP(40000)) +
		"\r\n--" + boundary + "\r\nContent-Type: application/vnd.3gpp.ussd+xml\r\nContent-Disposition: render;handling=required\r\n\r\n" + doc +
		"\r\n--" + boundary + "--\r\n"
	ruri := "sip:" + url.PathEscape(code) + "@" + testDomain + ";user=dialstring"
	return ruri, "multipart/mixed;boundary=" + boundary, []byte(body)
}

var ussiHeaders = []sip.Header{{Name: sip.HdrRecvInfo, Value: "g.3gpp.ussd"}, {Name: sip.HdrAccept, Value: "application/sdp, application/vnd.3gpp.ussd+xml"}}

// TestUSSDOverIMS: USSD codes from a VoLTE handset: the caller's number, a
// two-step menu run by a web application, call forwarding switched on and
// off with supplementary service codes, an unknown code, and the same codes
// dialled from a phone without USSD.
func TestUSSDOverIMS(t *testing.T) {
	menu := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev map[string]any
		_ = json.NewDecoder(r.Body).Decode(&ev)
		switch {
		case ev["event"] == "ussd" && ev["code"] == "*123#":
			fmt.Fprint(w, `{"text":"Lodestar\n1. Balance\n2. Top up","end":false}`)
		case ev["event"] == "ussd-reply" && ev["text"] == "1":
			fmt.Fprint(w, `{"text":"Your balance is 5.00 GBP.","end":true}`)
		default:
			fmt.Fprint(w, `{"text":"Goodbye.","end":true}`)
		}
	}))
	defer menu.Close()
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.TAS.USSD = []config.USSDCode{{Code: "*#100#", App: "my-number"}, {Code: "*123#", App: "webhook", URL: menu.URL}}
	})
	alice, _ := newUE("001010000000001")
	infos, byes := make(chan string, 8), make(chan string, 8)
	alice.SetHooks(func(m *sip.Message) {
		if m.Get(sip.HdrInfoPackage) == "g.3gpp.ussd" {
			infos <- string(m.Body)
		}
	}, func(m *sip.Message) { byes <- string(m.Body) })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	wait := func(ch chan string, what string) string {
		t.Helper()
		select {
		case b := <-ch:
			return b
		case <-time.After(5 * time.Second):
			t.Fatalf("no %s", what)
		}
		return ""
	}
	ussd := func(code string) string {
		t.Helper()
		ruri, ct, body := ussiRequest(code)
		_, res, err := alice.InviteBody(ctx, ruri, ct, body, ussiHeaders...)
		if err != nil {
			t.Fatalf("USSI INVITE %s: %v %+v", code, err, res)
		}
		if res.Get(sip.HdrRecvInfo) != "g.3gpp.ussd" || !strings.Contains(string(res.Body), "m=audio 0 ") {
			t.Fatalf("USSI 200 OK for %s: Recv-Info %q\n%s", code, res.Get(sip.HdrRecvInfo), res.Body)
		}
		return wait(byes, "final USSD message for "+code)
	}

	if got := ussd("*#100#"); !strings.Contains(got, "Your number is +"+alicePhone) {
		t.Fatalf("*#100#: %s", got)
	}

	// A menu: the first answer asks a question (INFO), the user replies.
	ruri, ct, body := ussiRequest("*123#")
	dlg, res, err := alice.InviteBody(ctx, ruri, ct, body, ussiHeaders...)
	if err != nil {
		t.Fatalf("USSI *123#: %v %+v", err, res)
	}
	if q := wait(infos, "USSD menu"); !strings.Contains(q, "1. Balance") {
		t.Fatalf("menu: %s", q)
	}
	reply := `<?xml version="1.0" encoding="UTF-8"?><ussd-data><language>en</language><ussd-string>1</ussd-string></ussd-data>`
	if r, err := alice.Send(ctx, dlg, sip.MethodInfo, "application/vnd.3gpp.ussd+xml", []byte(reply),
		sip.Header{Name: sip.HdrInfoPackage, Value: "g.3gpp.ussd"}, sip.Header{Name: sip.HdrContentDisposition, Value: "Info-Package"}); err != nil || r.StatusCode != 200 {
		t.Fatalf("INFO reply: %v %+v", err, r)
	}
	if got := wait(byes, "menu result"); !strings.Contains(got, "balance is 5.00") {
		t.Fatalf("menu result: %s", got)
	}

	// Supplementary service codes over USSD.
	if got := ussd("*21*07700900103#"); !strings.Contains(got, "always is on") {
		t.Fatalf("*21*: %s", got)
	}
	if s, _ := a.T.Services(alicePhone); s.Forwarding.Unconditional != "+447700900103" {
		t.Fatalf("forwarding after *21*: %+v", s.Forwarding)
	}
	if got := ussd("*#21#"); !strings.Contains(got, "is on, to +447700900103") {
		t.Fatalf("*#21#: %s", got)
	}
	if got := ussd("#21#"); !strings.Contains(got, "always is off") {
		t.Fatalf("#21#: %s", got)
	}
	if s, _ := a.T.Services(alicePhone); s.Forwarding.Unconditional != "" {
		t.Fatalf("forwarding after #21#: %+v", s.Forwarding)
	}
	if got := ussd("*999#"); !strings.Contains(got, "<error-code>1</error-code>") {
		t.Fatalf("unknown code: %s", got)
	}

	// A desk phone dials #43#: answered, confirmed, call waiting off.
	call, res, err := alice.Call(ctx, "sip:"+url.PathEscape("#43#")+"@"+testDomain+";user=dialstring")
	if err != nil {
		t.Fatalf("dialled code: %v %+v", err, res)
	}
	waitEnded(t, "service code call", call.Ended, 10*time.Second)
	if s, _ := a.T.Services(alicePhone); s.CallWaiting {
		t.Fatal("#43# did not switch call waiting off")
	}
}
