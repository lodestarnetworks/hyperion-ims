package app

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/aka"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
)

// digestHeader answers an HTTP digest challenge.
func digestHeader(user, realm, password, method, uri, nonce, qop, alg string, body []byte) string {
	h := sip.DigestHash(alg)
	ha1 := sip.DigestHA1(h, user, realm, password)
	cnonce, nc := "0a4f113b", "00000001"
	resp := sip.DigestResponse(h, ha1, method, uri, nonce, nc, cnonce, qop, body)
	a := sip.Auth{Scheme: "Digest"}
	a.Set("username", user, true)
	a.Set("realm", realm, true)
	a.Set("nonce", nonce, true)
	a.Set("uri", uri, true)
	a.Set("response", resp, true)
	a.Set("algorithm", alg, false)
	a.Set("qop", qop, false)
	a.Set("nc", nc, false)
	a.Set("cnonce", cnonce, true)
	return a.String()
}

// TestUtXCAP: a handset bootstraps GBA with its SIM's AKA keys, reads its
// supplementary services over XCAP, switches on unconditional forwarding
// with a rule PUT, and switches call waiting off with an attribute PUT.
func TestUtXCAP(t *testing.T) {
	a, newUE := startTAS(t, func(cfg *config.Config) { cfg.TAS.Ut.Listen = "127.0.0.1:28090" })
	newUE("001010000000001") // registered: the registrar knows its identities
	cfg := a.Env.Cfg()
	base := "http://127.0.0.1:28090"
	impi := "001010000000001@" + testDomain
	client := &http.Client{Timeout: 5 * time.Second}
	do := func(method, path, auth string, body []byte, extra ...string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(method, base+path, bytes.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		for i := 0; i+1 < len(extra); i += 2 {
			req.Header.Set(extra[i], extra[i+1])
		}
		var resp *http.Response
		var err error
		for i := 0; i < 20; i++ { // the server starts with the app
			if resp, err = client.Do(req); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
			req, _ = http.NewRequest(method, base+path, bytes.NewReader(body))
			if auth != "" {
				req.Header.Set("Authorization", auth)
			}
			for i := 0; i+1 < len(extra); i += 2 {
				req.Header.Set(extra[i], extra[i+1])
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	challenge := func(resp *http.Response) sip.Auth {
		t.Helper()
		if resp.StatusCode != 401 {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("want 401, got %d: %s", resp.StatusCode, b)
		}
		resp.Body.Close()
		ch, err := sip.ParseAuth(resp.Header.Get("WWW-Authenticate"))
		if err != nil {
			t.Fatal(err)
		}
		return ch
	}

	// 1. Bootstrapping (HTTP Digest AKA at the BSF).
	bsfRealm := cfg.TAS.Ut.BSFHost
	ch := challenge(do("GET", "/", `Digest username="`+impi+`", realm="`+bsfRealm+`", nonce="", uri="/", response=""`, nil))
	rnd, autn, err := aka.SplitNonce(ch.Get("nonce"))
	if err != nil {
		t.Fatal(err)
	}
	k, _ := hex.DecodeString(testK)
	opc, _ := hex.DecodeString(testOPc)
	m, _ := aka.NewMilenage(k, opc, true)
	res, ck, ik, _, err := (&aka.UE{M: m, Lenient: true}).Answer(rnd, autn)
	if err != nil {
		t.Fatalf("SIM: %v", err)
	}
	resp := do("GET", "/", digestHeader(impi, bsfRealm, string(res), "GET", "/", ch.Get("nonce"), "auth-int", "AKAv1-MD5", nil), nil)
	info, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(info), "<btid>") {
		t.Fatalf("bootstrapping: %d %s", resp.StatusCode, info)
	}
	btid := string(info[strings.Index(string(info), "<btid>")+6 : strings.Index(string(info), "</btid>")])
	ksNAF := base64.StdEncoding.EncodeToString(tas.KsNAF(append(append([]byte(nil), ck...), ik...), rnd, impi, cfg.TAS.Ut.NAFHost))

	// 2. XCAP with GBA digest.
	xui := "sip:+" + alicePhone + "@" + testDomain
	docPath := "/simservs.ngn.etsi.org/users/" + xui + "/simservs.xml"
	xcap := func(method, node string, body []byte) (*http.Response, []byte) {
		t.Helper()
		path := docPath
		if node != "" {
			path += "/~~/" + node
		}
		ch := challenge(do(method, path, "", body))
		realm := ch.Get("realm")
		if ch.Get("qop") != "auth-int" {
			t.Fatalf("clear HTTP NAF challenge qop %q", ch.Get("qop"))
		}
		if realm != "3GPP-bootstrapping@"+cfg.TAS.Ut.NAFHost {
			t.Fatalf("NAF realm %q", realm)
		}
		ctype := "application/vnd.etsi.simservs+xml"
		if node != "" {
			ctype = "application/xcap-el+xml"
		}
		if strings.HasSuffix(node, "/@active") {
			ctype = "application/xcap-att+xml"
		}
		resp := do(method, path, digestHeader(btid, realm, ksNAF, method, path, ch.Get("nonce"), "auth-int", "MD5", body), body,
			"X-3GPP-Intended-Identity", `"`+xui+`"`, "Content-Type", ctype)
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			info, err := sip.ParseAuth("Digest " + resp.Header.Get("Authentication-Info"))
			want := sip.DigestResponse(md5.New, sip.DigestHA1(md5.New, btid, realm, ksNAF), "", path, ch.Get("nonce"), "00000001", "0a4f113b", "auth-int", b)
			if err != nil || info.Get("rspauth") != want {
				t.Fatalf("NAF response authentication failed: %v", err)
			}
		}
		return resp, b
	}
	if resp, _ := xcap("GET", "ss:simservs/ss:communication-waiting?xmlns(ss=http%3A%2F%2Furi.etsi.org%2Fngn%2Fparams%2Fxml%2Fsimservs%2Fxcap)", nil); resp.StatusCode != 200 {
		t.Fatalf("prefixed CW GET: %d", resp.StatusCode)
	}
	if resp, _ := xcap("GET", "q:simservs/q:communication-waiting?xmlns(q=urn:other)", nil); resp.StatusCode != 404 {
		t.Fatalf("wrong namespace: %d", resp.StatusCode)
	}
	if resp, doc := xcap("GET", "", nil); resp.StatusCode != 200 || !strings.Contains(string(doc), "<communication-diversion") ||
		!strings.Contains(string(doc), `<communication-waiting active="true"`) {
		t.Fatalf("simservs GET: %d\n%s", resp.StatusCode, doc)
	}
	const oir = "ss:simservs/ss:originating-identity-presentation-restriction"
	if resp, b := xcap("PUT", oir, []byte(`<originating-identity-presentation-restriction active="true"><default-behaviour>presentation-restricted</default-behaviour></originating-identity-presentation-restriction>`)); resp.StatusCode != 200 {
		t.Fatalf("caller ID restriction PUT: %d %s", resp.StatusCode, b)
	}
	if resp, b := xcap("GET", oir+"/ss:default-behaviour", nil); resp.StatusCode != 200 || !strings.Contains(string(b), ">presentation-restricted<") {
		t.Fatalf("caller ID restriction GET: %d %s", resp.StatusCode, b)
	}
	rule := `<cp:rule xmlns:cp="urn:ietf:params:xml:ns:common-policy" xmlns="http://uri.etsi.org/ngn/params/xml/simservs/xcap" id="call-diversion-unconditional">` +
		`<cp:conditions><media>audio</media></cp:conditions><cp:actions><forward-to><target>tel:+` + carolPhone + `</target>` +
		`<notify-caller>true</notify-caller></forward-to></cp:actions></cp:rule>`
	node := `simservs/communication-diversion/cp:ruleset/cp:rule%5b@id=%22call-diversion-unconditional%22%5d`
	if resp, b := xcap("PUT", node, []byte(rule)); resp.StatusCode != 200 {
		t.Fatalf("CFU PUT: %d %s", resp.StatusCode, b)
	}
	if resp, b := xcap("PUT", "simservs/communication-waiting/@active", []byte("false")); resp.StatusCode != 200 {
		t.Fatalf("CW PUT: %d %s", resp.StatusCode, b)
	}
	s, _ := a.T.Services(alicePhone)
	if s.Forwarding.Unconditional != "tel:+"+carolPhone || s.CallWaiting {
		t.Fatalf("services after Ut: forwarding %+v, call waiting %v", s.Forwarding, s.CallWaiting)
	}
	if resp, b := xcap("GET", "simservs/communication-diversion", nil); resp.StatusCode != 200 || !strings.Contains(string(b), "tel:+"+carolPhone) {
		t.Fatalf("CDIV GET: %d %s", resp.StatusCode, b)
	}
	// Someone else's document, and a wrong key, are refused.
	other := "/simservs.ngn.etsi.org/users/sip:+" + bobPhone + "@" + testDomain + "/simservs.xml"
	ch = challenge(do("GET", other, "", nil))
	resp = do("GET", other, digestHeader(btid, ch.Get("realm"), ksNAF, "GET", other, ch.Get("nonce"), "auth-int", "MD5", nil), nil)
	if resp.StatusCode != 403 {
		t.Fatalf("another user's document: %d", resp.StatusCode)
	}
	ch = challenge(do("GET", docPath, "", nil))
	resp = do("GET", docPath, digestHeader(btid, ch.Get("realm"), "wrong", "GET", docPath, ch.Get("nonce"), "auth-int", "MD5", nil), nil)
	if resp.StatusCode != 403 {
		t.Fatalf("wrong NAF key: %d", resp.StatusCode)
	}
	// One authenticated request can change only the document named by its URI.
	ch = challenge(do("GET", other, "", nil))
	resp = do("GET", other, digestHeader(btid, ch.Get("realm"), ksNAF, "GET", other, ch.Get("nonce"), "auth-int", "MD5", nil), nil, "X-3GPP-Intended-Identity", `"`+xui+`"`)
	if resp.StatusCode != 403 {
		t.Fatalf("another document with owned intended identity: %d", resp.StatusCode)
	}
	resp.Body.Close()
	ch = challenge(do("GET", docPath, "", nil))
	header := digestHeader(btid, ch.Get("realm"), ksNAF, "GET", docPath, ch.Get("nonce"), "auth-int", "MD5", nil)
	for _, want := range []int{200, 401} {
		resp = do("GET", docPath, header, nil)
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("nonce count check: got %d, want %d", resp.StatusCode, want)
		}
	}
}
