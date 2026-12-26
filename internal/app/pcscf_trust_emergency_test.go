package app

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// PCSCF-07: with the default configuration (emergency calls not offered
// to handsets) every handset is sent to another network for an emergency
// call with a 380 and the 3GPP alternative service body, registered or
// not: one without a registration is no longer refused (403).
func TestPCSCFTrustEmergencyDefault(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	startTrustIMS(t, hss, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	stranger := trustRaw(t, "127.0.0.63:0")
	for _, ruri := range []string{"urn:service:sos", "tel:999", "sip:112@" + testDomain + ";user=phone"} {
		m := trustRequest(sip.MethodInvite, ruri,
			sip.Header{Name: sip.HdrFrom, Value: "<sip:anonymous@anonymous.invalid>;tag=e1"},
			sip.Header{Name: sip.HdrTo, Value: "<" + ruri + ">"},
			sip.Header{Name: sip.HdrCallID, Value: sip.NewCallID("")},
			sip.Header{Name: sip.HdrCSeq, Value: "1 INVITE"},
			sip.Header{Name: sip.HdrContact, Value: "<sip:ue@" + stranger.Local().String() + ">"})
		m.SetBody("application/sdp", []byte("v=0\r\no=- 1 1 IN IP4 127.0.0.63\r\ns=-\r\nc=IN IP4 127.0.0.63\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n"))
		res, err := stranger.Do(ctx, m, trustPCSCF, nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != 380 || !strings.Contains(string(res.Body), "<type>emergency</type>") {
			t.Errorf("unregistered emergency call to %s answered %d %s %q, want 380 with the emergency alternative service", ruri, res.StatusCode, res.Reason, res.Body)
		}
	}
	alice := trustUE(t, "001010000000001", "127.0.0.64:0", false)
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	if _, res, err := alice.Call(ctx, "tel:999"); res == nil || res.StatusCode != 380 {
		t.Fatalf("registered emergency call: %v %+v, want 380", err, res)
	}
}

// PCSCF-07: where emergency calls are routed to an E-CSCF, the request is
// policed like any from a handset: the identity asserted is the one
// registered (none for a handset without a registration), nothing of the
// trust domain's the handset wrote goes on, its own access network
// information does (it locates the caller), and the call is tracked with
// its QoS requested as an emergency session.
func TestPCSCFTrustEmergencyECSCF(t *testing.T) {
	var mu sync.Mutex
	var urns []string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /npcf-policyauthorization/v1/app-sessions", func(w http.ResponseWriter, r *http.Request) {
		var asc struct {
			AscReqData struct {
				ServURN string `json:"servUrn"`
			} `json:"ascReqData"`
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &asc)
		mu.Lock()
		urns = append(urns, asc.AscReqData.ServURN)
		mu.Unlock()
		w.Header().Set("Location", "/npcf-policyauthorization/v1/app-sessions/s"+sip.NewTag())
		w.WriteHeader(201)
		_, _ = w.Write([]byte(`{}`))
	})
	mux.HandleFunc("POST /npcf-policyauthorization/v1/app-sessions/{id}/delete", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: mux, Protocols: protocols}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Close() })

	ecscf := trustRaw(t, "127.0.0.66:0")
	got := make(chan *sip.Message, 8)
	ecscf.SetHandler(func(m *sip.Message) {
		if m.Method == sip.MethodAck {
			return
		}
		got <- m
		r := sip.NewResponse(m, 200, "OK", "psap")
		for _, v := range m.GetAll(sip.HdrRecordRoute) {
			r.Headers = append(r.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: v})
		}
		r.Headers = append(r.Headers, sip.Header{Name: sip.HdrContact, Value: "<sip:psap@" + ecscf.Local().String() + ">"})
		if m.Method == sip.MethodInvite {
			r.SetBody("application/sdp", []byte("v=0\r\no=- 1 1 IN IP4 127.0.0.66\r\ns=-\r\nc=IN IP4 127.0.0.66\r\nt=0 0\r\nm=audio 42000 RTP/AVP 0\r\n"))
		}
		_ = ecscf.Send(r, m.Recv.Src)
	})
	hss := &fakeHSS{}
	hss.start(t)
	a := startTrustIMS(t, hss, func(cfg *config.Config) {
		cfg.PCSCF.Emergency = config.Emergency{Enabled: true, ECSCF: "sip:" + ecscf.Local().String()}
		cfg.PCSCF.Rx = config.Rx{Enabled: true, Interface: "n5", PCF: "http://" + ln.Addr().String(),
			NotifyListen: "127.0.0.1:0", NotifyURI: "http://127.0.0.1:1"}
	}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	alice := trustUE(t, "001010000000001", "127.0.0.64:0", false)
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	cell := "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=2341501234567890"
	forged := []sip.Header{
		{Name: sip.HdrPAssertedIdentity, Value: "<tel:+448001111111>"},
		{Name: sip.HdrPPreferredIdentity, Value: "<tel:+448001111111>"},
		{Name: sip.HdrPServedUser, Value: "<tel:+448001111111>"},
		{Name: "x-hyperion-account", Value: "448001111111;sig=00"},
		{Name: sip.HdrPChargingVector, Value: "icid-value=handset"},
		{Name: sip.HdrPAccessNetworkInfo, Value: cell}}
	expect := func() *sip.Message {
		t.Helper()
		select {
		case m := <-got:
			return m
		case <-time.After(3 * time.Second):
			t.Fatal("nothing reached the E-CSCF")
			return nil
		}
	}
	dlg, res, err := alice.CallWith(ctx, "urn:service:sos.police", forged...)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("emergency call: %v %+v", err, res)
	}
	inv := expect()
	if pai := strings.Join(inv.Values(sip.HdrPAssertedIdentity), ","); !strings.Contains(pai, alicePhone) || strings.Contains(pai, "448001111111") {
		t.Errorf("the E-CSCF was given the caller %q, want alice's registered number", pai)
	}
	for _, h := range []string{sip.HdrPPreferredIdentity, sip.HdrPServedUser, "X-Hyperion-Account", sip.HdrSecurityVerify} {
		for _, have := range inv.Headers {
			if strings.EqualFold(have.Name, h) {
				t.Errorf("the handset's %s reached the E-CSCF: %q", have.Name, have.Value)
			}
		}
	}
	if pcv := inv.Get(sip.HdrPChargingVector); strings.Contains(pcv, "handset") {
		t.Errorf("the handset's charging vector reached the E-CSCF: %q", pcv)
	}
	if pani := inv.Get(sip.HdrPAccessNetworkInfo); pani != cell {
		t.Errorf("the E-CSCF was given P-Access-Network-Info %q, want the handset's %q", pani, cell)
	}
	key := "pcscf|" + dlg.CallID + "|orig"
	if c, ok := a.Calls.Get(key); !ok || !c.Emergency {
		t.Errorf("the emergency call is not tracked as one: %+v %v", c, ok)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		mu.Lock()
		seen := strings.Join(urns, ",")
		mu.Unlock()
		if strings.Contains(seen, "sos.police") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the PCF was not asked for an emergency session (service URNs %q)", seen)
		}
	}
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
	expect()
	if _, ok := a.Calls.Get(key); ok {
		t.Error("the emergency call outlived its BYE")
	}
	// A handset without a registration is put through with no identity.
	raw := trustRaw(t, "127.0.0.63:0")
	m := trustRequest(sip.MethodInvite, "urn:service:sos",
		append([]sip.Header{
			{Name: sip.HdrFrom, Value: "<sip:anonymous@anonymous.invalid>;tag=e1"},
			{Name: sip.HdrTo, Value: "<urn:service:sos>"},
			{Name: sip.HdrCallID, Value: sip.NewCallID("")},
			{Name: sip.HdrCSeq, Value: "1 INVITE"},
			{Name: sip.HdrContact, Value: "<sip:ue@" + raw.Local().String() + ">"}}, forged...)...)
	m.SetBody("application/sdp", []byte("v=0\r\no=- 1 1 IN IP4 127.0.0.63\r\ns=-\r\nc=IN IP4 127.0.0.63\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n"))
	if res, err := raw.Do(ctx, m, trustPCSCF, nil); err != nil || res.StatusCode != 200 {
		t.Fatalf("unregistered emergency call: %v %+v", err, res)
	}
	inv = expect()
	if pai := inv.Values(sip.HdrPAssertedIdentity); len(pai) != 0 {
		t.Errorf("an unregistered handset's emergency call asserted %q", pai)
	}
}
