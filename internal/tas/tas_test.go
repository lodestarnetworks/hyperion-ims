package tas

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func TestKeys(t *testing.T) {
	n := Numbering{CountryCode: "44", NationalPrefix: "0", InternationalPrefix: "00"}
	for in, want := range map[string]string{
		"tel:+447700900102":                                        "447700900102",
		"sip:+447700900102@ims.example.org;user=phone":             "447700900102",
		"<sip:+447700900102@ims.example.org>;tag=x":                "447700900102",
		"07700900102":                                              "447700900102",
		"00447700900102":                                           "447700900102",
		"+447700900102":                                            "447700900102",
		"sip:001010000000001@ims.example.org":                      "sip:001010000000001@ims.example.org",
		"sip:Alice@Example.ORG":                                    "sip:alice@example.org",
		"tel:1571;phone-context=ims.mnc001.mcc001.3gppnetwork.org": "tel:1571",
	} {
		if got := n.Key(in); got != want {
			t.Errorf("Key(%q) = %q, want %q", in, got, want)
		}
	}
	if d := Dialled("sip:150@ims.example.org;user=phone"); d != "150" {
		t.Errorf("Dialled = %q", d)
	}
}

func TestHistoryInfo(t *testing.T) {
	m := &sip.Message{Method: sip.MethodInvite, RequestURI: "tel:+447700900102"}
	addHistory(m, "tel:+447700900102", "tel:+447700900103", 486)
	hi := m.Values(sip.HdrHistoryInfo)
	if len(hi) != 2 || !strings.Contains(hi[0], "Reason=SIP%3Bcause%3D486") || !strings.Contains(hi[0], "index=1") ||
		!strings.Contains(hi[1], "cause=486") || !strings.Contains(hi[1], "index=1.1") || !strings.Contains(hi[1], "mp=1") {
		t.Fatalf("first diversion: %q", hi)
	}
	// A second diversion continues the chain one level down.
	addHistory(m, "tel:+447700900103", "tel:+447700900104", 408)
	hi = m.Values(sip.HdrHistoryInfo)
	if len(hi) != 3 || !strings.Contains(hi[1], "Reason=SIP%3Bcause%3D408") || !strings.Contains(hi[2], "index=1.1.1") || !strings.Contains(hi[2], "mp=1.1") {
		t.Fatalf("second diversion: %q", hi)
	}
	if n := diversions(m); n != 2 {
		t.Fatalf("diversions = %d", n)
	}
}

func TestPrivacyHelpers(t *testing.T) {
	m := &sip.Message{Method: sip.MethodInvite}
	m.Set(sip.HdrPrivacy, "none")
	addPrivacy(m, "id")
	if m.Get(sip.HdrPrivacy) != "id" {
		t.Fatalf("Privacy %q", m.Get(sip.HdrPrivacy))
	}
	addPrivacy(m, "header")
	dropPrivacy(m, "id")
	if m.Get(sip.HdrPrivacy) != "header" {
		t.Fatalf("Privacy %q", m.Get(sip.HdrPrivacy))
	}
	w := &sip.Message{Method: sip.MethodInvite}
	w.Set(sip.HdrFrom, `"Anonymous" <sip:anonymous@anonymous.invalid>;tag=1`)
	if !withheld(w) {
		t.Fatal("anonymous From not seen as withheld")
	}
	w.Set(sip.HdrPAssertedIdentity, "<tel:+447700900101>")
	w.Set(sip.HdrPrivacy, "id")
	if !withheld(w) {
		t.Fatal("Privacy: id not seen as withheld")
	}
}

func TestServicesStore(t *testing.T) {
	c := config.Default()
	c.ApplyDefaults()
	d := Defaults(c)
	if !d.CallWaiting || d.Forwarding.Busy != "voicemail" || d.Forwarding.NoReplySeconds != 20 || !d.OIP {
		t.Fatalf("defaults: %+v", d)
	}
	path := filepath.Join(t.TempDir(), "services.json")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	bad := d
	bad.Forwarding.Busy = "not a number"
	if err := s.Set("447700900102", bad); err == nil {
		t.Fatal("invalid forwarding target accepted")
	}
	bad = d
	bad.Voicemail.PIN = "12a4"
	if err := s.Set("447700900102", bad); err == nil {
		t.Fatal("invalid PIN accepted")
	}
	v := d
	v.Forwarding.Unconditional = "+447700900103"
	v.OIR = "permanent"
	if err := s.Set("447700900102", v); err != nil {
		t.Fatal(err)
	}
	s2, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	got, explicit := s2.Get("447700900102", d)
	if !explicit || got.Forwarding.Unconditional != "+447700900103" || got.OIR != "permanent" {
		t.Fatalf("reloaded: %+v (explicit %v)", got, explicit)
	}
	if _, explicit := s2.Get("447700900199", d); explicit {
		t.Fatal("unknown subscriber reported as explicit")
	}
}

func TestMailboxes(t *testing.T) {
	mb, err := OpenMailboxes(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	changes := make(chan string, 8)
	mb.OnChange = func(k string) { changes <- k }
	clip := mrf.Audio{Rate: 8000, PCM: make([]int16, 16000)}
	if err := mb.Add("447700900102", Message{From: "+447700900101", Received: time.Now()}, clip, 1); err != nil {
		t.Fatal(err)
	}
	if err := mb.Add("447700900102", Message{From: "+447700900101", Received: time.Now()}, clip, 1); err == nil {
		t.Fatal("a full mailbox took another message")
	}
	msgs := mb.List("447700900102")
	if len(msgs) != 1 || !msgs[0].New || msgs[0].Seconds != 2 {
		t.Fatalf("messages: %+v", msgs)
	}
	if a, err := mb.Audio("447700900102", msgs[0].ID); err != nil || len(a.PCM) != 16000 {
		t.Fatalf("audio: %v (%d samples)", err, len(a.PCM))
	}
	mb.MarkHeard("447700900102", msgs[0].ID)
	if n, o := mb.Counts("447700900102"); n != 0 || o != 1 {
		t.Fatalf("counts %d/%d", n, o)
	}
	if _, err := mb.Audio("447700900102", "../../etc/passwd"); err == nil {
		t.Fatal("path traversal in a message id")
	}
	if err := mb.Delete("447700900102", msgs[0].ID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		select {
		case k := <-changes:
			if k != "447700900102" {
				t.Fatalf("change for %q", k)
			}
		case <-time.After(time.Second):
			t.Fatalf("change %d not signalled", i)
		}
	}
	if got := MessageSummary("sip:+447700900102@ims.example.org", 2, 5); !strings.Contains(got, "Messages-Waiting: yes") || !strings.Contains(got, "Voice-Message: 2/5 (0/0)") {
		t.Fatalf("summary:\n%s", got)
	}
}

func TestActions(t *testing.T) {
	for _, body := range []string{`{"actions":[{"say":"hi"},{"gather":{"max_digits":2}}]}`, `[{"say":"hi"},{"gather":{"max_digits":2}}]`} {
		a, err := parseActions([]byte(body))
		if err != nil || len(a) != 2 {
			t.Fatalf("%s: %v %v", body, a, err)
		}
		if v, arg := a[0].verb(); v != "say" || stringArg(arg, "text") != "hi" {
			t.Fatalf("first action %s %s", v, arg)
		}
	}
	m := &sip.Message{Method: sip.MethodInfo}
	m.SetBody("application/dtmf-relay", []byte("Signal=5\r\nDuration=160\r\n"))
	if d, ok := infoDigit(m); !ok || d != '5' {
		t.Fatalf("INFO digit %q %v", d, ok)
	}
}

// TestSpeech: a POST/JSON synthesiser (the shape of Lodestar's TTS
// service) is called once per text; the result is cached.
func TestSpeech(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var req struct{ Text, Voice string }
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&req) != nil || req.Text != `Say "hello"` || req.Voice != "bf_emma" {
			http.Error(w, "bad request", 400)
			return
		}
		w.Header().Set("Content-Type", "audio/wav")
		_, _ = w.Write(mrf.Audio{Rate: 24000, PCM: make([]int16, 24000)}.WAV())
	}))
	defer srv.Close()
	v := NewVoice(t.TempDir())
	v.Configure("", config.TTS{URL: srv.URL + "/synth", Method: "POST", Body: `{"text": {text}, "voice": {voice}}`, Voice: "bf_emma", Timeout: config.D(5 * time.Second)})
	for i := 0; i < 2; i++ {
		a, err := v.Speak(context.Background(), `Say "hello"`)
		if err != nil || a.Rate != 24000 || len(a.PCM) != 24000 {
			t.Fatalf("speech: %v (%d Hz, %d samples)", err, a.Rate, len(a.PCM))
		}
	}
	if calls != 1 {
		t.Fatalf("the synthesiser was called %d times", calls)
	}
	if _, err := NewVoice(t.TempDir()).Render(context.Background(), "x", "text"); !errors.Is(err, ErrNoSpeech) {
		t.Fatalf("without a synthesiser: %v", err)
	}
}
