package smsc

import (
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sms"
)

// testSender is the handset whose messages the test server takes.
const testSender = "447700900001"

// testServer is an SMS server with its queue in a temporary directory and
// no SIP: the MESSAGEs it sends to handsets are kept in sent and answered
// with the status reply gives (202 when reply is nil).
type testServer struct {
	*SMSC
	t     *testing.T
	mu    sync.Mutex
	sent  []*sip.Message
	reply func(m *sip.Message) int
}

// newTestServer starts from the default configuration with the on-net
// prefix 4477009 (as the lab and the app tests use), changed by tweak.
func newTestServer(t *testing.T, tweak func(cfg *config.Config)) *testServer {
	t.Helper()
	cfg := config.Default()
	cfg.SMS.Enabled = true
	cfg.Routing.OnNet = []string{"4477009"}
	if tweak != nil {
		tweak(cfg)
	}
	cfg.ApplyDefaults()
	env := core.NewEnv(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, events.NewBus(100), nil)
	s := &SMSC{Env: env, stop: make(chan struct{}), client: &http.Client{Timeout: 2 * time.Second}}
	s.corr.init()
	s.Reconfigure(cfg)
	q, err := openQueue(t.TempDir(), nil, s)
	if err != nil {
		t.Fatal(err)
	}
	s.q = q
	ts := &testServer{SMSC: s, t: t}
	s.sendHook = func(m *sip.Message) int {
		ts.mu.Lock()
		ts.sent = append(ts.sent, m)
		reply := ts.reply
		ts.mu.Unlock()
		if reply != nil {
			return reply(m)
		}
		return 202
	}
	return ts
}

// submit gives the server an SMS-SUBMIT from the test sender, in an
// RP-DATA with the reference ref. The server's answer is in sent when it
// returns.
func (ts *testServer) submit(ref byte, sub *sms.Submit) {
	ts.submitFrom(testSender, ref, sub)
}

func (ts *testServer) submitFrom(sender string, ref byte, sub *sms.Submit) {
	sc := sms.Number("+447700900000")
	body := (&sms.RP{Type: sms.RPDataMS, Ref: ref, DA: &sc, UserData: sub.Bytes()}).Bytes()
	ts.handle(incoming{body: body, number: sender, uri: "sip:+" + sender + "@ims.example"})
}

// answer is the last relay message with reference ref the server sent the
// handset of number (nil for none).
func (ts *testServer) answer(number string, ref byte) *sms.RP {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	want := ts.conf.Load().handsetURI(number)
	for i := len(ts.sent) - 1; i >= 0; i-- {
		m := ts.sent[i]
		if m.RequestURI != want {
			continue
		}
		if rp, err := sms.ParseRP(m.Body); err == nil && rp.Ref == ref {
			return rp
		}
	}
	return nil
}

// refused checks the server answered the test sender's RP-DATA ref with
// an RP-ERROR of the cause.
func (ts *testServer) refused(ref, cause byte) {
	ts.t.Helper()
	ts.refusedFrom(testSender, ref, cause)
}

func (ts *testServer) refusedFrom(sender string, ref, cause byte) *sms.RP {
	ts.t.Helper()
	rp := ts.answer(sender, ref)
	if rp == nil || rp.Type != sms.RPErrorNet || rp.Cause != cause {
		ts.t.Fatalf("RP-DATA %d from %s: want RP-ERROR cause %d, got %+v", ref, sender, cause, rp)
	}
	return rp
}

// acked checks the server answered the test sender's RP-DATA ref with an
// RP-ACK.
func (ts *testServer) acked(ref byte) {
	ts.t.Helper()
	ts.ackedFrom(testSender, ref)
}

func (ts *testServer) ackedFrom(sender string, ref byte) {
	ts.t.Helper()
	rp := ts.answer(sender, ref)
	if rp == nil || rp.Type != sms.RPAckNet {
		ts.t.Fatalf("RP-DATA %d from %s: want RP-ACK, got %+v", ref, sender, rp)
	}
}

// queued lists the waiting messages, oldest first.
func (ts *testServer) queued() []*qmsg {
	ts.q.mu.Lock()
	defer ts.q.mu.Unlock()
	var out []*qmsg
	for _, m := range ts.q.msgs {
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b *qmsg) int { return a.Created.Compare(b.Created) })
	return out
}

// counted is one of the server's counts (kind/result).
func (ts *testServer) counted(key string) uint64 {
	ts.st.mu.Lock()
	defer ts.st.mu.Unlock()
	return ts.st.counts[key]
}

// queueOne puts a one-part text from the test sender for number in the
// queue, due now.
func (ts *testServer) queueOne(number string) *qmsg {
	ts.t.Helper()
	now := time.Now()
	p, err := sms.EncodePart("hello", 0, nil)
	if err != nil {
		ts.t.Fatal(err)
	}
	m := &qmsg{ID: newID(), To: number, From: testSender, Created: now, Next: now, Expires: now.Add(time.Hour),
		Parts: []qpart{{TPDU: sms.NewDeliver(sms.Number(testSender), 0, p, now.UTC()).Bytes()}}}
	if err := ts.q.add(m); err != nil {
		ts.t.Fatal(err)
	}
	return m
}

// handsets makes every handset take its messages (202, then an RP-ACK)
// and returns what each one got, in order, as "number: text".
func (ts *testServer) handsets() func() []string {
	var mu sync.Mutex
	var got []string
	ts.mu.Lock()
	ts.reply = func(m *sip.Message) int {
		number := strings.TrimPrefix(strings.SplitN(m.RequestURI, "@", 2)[0], "sip:+")
		rp, err := sms.ParseRP(m.Body)
		if err != nil {
			return 400
		}
		text := "?"
		if d, err := sms.ParseDeliver(rp.UserData); err == nil {
			if ud, err := d.UserData(); err == nil {
				text = ud.Text
			}
		}
		mu.Lock()
		got = append(got, number+": "+text)
		mu.Unlock()
		ts.reportLocal(number, &sms.RP{Type: sms.RPAckMS, Ref: rp.Ref})
		return 202
	}
	ts.mu.Unlock()
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(got)
	}
}

// eventually waits up to 10 s for ok.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// text is a one-part GSM 7-bit SMS-SUBMIT.
func text(mr byte, da sms.Address, s string) *sms.Submit {
	p, err := sms.EncodePart(s, 0, nil)
	if err != nil {
		panic(err)
	}
	return &sms.Submit{MR: mr, DA: da, DCS: p.DCS, UDHI: p.UDHI, UDL: p.UDL, UD: p.UD}
}
