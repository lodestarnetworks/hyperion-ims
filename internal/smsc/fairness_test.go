package smsc

import (
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sms"
)

// numberOf is the handset a MESSAGE from the server is for.
func numberOf(m *sip.Message) string {
	return strings.TrimPrefix(strings.SplitN(m.RequestURI, "@", 2)[0], "sip:+")
}

// takes makes a handset take a MESSAGE and acknowledge the message in it.
func (ts *testServer) takes(m *sip.Message) int {
	rp, err := sms.ParseRP(m.Body)
	if err != nil {
		return 400
	}
	ts.reportLocal(numberOf(m), &sms.RP{Type: sms.RPAckMS, Ref: rp.Ref})
	return 202
}

// shortHold makes a worker give up its sending slot after d.
func shortHold(t *testing.T, d time.Duration) {
	hold := sendHold
	sendHold = d
	t.Cleanup(func() { sendHold = hold })
}

// TestQueueSilentHandsets: handsets that take a MESSAGE and never send
// their report, or that do not answer it at all, hold up the others only
// briefly. With every sending slot taken by them, a handset that answers
// waited for their whole attempts: up to 32 s for the answer and 45 s more
// for the report in production (SMS-2).
func TestQueueSilentHandsets(t *testing.T) {
	shortHold(t, 50*time.Millisecond)
	ts := newTestServer(t, func(cfg *config.Config) {
		cfg.SMS.Queue.MaxSending = 2
		cfg.SMS.Queue.Retry = []config.Duration{{Duration: time.Hour}}
		cfg.SMS.Queue.ReportTimeout = config.D(3 * time.Second)
	})
	const reachable = "447700900300"
	start := time.Now()
	var took atomic.Int64
	ts.reply = func(m *sip.Message) int {
		switch numberOf(m) {
		case reachable:
			took.Store(int64(time.Since(start)))
			return ts.takes(m)
		case "447700900301", "447700900302":
			time.Sleep(3 * time.Second) // no answer from the handset
			return 408
		}
		return 202 // taken, and never a report
	}
	for _, n := range []string{"447700900301", "447700900302", "447700900303", "447700900304"} {
		ts.queueText(n, "x")
	}
	time.Sleep(5 * time.Millisecond)
	ts.queueText(reachable, "hello")
	ts.start()
	eventually(t, "the reachable handset's message", func() bool { return ts.q.delivered.Load() == 1 })
	if d := time.Duration(took.Load()); d > time.Second {
		t.Fatalf("the reachable handset's message went after %v", d)
	}
	eventually(t, "the silent handsets alone being sent to", func() bool {
		_, sending := ts.q.depth()
		return sending == 4
	})
}

// textOf is the text of the SMS-DELIVER in a MESSAGE from the server.
func textOf(m *sip.Message) string {
	rp, err := sms.ParseRP(m.Body)
	if err != nil {
		return "?"
	}
	d, err := sms.ParseDeliver(rp.UserData)
	if err != nil {
		return "?"
	}
	ud, err := d.UserData()
	if err != nil {
		return "?"
	}
	return ud.Text
}

// queuePart puts a one-part text from sender for number in the queue, due
// now, with a concatenation header when c is not nil.
func (ts *testServer) queuePart(sender, number, s string, c *sms.Concat) *qmsg {
	ts.t.Helper()
	now := time.Now()
	p, err := sms.EncodePart(s, 0, c)
	if err != nil {
		ts.t.Fatal(err)
	}
	m := &qmsg{ID: newID(), To: number, From: sender, Created: now, Next: now, Expires: now.Add(time.Hour),
		Parts: []qpart{{TPDU: sms.NewDeliver(sms.Number(sender), 0, p, now.UTC()).Bytes()}}}
	if err := ts.q.add(m); err != nil {
		ts.t.Fatal(err)
	}
	time.Sleep(time.Millisecond) // the next is younger
	return m
}

// TestQueueHeadFailing: a message that keeps failing on its own while its
// handset is reachable (the handset takes the MESSAGE and never reports
// on it, or a node refuses that one message) holds back the later ones
// for the handset for two attempts only, and is then tried on its own
// schedule; every later message waited behind it until it expired, up to
// 7 days (SMS-3). A handset that is away (480) still holds back all its
// messages, which are tried once each retry rather than once a message.
func TestQueueHeadFailing(t *testing.T) {
	for _, tc := range []struct {
		name string
		bad  func(m *sip.Message) int
	}{
		{"no report", func(*sip.Message) int { return 202 }},
		{"SIP 420", func(*sip.Message) int { return 420 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := newTestServer(t, func(cfg *config.Config) {
				cfg.SMS.Queue.Retry = []config.Duration{{Duration: 50 * time.Millisecond}, {Duration: time.Hour}}
				cfg.SMS.Queue.ReportTimeout = config.D(100 * time.Millisecond)
			})
			var mu sync.Mutex
			var got []string
			ts.reply = func(m *sip.Message) int {
				if text := textOf(m); text != "stuck" {
					mu.Lock()
					got = append(got, text)
					mu.Unlock()
					return ts.takes(m)
				}
				return tc.bad(m)
			}
			stuck := ts.queuePart(testSender, "447700900123", "stuck", nil)
			ts.queuePart(testSender, "447700900123", "later", nil)
			ts.start()
			eventually(t, "the later message", func() bool {
				mu.Lock()
				defer mu.Unlock()
				return len(got) == 1
			})
			if sum, _ := ts.q.summary(stuck.ID); sum.State != "queued" || sum.Attempts != 2 {
				t.Fatalf("the failing message: %+v", sum)
			}
		})
	}

	ts := newTestServer(t, func(cfg *config.Config) { cfg.SMS.Queue.Retry = []config.Duration{{Duration: 50 * time.Millisecond}} })
	var tries atomic.Int64
	ts.reply = func(*sip.Message) int { tries.Add(1); return 480 }
	ts.queuePart(testSender, "447700900123", "first", nil)
	ts.queuePart(testSender, "447700900123", "second", nil)
	ts.start()
	time.Sleep(400 * time.Millisecond)
	if n := tries.Load(); n < 3 || n > 12 {
		t.Fatalf("%d attempts in 400 ms at 50 ms a retry", n)
	}
	ts.q.mu.Lock()
	second := ts.q.dests["447700900123"].msgs[1]
	ts.q.mu.Unlock()
	if sum, _ := ts.q.summary(second.ID); sum.Attempts != 0 {
		t.Fatalf("a message behind one for a handset that is away was tried: %+v", sum)
	}
}

// TestQueueHeadFailingParts: the parts of a concatenated message still go
// in order when its first part keeps failing and the messages after it go
// ahead of it, a part that comes later included.
func TestQueueHeadFailingParts(t *testing.T) {
	ts := newTestServer(t, func(cfg *config.Config) {
		cfg.SMS.Queue.Retry = []config.Duration{{Duration: 50 * time.Millisecond}, {Duration: 300 * time.Millisecond}}
		cfg.SMS.Queue.ReportTimeout = config.D(100 * time.Millisecond)
	})
	var mu sync.Mutex
	var got []string
	ignored := 0
	ts.reply = func(m *sip.Message) int {
		mu.Lock()
		defer mu.Unlock()
		text := textOf(m)
		if text == "one" && ignored < 2 {
			ignored++
			return 202 // taken, and never a report
		}
		got = append(got, text)
		return ts.takes(m)
	}
	const other = "447700900002"
	ts.queuePart(other, "447700900123", "one", &sms.Concat{Ref: 7, Parts: 3, Seq: 1})
	ts.queuePart(other, "447700900123", "two", &sms.Concat{Ref: 7, Parts: 3, Seq: 2})
	ts.queuePart(testSender, "447700900123", "unrelated", nil)
	ts.start()
	eventually(t, "the unrelated message", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(got) == 1
	})
	ts.queuePart(other, "447700900123", "three", &sms.Concat{Ref: 7, Parts: 3, Seq: 3})
	eventually(t, "every message", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(got) == 4
	})
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"unrelated", "one", "two", "three"}; !slices.Equal(got, want) {
		t.Fatalf("delivered %q, want %q", got, want)
	}
}

// TestQueueRefusedForGood: a MESSAGE refused as malformed (400) or too
// large (413), or by a node that does not implement MESSAGE (501), would
// be refused again: the message fails at once (RFC 3261 §21.4) rather
// than being tried until it expires.
func TestQueueRefusedForGood(t *testing.T) {
	for _, code := range []int{400, 413, 501} {
		ts := newTestServer(t, nil)
		ts.reply = func(*sip.Message) int { return code }
		m := ts.queueOne("447700900123")
		ts.q.deliver(m, nil)
		if sum, ok := ts.q.summary(m.ID); !ok || sum.State != "failed" {
			t.Fatalf("SIP %d: %+v", code, sum)
		}
	}
}

// TestQueueWaitingCapped: no more than ten times sms.queue.max_sending
// destinations wait for their handsets without a slot; past that a worker
// keeps its slot while it waits, and the queue sends to no new handset.
func TestQueueWaitingCapped(t *testing.T) {
	shortHold(t, 50*time.Millisecond)
	ts := newTestServer(t, func(cfg *config.Config) {
		cfg.SMS.Queue.MaxSending = 1
		cfg.SMS.Queue.Retry = []config.Duration{{Duration: time.Hour}}
		cfg.SMS.Queue.ReportTimeout = config.D(time.Second)
	})
	var mu sync.Mutex
	sent := map[string]bool{}
	ts.reply = func(m *sip.Message) int {
		mu.Lock()
		sent[numberOf(m)] = true
		mu.Unlock()
		return 202 // taken, and never a report
	}
	for i := range 12 {
		ts.queueText("4477009003"+string(rune('0'+i/10))+string(rune('0'+i%10)), "x")
	}
	ts.start()
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(sent)
	}
	eventually(t, "eleven handsets sent to", func() bool { return count() == 11 })
	time.Sleep(200 * time.Millisecond)
	ts.q.mu.Lock()
	active, waiting := ts.q.active, ts.q.waiting
	ts.q.mu.Unlock()
	if n := count(); n != 11 || active != 1 || waiting != 10 {
		t.Fatalf("%d sent to, %d with a slot, %d waiting", n, active, waiting)
	}
	eventually(t, "the twelfth after a report timed out", func() bool { return count() == 12 })
}

// logLines keeps what a test server logs, for the test to read while the
// workers write.
type logLines struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

// count is how many times s was logged.
func (l *logLines) count(s string) int {
	return strings.Count(l.String(), s)
}

func (l *logLines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

// TestQueueWaitingFull: a worker that finds as many destinations waiting
// for their handsets without a slot as may (ten times
// sms.queue.max_sending) keeps its own slot, and that is counted
// (mt/waiting_full) each time and logged at most every ten minutes. The
// limit was reached unseen: the queue started fewer deliveries, and
// nothing showed why (MSG-V2).
func TestQueueWaitingFull(t *testing.T) {
	ts := newTestServer(t, func(cfg *config.Config) {
		cfg.SMS.Queue.MaxSending = 2
		cfg.SMS.Queue.Retry = []config.Duration{{Duration: time.Hour}}
		cfg.SMS.Queue.ReportTimeout = config.D(time.Minute)
	})
	var logged logLines
	ts.Log = slog.New(slog.NewTextHandler(&logged, nil))
	ts.reply = func(*sip.Message) int { return 202 } // taken, and never a report
	slots := func() (active, waiting int) {
		ts.q.mu.Lock()
		defer ts.q.mu.Unlock()
		return ts.q.active, ts.q.waiting
	}
	for i := range 20 {
		ts.queueText(fmt.Sprintf("4477009004%02d", i), "x")
	}
	ts.start()
	eventually(t, "twenty handsets waiting", func() bool {
		_, waiting := slots()
		return waiting == 20
	})
	if n := ts.counted("mt/waiting_full"); n != 0 {
		t.Fatalf("counted %d times with room to wait", n)
	}
	// Two more: their workers find the limit reached, and keep their slots.
	ts.queueText("447700900420", "x")
	ts.queueText("447700900421", "x")
	eventually(t, "the limit counted for both", func() bool { return ts.counted("mt/waiting_full") >= 2 })
	if active, waiting := slots(); active != 2 || waiting != 20 {
		t.Fatalf("%d with a slot, %d waiting", active, waiting)
	}
	if n := ts.M.SMS.With("mt", "waiting_full").Value(); n < 2 {
		t.Fatalf("ims_sms_total{kind=mt,result=waiting_full} is %d", n)
	}
	if n := logged.count("sms.queue.max_sending"); n != 1 {
		t.Fatalf("the limit was logged %d times: %s", n, &logged)
	}
}
