package smsc

import (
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

// queueText puts a one-part text for number in the queue, due now.
func (ts *testServer) queueText(number, s string) *qmsg {
	ts.t.Helper()
	now := time.Now()
	p, err := sms.EncodePart(s, 0, nil)
	if err != nil {
		ts.t.Fatal(err)
	}
	m := &qmsg{ID: newID(), To: number, From: testSender, Created: now, Next: now, Expires: now.Add(72 * time.Hour),
		Parts: []qpart{{TPDU: sms.NewDeliver(sms.Number(testSender), 0, p, now.UTC()).Bytes()}}}
	if err := ts.q.add(m); err != nil {
		ts.t.Fatal(err)
	}
	return m
}

func (ts *testServer) start() {
	stop := make(chan struct{})
	ts.t.Cleanup(func() {
		close(stop)
		// Workers end at once, each saving its message: the queue's
		// directory is removed only after they have.
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
			if _, sending := ts.q.depth(); sending == 0 {
				return
			}
		}
	})
	go ts.q.run(stop)
}

// TestQueueBacklog: a large backlog for one handset (here 20000 messages
// it is not taking) costs the scheduler no more than one message does,
// and never keeps the queue's lock from everything else; it was sorted
// whole under the lock at every pass, for most of a second at a time
// (MSG-04).
func TestQueueBacklog(t *testing.T) {
	if testing.Short() {
		t.Skip("20000 messages")
	}
	ts := newTestServer(t, func(cfg *config.Config) { cfg.SMS.Queue.Retry = []config.Duration{{Duration: time.Hour}} })
	var sent atomic.Int64
	ts.reply = func(*sip.Message) int { sent.Add(1); return 480 }
	for i := range 20000 {
		ts.queueText("447700900123", "backlog "+string(rune('a'+i%26)))
	}
	ts.start()
	var worst time.Duration
	for end := time.Now().Add(1500 * time.Millisecond); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		t0 := time.Now()
		ts.q.depth()
		worst = max(worst, time.Since(t0))
	}
	if worst > 100*time.Millisecond {
		t.Fatalf("the queue's lock was held for %v", worst)
	}
	// The handset is tried once, for its oldest message, and then left
	// alone until the retry is due.
	if n := sent.Load(); n != 1 {
		t.Fatalf("%d attempts", n)
	}
}

// TestQueueBoundedSending: no more handsets are sent to at once than
// sms.queue.max_sending allows; every message went at once before, each
// with its own goroutine (MSG-04).
func TestQueueBoundedSending(t *testing.T) {
	ts := newTestServer(t, func(cfg *config.Config) {
		cfg.SMS.Queue.MaxSending = 4
		cfg.SMS.Queue.Retry = []config.Duration{{Duration: time.Hour}}
	})
	var inflight, most, sent atomic.Int64
	ts.reply = func(*sip.Message) int {
		n := inflight.Add(1)
		for {
			m := most.Load()
			if n <= m || most.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		inflight.Add(-1)
		sent.Add(1)
		return 480
	}
	for i := range 40 {
		ts.queueText("4477009002"+string(rune('0'+i/10))+string(rune('0'+i%10)), "hi")
	}
	ts.start()
	eventually(t, "every handset to be tried", func() bool { return sent.Load() == 40 })
	if m := most.Load(); m > 4 {
		t.Fatalf("%d handsets were sent to at once", m)
	}
}

// TestQueueInOrder: a handset's messages go oldest first. One that
// arrives while an older one waits for a retry does not overtake it, and
// brings the retry forward (as soon as the first retry interval allows)
// rather than waiting behind it for the next scheduled time (MSG-04).
func TestQueueInOrder(t *testing.T) {
	ts := newTestServer(t, func(cfg *config.Config) {
		cfg.SMS.Queue.Retry = []config.Duration{{Duration: 300 * time.Millisecond}, {Duration: time.Hour}}
	})
	var mu sync.Mutex
	tries := 0
	ts.reply = func(*sip.Message) int {
		mu.Lock()
		defer mu.Unlock()
		tries++
		return 480
	}
	a := ts.queueText("447700900123", "first")
	ts.start()
	eventually(t, "two attempts", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return tries == 2
	})
	// The next retry is an hour away. The handset is back, unknown to the
	// server, and another message comes.
	got := ts.handsets()
	ts.queueText("447700900123", "second")
	eventually(t, "both messages", func() bool { return len(got()) == 2 })
	if g := got(); g[0] != "447700900123: first" || g[1] != "447700900123: second" {
		t.Fatalf("delivered %q", g)
	}
	if sum, _ := ts.q.summary(a.ID); sum.State != "delivered" {
		t.Fatalf("first: %+v", sum)
	}
}

// threeParts is a text that goes as three parts, whose texts are the a's,
// the b's and "end": a part of a concatenated message holds 153
// characters of the GSM 7-bit alphabet (TS 23.040 §9.2.3.24.1).
var threeParts = strings.Repeat("a", 153) + strings.Repeat("b", 153) + "end"

// partOf is the part of a concatenated message that a MESSAGE from the
// server carries (zero for none), and its text.
func partOf(m *sip.Message) (sms.Concat, string) {
	rp, err := sms.ParseRP(m.Body)
	if err != nil {
		return sms.Concat{}, "?"
	}
	d, err := sms.ParseDeliver(rp.UserData)
	if err != nil {
		return sms.Concat{}, "?"
	}
	ud, err := d.UserData()
	if err != nil {
		return sms.Concat{}, "?"
	}
	c, _ := ud.Header.Concat()
	return c, ud.Text
}

// TestQueueLongText: a text from the API or from the network that goes
// as several parts reaches the handset whole, a part to a MESSAGE and in
// order, the next as soon as one is delivered, all in one attempt. Every
// test queued one-part messages (MSG-V1).
func TestQueueLongText(t *testing.T) {
	const number = "447700900123"
	for _, source := range []string{"api", "network"} {
		t.Run(source, func(t *testing.T) {
			ts := newTestServer(t, nil)
			got := ts.handsets()
			var err error
			if source == "api" {
				_, _, err = ts.q.fromAPI(ts.conf.Load(), "447700900002", number, threeParts, "")
			} else {
				err = ts.Notice("Voicemail", number, threeParts)
			}
			queued := ts.queued()
			if err != nil || len(queued) != 1 || len(queued[0].Parts) != 3 {
				t.Fatalf("%d messages queued: %v", len(queued), err)
			}
			id := queued[0].ID
			ts.start()
			eventually(t, "the whole text", func() bool {
				sum, _ := ts.q.summary(id)
				return sum.State != "queued"
			})
			want := []string{number + ": " + strings.Repeat("a", 153), number + ": " + strings.Repeat("b", 153), number + ": end"}
			if g := got(); !slices.Equal(g, want) {
				t.Fatalf("the handset got %q", g)
			}
			ts.mu.Lock()
			var first sms.Concat
			for i, m := range ts.sent {
				c, _ := partOf(m)
				if i == 0 {
					first = c
				}
				if c.Parts != 3 || c.Seq != i+1 || c.Ref != first.Ref {
					t.Errorf("MESSAGE %d carried part %+v", i+1, c)
				}
			}
			ts.mu.Unlock()
			if sum, _ := ts.q.summary(id); sum.State != "delivered" || sum.Parts != 3 || sum.Delivered != 3 || sum.Attempts != 1 {
				t.Fatalf("%+v", sum)
			}
		})
	}
}

// TestQueueLongTextResumes: when a part of a long text is not delivered,
// the next attempt goes on from that part. The parts already delivered
// are not sent again, after a restart either, and each attempt counts
// once however many parts it sent (MSG-V1).
func TestQueueLongTextResumes(t *testing.T) {
	ts := newTestServer(t, func(cfg *config.Config) { cfg.SMS.Queue.Retry = []config.Duration{{Duration: time.Hour}} })
	const number = "447700900123"
	var mu sync.Mutex
	var sent []int // the part each MESSAGE carried, in order
	refused := false
	ts.reply = func(m *sip.Message) int {
		c, _ := partOf(m)
		mu.Lock()
		sent = append(sent, c.Seq)
		away := c.Seq == 2 && !refused
		refused = refused || away
		mu.Unlock()
		if away {
			return 480 // out of reach for a moment
		}
		return ts.takes(m)
	}
	id, _, err := ts.q.fromAPI(ts.conf.Load(), "447700900002", number, threeParts, "")
	if err != nil {
		t.Fatal(err)
	}
	ts.start()
	eventually(t, "the second part's retry", func() bool { return ts.counted("mt/retry") == 1 })
	if sum, _ := ts.q.summary(id); sum.State != "queued" || sum.Delivered != 1 || sum.Attempts != 1 || sum.Error != "SIP 480" {
		t.Fatalf("after the second part failed: %+v", sum)
	}
	// What is stored says so too: a restart, or another node taking the
	// message over, goes on from the second part.
	stored, err := openQueue(ts.q.dir, nil, ts.SMSC)
	if err != nil {
		t.Fatal(err)
	}
	if m := stored.msgs[id]; m == nil || !m.Parts[0].Done || m.Parts[1].Done || m.Parts[2].Done {
		t.Fatalf("stored: %+v", m)
	}
	// The retry is an hour away; the handset registers again.
	ts.q.wake(number, false)
	eventually(t, "the whole text", func() bool {
		sum, _ := ts.q.summary(id)
		return sum.State != "queued"
	})
	mu.Lock()
	defer mu.Unlock()
	if want := []int{1, 2, 2, 3}; !slices.Equal(sent, want) {
		t.Fatalf("parts sent %v, want %v", sent, want)
	}
	if sum, _ := ts.q.summary(id); sum.State != "delivered" || sum.Delivered != 3 || sum.Attempts != 2 {
		t.Fatalf("%+v", sum)
	}
}

// TestQueueRestartSpread: messages found on disk at start are spread over
// a short time rather than all sent in the same instant.
func TestQueueRestartSpread(t *testing.T) {
	ts := newTestServer(t, nil)
	for range 500 {
		ts.queueText("447700900123", "x")
	}
	before := time.Now()
	q, err := openQueue(ts.q.dir, nil, ts.SMSC)
	if err != nil {
		t.Fatal(err)
	}
	after := time.Now()
	first, last := after.Add(time.Hour), time.Time{}
	for _, m := range q.msgs {
		if m.Next.Before(before) {
			t.Fatalf("due before the start: %v", m.Next)
		}
		first, last = minTime(first, m.Next), maxTime(last, m.Next)
	}
	if spread := last.Sub(first); spread < 100*time.Millisecond || last.After(after.Add(time.Second+100*time.Millisecond)) {
		t.Fatalf("due from %v to %v after the start", first.Sub(before), last.Sub(before))
	}
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
