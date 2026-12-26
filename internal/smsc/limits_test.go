package smsc

import (
	"errors"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sms"
)

// TestValidityCapped: a handset may ask for a message to wait 63 weeks
// (relative TP-VP 255), or until 2069 (absolute); it waits at most
// sms.queue.max_validity, 7 days by default. A shorter period it asks for
// is kept (MSG-06).
func TestValidityCapped(t *testing.T) {
	ts := newTestServer(t, nil)
	long := text(1, sms.Number("+447700900123"), "later")
	long.VPF, long.VP = sms.VPFRelative, []byte{255}
	ts.submit(1, long)
	ts.acked(1)
	short := text(2, sms.Number("+447700900124"), "soon")
	short.VPF, short.VP = sms.VPFRelative, []byte{11} // an hour
	ts.submit(2, short)
	ts.acked(2)
	q := ts.queued()
	if len(q) != 2 {
		t.Fatalf("%d queued", len(q))
	}
	if v := q[0].Expires.Sub(q[0].Created); v != 7*24*time.Hour {
		t.Fatalf("waits %v", v)
	}
	if v := q[1].Expires.Sub(q[1].Created); v != time.Hour {
		t.Fatalf("waits %v", v)
	}
}

// congested checks a refusal for congestion: RP-Cause 42, and an
// SMS-SUBMIT-REPORT saying the service centre is busy.
func (ts *testServer) congested(sender string, ref byte) {
	ts.t.Helper()
	rp := ts.refusedFrom(sender, ref, sms.CauseCongestion)
	if len(rp.UserData) < 2 || rp.UserData[1] != sms.FCSBusy {
		ts.t.Fatalf("RP-DATA %d: report % x", ref, rp.UserData)
	}
}

// TestQueueCaps: the messages waiting are capped for one handset, from
// one handset, and in all; past a cap a message is refused for
// congestion, and a full queue raises an alarm. Nothing limited them
// (MSG-06).
func TestQueueCaps(t *testing.T) {
	ts := newTestServer(t, func(cfg *config.Config) {
		cfg.SMS.Queue.MaxMessages = 6
		cfg.SMS.Queue.MaxPerSender = 4
		cfg.SMS.Queue.MaxPerDestination = 2
	})
	other := "447700900002"
	to := func(n string, mr byte) *sms.Submit { return text(mr, sms.Number("+"+n), "x") }
	// For one handset.
	ts.submit(1, to("447700900123", 1))
	ts.acked(1)
	ts.submit(2, to("447700900123", 2))
	ts.acked(2)
	ts.submit(3, to("447700900123", 3))
	ts.congested(testSender, 3)
	// From one handset.
	ts.submit(4, to("447700900124", 4))
	ts.acked(4)
	ts.submit(5, to("447700900125", 5))
	ts.acked(5)
	ts.submit(6, to("447700900126", 6))
	ts.congested(testSender, 6)
	// In all.
	ts.submitFrom(other, 7, to("447700900127", 7))
	ts.ackedFrom(other, 7)
	ts.submitFrom(other, 8, to("447700900128", 8))
	ts.ackedFrom(other, 8)
	ts.submitFrom(other, 9, to("447700900129", 9))
	ts.congested(other, 9)
	if _, _, err := ts.q.fromAPI(ts.conf.Load(), "Lodestar", "447700900130", "hi", ""); !errors.Is(err, errCongested) {
		t.Fatalf("API: %v", err)
	}
	if n := len(ts.queued()); n != 6 {
		t.Fatalf("%d queued", n)
	}
	if ev := ts.Events.Recent(10, "sms.queue_full", ""); len(ev) != 1 {
		t.Fatalf("%d alarms", len(ev))
	}
	// As messages go, there is room again.
	ts.q.mu.Lock()
	first := ts.q.dests["447700900123"].msgs[0]
	ts.q.mu.Unlock()
	ts.q.finish(first, "delivered", "")
	ts.submitFrom(other, 10, to("447700900123", 10))
	ts.ackedFrom(other, 10)
}

// TestNoticePastDestinationCap: messages that fill a handset's share of
// the queue (sms.queue.max_per_destination) do not keep out the network's
// own notices for it (a voicemail waiting); the total cap still bounds
// them, and messages from the API keep to the handset's share (SMS-8).
func TestNoticePastDestinationCap(t *testing.T) {
	ts := newTestServer(t, func(cfg *config.Config) {
		cfg.SMS.Queue.MaxMessages = 4
		cfg.SMS.Queue.MaxPerDestination = 2
	})
	for i := byte(1); i <= 2; i++ {
		ts.submit(i, text(i, sms.Number("+447700900123"), "junk"))
		ts.acked(i)
	}
	ts.submit(3, text(3, sms.Number("+447700900123"), "junk"))
	ts.congested(testSender, 3)
	if _, _, err := ts.q.fromAPI(ts.conf.Load(), "Service", "447700900123", "hi", ""); !errors.Is(err, errCongested) {
		t.Fatalf("API: %v", err)
	}
	for _, to := range []string{"447700900123", "+447700900123"} {
		if err := ts.Notice("Voicemail", to, "You have a new voicemail"); err != nil {
			t.Fatalf("notice: %v", err)
		}
	}
	if err := ts.Notice("Voicemail", "447700900123", "And another"); !errors.Is(err, errCongested) {
		t.Fatalf("a notice past the total cap: %v", err)
	}
	if n := len(ts.queued()); n != 4 {
		t.Fatalf("%d queued", n)
	}
}

// TestSenderRate: a handset gives the queue at most sms.queue.sender_rate
// messages a minute; past that it is refused for congestion (MSG-06).
func TestSenderRate(t *testing.T) {
	ts := newTestServer(t, func(cfg *config.Config) { cfg.SMS.Queue.SenderRate = 3 })
	for i := byte(1); i <= 3; i++ {
		ts.submit(i, text(i, sms.Number("+44770090012"+string('0'+rune(i))), "x"))
		ts.acked(i)
	}
	ts.submit(4, text(4, sms.Number("+447700900124"), "x"))
	ts.congested(testSender, 4)
	ts.submitFrom("447700900002", 5, text(5, sms.Number("+447700900125"), "x"))
	ts.ackedFrom("447700900002", 5)
}

// TestUnknownDestinationRemembered: once the network has said a number has
// no subscriber, messages for it are refused at once (RP-Cause 1) rather
// than each queued and tried, until it registers or an hour has passed
// (MSG-06).
func TestUnknownDestinationRemembered(t *testing.T) {
	ts := newTestServer(t, nil)
	ts.reply = func(*sip.Message) int { return 404 }
	m := ts.queueText("447700900123", "hello")
	ts.q.deliver(m, nil)
	ts.submit(1, text(1, sms.Number("+447700900123"), "again"))
	ts.refused(1, sms.CauseUnassignedNumber)
	if n := len(ts.queued()); n != 0 {
		t.Fatalf("%d queued", n)
	}
	// A refusal (403) says nothing of the number.
	ts.reply = func(*sip.Message) int { return 403 }
	m = ts.queueText("447700900124", "hello")
	ts.q.deliver(m, nil)
	ts.submit(2, text(2, sms.Number("+447700900124"), "again"))
	ts.acked(2)
	// It registered: its messages are taken again.
	ts.woke("447700900123", false)
	ts.submit(3, text(3, sms.Number("+447700900123"), "welcome"))
	ts.acked(3)
	// And the memory fades.
	ts.reply = func(*sip.Message) int { return 404 }
	m = ts.queueText("447700900125", "hello")
	ts.q.deliver(m, nil)
	ts.q.forget(time.Now().Add(2 * time.Hour))
	ts.submit(4, text(4, sms.Number("+447700900125"), "later"))
	ts.acked(4)
}
