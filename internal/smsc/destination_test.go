package smsc

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sms"
)

// TestSubmitDestinationE164: handsets send a number as it was typed or
// saved, national ones with the type of number unknown or national. The
// server queues every message for the international number the network
// knows the subscriber by (and a registration wakes), never for
// sip:+07700900123 (MSG-03).
func TestSubmitDestinationE164(t *testing.T) {
	for _, tc := range []struct {
		da   sms.Address
		want string
	}{
		{sms.Address{TON: sms.TONUnknown, NPI: 1, Value: "07700900123"}, "447700900123"},
		{sms.Address{TON: sms.TONUnknown, NPI: 1, Value: "00447700900123"}, "447700900123"},
		{sms.Address{TON: sms.TONUnknown, NPI: 1, Value: "447700900123"}, "447700900123"},
		{sms.Address{TON: sms.TONNational, NPI: 1, Value: "07700900123"}, "447700900123"},
		{sms.Address{TON: sms.TONNational, NPI: 1, Value: "7700900123"}, "447700900123"},
		{sms.Address{TON: sms.TONInternational, NPI: 1, Value: "447700900123"}, "447700900123"},
	} {
		ts := newTestServer(t, nil)
		ts.submit(5, text(9, tc.da, "hi"))
		ts.acked(5)
		q := ts.queued()
		if len(q) != 1 || q[0].To != tc.want {
			t.Fatalf("TP-DA %+v: queued %d, for %q; want %q", tc.da, len(q), func() string {
				if len(q) == 0 {
					return ""
				}
				return q[0].To
			}(), tc.want)
		}
		if u := ts.conf.Load().handsetURI(q[0].To); u != "sip:+"+tc.want+"@"+ts.conf.Load().domain {
			t.Fatalf("delivered to %s", u)
		}
	}
}

// TestSubmitRoutesSeeNumberAsSent: routes match the destination as the
// handset sent it (digits without '+'), and a webhook gets it so in 'to',
// as before the server knew the international form: route expressions and
// services written for it keep working. The international number the
// network knows the subscriber by is the webhook field 'to_e164', and what
// a message is queued for. A route that bars a number covers each form a
// handset may send it in (SMS-4).
func TestSubmitRoutesSeeNumberAsSent(t *testing.T) {
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, string(b))
		mu.Unlock()
	}))
	defer srv.Close()
	ts := newTestServer(t, func(cfg *config.Config) {
		cfg.SMS.Routes = []config.SMSRoute{
			{Name: "emergency", To: "^(999|112|911)$", Action: "reject"},
			{Name: "barred", To: "^(0|0044|44)7700900199$", Action: "reject", Cause: sms.CauseBarred},
			{Name: "national", To: "^0", Action: "webhook", URL: srv.URL, Fields: []string{"to", "to_e164"}},
			{Name: "deliver", Action: "deliver"},
		}
	})
	for i, da := range []string{"07700900199", "00447700900199", "+447700900199"} {
		ts.submit(byte(i), text(byte(i), sms.Number(da), "x"))
		ts.refused(byte(i), sms.CauseBarred)
	}
	ts.submit(4, text(4, sms.Number("999"), "help"))
	ts.refused(4, sms.CauseTransferRejected)
	ts.submit(5, text(5, sms.Number("07700900123"), "hi"))
	ts.acked(5)
	ts.submit(6, text(6, sms.Number("+447700900123"), "hi"))
	ts.acked(6)
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"to=07700900123&to_e164=447700900123"}; !slices.Equal(got, want) {
		t.Fatalf("the national route's service got %q, want %q", got, want)
	}
	if q := ts.queued(); len(q) != 1 || q[0].To != "447700900123" {
		t.Fatalf("queued %+v", q)
	}
}

// TestSubmitOffNet: a message for a number the network knows to be
// another's (routing.on_net, or the routing directory) is refused at once
// with RP-Cause 1: nothing could ever deliver it, and an RP-ACK would tell
// the sender it was sent. Without anything to go on, or with
// sms.queue.off_net: queue, it is queued as before.
func TestSubmitOffNet(t *testing.T) {
	ts := newTestServer(t, nil)
	ts.submit(1, text(1, sms.Number("+33612345678"), "bonjour"))
	ts.refused(1, sms.CauseUnassignedNumber)
	ts.submit(2, text(2, sms.Number("0033612345678"), "bonjour"))
	ts.refused(2, sms.CauseUnassignedNumber)
	ts.submit(3, text(3, sms.Number("07700900123"), "hi"))
	ts.acked(3)
	// Short codes are the routes' business, wherever they lead.
	ts.submit(4, text(4, sms.Number("2580"), "info"))
	ts.acked(4)
	if q := ts.queued(); len(q) != 2 || q[0].To != "447700900123" || q[1].To != "2580" {
		t.Fatalf("queued %+v", q)
	}
	if ts.counted("mo/off_net") != 2 {
		t.Fatalf("counts %v", ts.st.counts)
	}

	for name, tweak := range map[string]func(*config.Config){
		"off_net queue":        func(cfg *config.Config) { cfg.SMS.Queue.OffNet = "queue" },
		"no on-net prefixes":   func(cfg *config.Config) { cfg.Routing.OnNet = nil },
		"directory unreadable": func(cfg *config.Config) { cfg.Routing.OnNet, cfg.Routing.IMSDirectory = nil, true },
	} {
		ts := newTestServer(t, tweak)
		ts.submit(4, text(4, sms.Number("+33612345678"), "bonjour"))
		ts.acked(4)
		if q := ts.queued(); len(q) != 1 || q[0].To != "33612345678" {
			t.Fatalf("%s: queued %+v", name, q)
		}
	}
}

// TestUndeliverableIsFinal: a destination that answers that it cannot
// take the message (415, 488, 606) or has no subscriber (404, 604) is not
// tried again until the message expires; one that is away (480) is.
func TestUndeliverableIsFinal(t *testing.T) {
	for _, code := range []int{404, 415, 488, 604, 606, 480} {
		ts := newTestServer(t, nil)
		ts.reply = func(*sip.Message) int { return code }
		m := ts.queueOne("447700900123")
		ts.q.deliver(m, nil)
		sum, ok := ts.q.summary(m.ID)
		want := "failed"
		if code == 480 {
			want = "queued"
		}
		if !ok || sum.State != want {
			t.Fatalf("SIP %d: %+v, want %s", code, sum, want)
		}
	}
}
