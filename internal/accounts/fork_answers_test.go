package accounts

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// The tests here hand the accounts function's media handling a call's
// INVITE and the responses of its forks one by one, as the proxy does
// (watch, which notes the answer, runs before it): what passes the media
// anchor, and where the call's audio goes, does not depend on timing.

// forkAnswersAccounts is the function anchoring media at a relay on
// loopback, on ports lo to hi, with the core on 127.0.0.1.
func forkAnswersAccounts(t *testing.T, lo, hi int) *Accounts {
	t.Helper()
	relay, err := media.NewRelay([]media.Interface{{Bind: netip.MustParseAddr("127.0.0.1")}}, lo, hi, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, s := range relay.Sessions() {
			_, _ = relay.Delete(context.Background(), s.Key)
		}
	})
	cfg := &config.Config{}
	cfg.ApplyDefaults()
	cfg.Accounts.Media, cfg.Accounts.SRTP = "builtin", "off"
	eng := &proxy.Engine{}
	eng.SetCore([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	env := core.NewEnv(cfg, slog.New(slog.DiscardHandler), eng, nil, calls.NewTable(10, ""))
	env.SetAnchors(map[string]media.Anchor{"builtin": relay})
	a, err := New(env, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// forkAnswersInvite is a call's INVITE as the function took it from src,
// with the caller's tag and an offer (none when body is nil).
func forkAnswersInvite(callID, fromTag string, body []byte, src string) *proxy.Request {
	m := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:441632960761@voice.example",
		Headers: []sip.Header{{Name: sip.HdrFrom, Value: "<sip:441632960000@carrier.example>;tag=" + fromTag},
			{Name: sip.HdrTo, Value: "<sip:441632960761@voice.example>"}, {Name: sip.HdrCallID, Value: callID}, {Name: sip.HdrCSeq, Value: "1 INVITE"},
			{Name: sip.HdrSupported, Value: "100rel"}},
		Recv: &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort(src)}}
	if body != nil {
		m.SetBody("application/sdp", body)
	}
	return &proxy.Request{In: m, Out: m.Clone(), Ctx: context.Background()}
}

// forkAnswersReply is a response to an INVITE (r) in the dialog of a
// callee's tag, from src: a provisional one is sent reliably (RFC 3262).
func forkAnswersReply(r *proxy.Request, code int, tag string, body []byte, src string) *sip.Message {
	resp := sip.NewResponse(r.In, code, "", tag)
	resp.Recv = &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort(src)}
	if code < 200 {
		resp.Set(sip.HdrRequire, "100rel")
		resp.Set(sip.HdrRSeq, "1")
	}
	if body != nil {
		resp.SetBody("application/sdp", body)
	}
	return resp
}

func forkAnswersPort(c *net.UDPConn) int { return c.LocalAddr().(*net.UDPAddr).Port }

// forkAnswersQuiet reports whether nothing reaches a socket for a while.
func forkAnswersQuiet(c *net.UDPConn, d time.Duration) bool {
	buf := make([]byte, 2048)
	_ = c.SetReadDeadline(time.Now().Add(d))
	_, err := c.Read(buf)
	return err != nil
}

// TestEarlyAnswersOfForks (R11-ACC-EARLY-FORK): a call to an account rings
// two phones, and each answers the caller's offer in a reliable 183 (RFC
// 3262 §5), the second's passing the anchor after the first's. The first
// phone then answers with a 200 OK carrying no session description, which
// its 183 made unnecessary (RFC 3261 §13.3.1.4): the anchor takes that
// phone's early answer again, so the call's audio crosses it between the
// caller and that phone both ways, and none of it reaches the other
// phone. The same holds when the forks are two requests, to two accounts
// of a flexible alerting group, sharing the leg and its anchor.
func TestEarlyAnswersOfForks(t *testing.T) {
	a := forkAnswersAccounts(t, 44300, 44349)
	carrier, first, second := rtpConn(t, "127.0.0.1"), rtpConn(t, "127.0.0.4"), rtpConn(t, "127.0.0.5")
	for i, twoRequests := range []bool{false, true} {
		callID := []string{"early-forks@test", "early-forks-2@test"}[i]
		key := calls.Key("accounts", callID, "t")
		a.Calls.Start(&calls.Call{Key: key, CallID: callID, Function: "accounts", Leg: "term", FromTag: "carrier-tag"})
		offer := sdpPCMU("127.0.0.1", forkAnswersPort(carrier))
		r1 := forkAnswersInvite(callID, "carrier-tag", offer, "127.0.0.1:5060")
		if !a.media(r1, key, false, false, false) {
			t.Fatal("the call's media was not anchored")
		}
		r2 := r1 // the phones of one account: branches of one request
		if twoRequests {
			r2 = forkAnswersInvite(callID, "carrier-tag", offer, "127.0.0.1:5060")
			if !a.media(r2, key, false, false, false) {
				t.Fatal("the second fork's media was not anchored")
			}
			if !bytes.Equal(r1.Out.SDP(), r2.Out.SDP()) {
				t.Fatalf("the forks forward different offers:\n%s\n%s", r1.Out.SDP(), r2.Out.SDP())
			}
		}
		toRelay := sdpMediaAddr(t, r1.Out.SDP()) // where the phones send
		early := forkAnswersReply(r1, 183, "phone-1", sdpPCMU("127.0.0.4", forkAnswersPort(first)), "127.0.0.4:5062")
		r1.OnReply(nil, early)
		fromRelay := sdpMediaAddr(t, early.SDP()) // where the caller sends
		r2.OnReply(nil, forkAnswersReply(r2, 183, "phone-2", sdpPCMU("127.0.0.5", forkAnswersPort(second)), "127.0.0.5:5062"))
		a.Calls.Answer(key, "phone-1")
		ok := forkAnswersReply(r1, 200, "phone-1", nil, "127.0.0.4:5062")
		r1.OnReply(nil, ok)
		if len(ok.Body) != 0 {
			t.Errorf("round %d: the 200 OK was given a session description:\n%s", i, ok.Body)
		}
		for n := range 3 {
			seq := uint16(10*i + n)
			if !rtpOneWay(t, carrier, first, fromRelay, 0xC, seq) {
				t.Fatalf("round %d: packet %d from the caller did not reach the phone that answered", i, n)
			}
			if !rtpOneWay(t, first, carrier, toRelay, 0xD, seq) {
				t.Fatalf("round %d: packet %d from the phone that answered did not reach the caller", i, n)
			}
		}
		if !forkAnswersQuiet(second, 200*time.Millisecond) {
			t.Errorf("round %d: the caller's audio reached the phone that did not answer", i)
		}
		a.Calls.End(key, 200, "", "party")
	}
}

// What the forks of a leg keep of their answers (R11-ACC-EARLY-FORK,
// R11B-FORK-MOVED): a callee's early answer is taken again at its 2xx only
// when another callee's description passed the anchor after it, in a
// response to the call's INVITE or in a subsequent request of that
// callee's dialog, and not when its own was the last, or once the leg is
// answered. In a callee's own early dialog, its answer to an offer of the
// caller replaces its early answer, and an offer of its own drops it: an
// early answer superseded there is never taken again. Answers are kept for
// maxDialogTags callees at most.
func TestForkMediaRetake(t *testing.T) {
	fm := &forkMedia{}
	fm.passed("a", []byte("given-a"), []byte("own-a"))
	if got := fm.retake("a"); got != nil {
		t.Errorf("its own answer last: %q", got)
	}
	fm.passed("b", []byte("given-b"), []byte("own-b"))
	if got := fm.retake("a"); string(got) != "own-a" {
		t.Errorf("another's answer last: %q, want own-a", got)
	}
	if got := fm.answerIn("b"); string(got) != "given-b" {
		t.Errorf("what the caller was given in b's dialog: %q", got)
	}

	// Changes in another callee's early dialog: b answers an offer of the
	// caller there, then makes an offer of its own. The anchor took b's
	// description last each time: a's early answer is taken again.
	fm.moved("b", []byte("own-b2"))
	if got := fm.retake("a"); string(got) != "own-a" {
		t.Errorf("after b's answer in its dialog: %q, want own-a", got)
	}
	fm.passed("a", []byte("given-a"), nil) // the anchor takes a's again
	if got := fm.retake("b"); string(got) != "own-b2" {
		t.Errorf("b's early answer after its answer in its dialog: %q, want own-b2", got)
	}
	fm.moved("b", nil)
	if got := fm.retake("a"); string(got) != "own-a" {
		t.Errorf("after b's offer in its dialog: %q, want own-a", got)
	}
	fm.passed("b", []byte("given-b2"), nil) // a description that failed or was no early answer
	if got := fm.retake("a"); string(got) != "own-a" {
		t.Errorf("after b's later description: %q, want own-a", got)
	}
	fm.passed("a", []byte("given-a"), nil)
	if got := fm.retake("b"); got != nil {
		t.Errorf("b's early answer that its offer superseded: %q", got)
	}
	fm.moved("c", []byte("own-c")) // a callee with no early answer kept
	if got, ok := fm.own["c"]; ok {
		t.Errorf("an answer in the dialog of a callee with no early answer was kept: %q", got)
	}

	fm.answered()
	if got := fm.retake("a"); got != nil {
		t.Errorf("once answered: %q", got)
	}
	fm.moved("a", []byte("own-a3")) // an offer and answer once the call is answered
	if fm.own != nil || fm.retake("a") != nil {
		t.Errorf("early answers kept once answered: %q", fm.own)
	}
	if got := fm.answerIn("b"); string(got) != "given-b2" {
		t.Errorf("what the caller was given in b's dialog once answered: %q", got)
	}

	// A change in the early dialog of the callee that answers, before
	// another callee's early answer passes: its answer there to an offer of
	// the caller is taken again, never the early answer that answer
	// superseded; after an offer of its own there, none is.
	for _, tc := range []struct{ answer, want []byte }{{[]byte("own-a2"), []byte("own-a2")}, {nil, nil}} {
		f := &forkMedia{}
		f.passed("a", []byte("given-a"), []byte("own-a"))
		f.moved("a", tc.answer)
		f.passed("b", []byte("given-b"), []byte("own-b"))
		if got := f.retake("a"); !bytes.Equal(got, tc.want) {
			t.Errorf("a's description %q in its dialog, then b's early answer: %q, want %q", tc.answer, got, tc.want)
		}
	}

	for i := range 2 * maxDialogTags {
		fm.passed(strings.Repeat("t", i+1), []byte("given"), []byte("own"))
	}
	if len(fm.answers) > maxDialogTags || len(fm.own) > maxDialogTags {
		t.Errorf("kept %d answers and %d early answers, want %d at most", len(fm.answers), len(fm.own), maxDialogTags)
	}
	var none *forkMedia // the leg has ended
	defer none.lock()()
	none.passed("a", []byte("x"), []byte("y"))
	none.moved("a", []byte("z"))
	none.answered()
	if none.retake("a") != nil || none.answerIn("a") != nil {
		t.Error("an ended leg's forks gave an answer")
	}
}

// TestAnswersAfterTheAnswer (R11-ACC-DOUBLE-ANSWER-TESTS): once a call's
// leg is answered in one dialog, a 2xx of another fork whose answer is not
// ready yet goes on with no session description, a later one gets the
// caller's answer of the dialog that answered (the relay's address, not
// the phone's), and a provisional response of a third fork loses its
// description: none of them moves the anchor, and the call's audio
// crosses it between the caller and the phone that answered.
func TestAnswersAfterTheAnswer(t *testing.T) {
	a := forkAnswersAccounts(t, 44350, 44399)
	carrier, first, second, third := rtpConn(t, "127.0.0.1"), rtpConn(t, "127.0.0.4"), rtpConn(t, "127.0.0.5"), rtpConn(t, "127.0.0.7")
	const callID = "after-answer@test"
	key := calls.Key("accounts", callID, "t")
	a.Calls.Start(&calls.Call{Key: key, CallID: callID, Function: "accounts", Leg: "term", FromTag: "carrier-tag"})
	r := forkAnswersInvite(callID, "carrier-tag", sdpPCMU("127.0.0.1", forkAnswersPort(carrier)), "127.0.0.1:5060")
	if !a.media(r, key, false, false, false) {
		t.Fatal("the call's media was not anchored")
	}
	toRelay := sdpMediaAddr(t, r.Out.SDP())

	// The first phone's 200 OK answered the leg, and is still on its way
	// through the function when the second phone's arrives.
	a.Calls.Answer(key, "phone-1")
	notReady := forkAnswersReply(r, 200, "phone-2", sdpPCMU("127.0.0.5", forkAnswersPort(second)), "127.0.0.5:5062")
	r.OnReply(nil, notReady)
	if len(notReady.Body) != 0 || notReady.Get(sip.HdrContentType) != "" {
		t.Errorf("a 2xx of another fork before the answer was ready:\n%s", notReady.Bytes())
	}
	answer := forkAnswersReply(r, 200, "phone-1", sdpPCMU("127.0.0.4", forkAnswersPort(first)), "127.0.0.4:5062")
	r.OnReply(nil, answer)
	fromRelay := sdpMediaAddr(t, answer.SDP())
	later := forkAnswersReply(r, 200, "phone-2", sdpPCMU("127.0.0.5", forkAnswersPort(second)), "127.0.0.5:5062")
	r.OnReply(nil, later)
	if !bytes.Equal(later.SDP(), answer.SDP()) || strings.Contains(string(later.Body), "127.0.0.5") {
		t.Errorf("a 2xx of another fork does not carry the answer of the dialog that answered:\n%s", later.Body)
	}
	early := forkAnswersReply(r, 183, "phone-3", sdpPCMU("127.0.0.7", forkAnswersPort(third)), "127.0.0.7:5062")
	r.OnReply(nil, early)
	if len(early.Body) != 0 {
		t.Errorf("a provisional response of another fork after the answer:\n%s", early.Body)
	}
	for n := range 3 {
		if !rtpOneWay(t, carrier, first, fromRelay, 0xE, uint16(n)) {
			t.Fatalf("packet %d from the caller did not reach the phone that answered", n)
		}
		if !rtpOneWay(t, first, carrier, toRelay, 0xF, uint16(n)) {
			t.Fatalf("packet %d from the phone that answered did not reach the caller", n)
		}
	}
	if !forkAnswersQuiet(second, 200*time.Millisecond) || !forkAnswersQuiet(third, 100*time.Millisecond) {
		t.Error("the caller's audio reached a phone that did not answer")
	}
}

// TestAckAnswerInAnotherDialog (R11-ACC-DOUBLE-ANSWER-TESTS): a phone
// calls with no offer, and two far ends answer with their offers. The 2xx
// of the dialog that answered second goes on with no session description
// (the phone has nothing to answer there, and ends that dialog). The
// phone acknowledges both 2xx with an answer: the ACK in the dialog that
// answered first takes the anchor, as TestAckAnswerFromPhoneBehindNAT
// shows, and the one in the other dialog goes on without its SDP, which
// neither reaches the anchor nor that dialog's far end. The call's audio
// crosses the anchor between the phone and the far end that answered
// first.
func TestAckAnswerInAnotherDialog(t *testing.T) {
	a := forkAnswersAccounts(t, 44400, 44449)
	phone, elsewhere, far, decoy := rtpConn(t, "127.0.0.6"), rtpConn(t, "127.0.0.6"), rtpConn(t, "127.0.0.1"), rtpConn(t, "127.0.0.1")
	const callID = "ack-other-dialog@test"
	key := calls.Key("accounts", callID, "o")
	a.Calls.Start(&calls.Call{Key: key, CallID: callID, Function: "accounts", Leg: "orig", FromTag: "phone-tag"})
	r := forkAnswersInvite(callID, "phone-tag", nil, "127.0.0.6:5062")
	if !a.media(r, key, true, false, false) {
		t.Fatal("the call's media was not anchored")
	}
	a.Calls.Answer(key, "far-1")
	answered := forkAnswersReply(r, 200, "far-1", sdpPCMU("127.0.0.1", forkAnswersPort(far)), "127.0.0.1:6060")
	r.OnReply(nil, answered)
	toPhone := answered.SDP()
	if got := sdpMediaAddr(t, toPhone); got.Addr() != netip.MustParseAddr("127.0.0.1") || got.Port() < 44400 || got.Port() > 44449 {
		t.Fatalf("the far end's offer at the phone does not name the relay:\n%s", toPhone)
	}
	other := forkAnswersReply(r, 200, "far-2", sdpPCMU("127.0.0.1", forkAnswersPort(decoy)), "127.0.0.1:6060")
	r.OnReply(nil, other)
	if len(other.Body) != 0 {
		t.Errorf("the 2xx of the dialog that answered second carries an offer:\n%s", other.Body)
	}

	ack := func(toTag string, body []byte) *proxy.Ack {
		m := &sip.Message{Method: sip.MethodAck, RequestURI: "sip:far@127.0.0.1",
			Headers: []sip.Header{{Name: sip.HdrFrom, Value: "<sip:desk@voice.example>;tag=phone-tag"}, {Name: sip.HdrTo, Value: "<sip:far@voice.example>;tag=" + toTag},
				{Name: sip.HdrCallID, Value: callID}, {Name: sip.HdrCSeq, Value: "1 ACK"}},
			Recv: &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort("127.0.0.6:5062")}}
		m.SetBody("application/sdp", body)
		pa := &proxy.Ack{In: m, Out: m.Clone()}
		if p, err := sip.ParseAddr("<sip:127.0.0.1:5060;lr;acc=o>"); err == nil {
			pa.PoppedRoutes = []sip.Addr{p}
		}
		a.ackAnswer(pa)
		return pa
	}
	toFar := ack("far-1", sdpPCMU("127.0.0.6", forkAnswersPort(phone))).Out.SDP()
	if got := sdpMediaAddr(t, toFar); got.Addr() != netip.MustParseAddr("127.0.0.1") || got.Port() < 44400 || got.Port() > 44449 {
		t.Fatalf("the phone's answer at the far end does not name the relay:\n%s", toFar)
	}
	if out := ack("far-2", sdpPCMU("127.0.0.6", forkAnswersPort(elsewhere))).Out; len(out.Body) != 0 || core.HasSDP(out) {
		t.Errorf("the ACK in the dialog that answered second goes on with SDP:\n%s", out.Body)
	}
	// The far end speaks first: what the anchor sends the phone goes
	// where the phone's answer said, not where its packets came from (a
	// relay learns that, RFC 4961).
	for n := range 3 {
		if !rtpOneWay(t, far, phone, sdpMediaAddr(t, toFar), 0xB, uint16(n)) {
			t.Fatalf("packet %d from the far end that answered first did not reach the phone", n)
		}
		if !rtpOneWay(t, phone, far, sdpMediaAddr(t, toPhone), 0xA, uint16(n)) {
			t.Fatalf("packet %d from the phone did not reach the far end that answered first", n)
		}
	}
	if !forkAnswersQuiet(elsewhere, 200*time.Millisecond) || !forkAnswersQuiet(decoy, 100*time.Millisecond) {
		t.Error("the call's audio went where the other dialog's SDP said")
	}
}
