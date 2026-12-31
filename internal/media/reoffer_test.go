package media

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

// Keep the old path while the offer is pending, even after provisional SDP.
// Then check that the answer, not which party speaks first, moves the path.
func TestReofferMediaLifetime(t *testing.T) {
	ctx := t.Context()
	r := relay(t)
	free := r.FreePorts()
	a, b, next := newParty(t, "127.0.0.1", 0xa), newParty(t, "127.0.0.1", 0xb), newParty(t, "127.0.0.1", 0xc)
	oa, err := r.Offer(ctx, SDP{Key: "k", FromCaller: true, Body: a.sdp("sendrecv"), Transcode: true})
	if err != nil {
		t.Fatal(err)
	}
	ob, err := r.Answer(ctx, SDP{Key: "k", Body: b.sdp("sendrecv")})
	if err != nil {
		t.Fatal(err)
	}
	toA, toB := target(t, oa), target(t, ob)
	exchange(t, a, b, toB, toA, 2)
	check := func(held bool, where *party) {
		t.Helper()
		if ss := r.Sessions(); len(ss) != 1 || ss[0].Held != held || ss[0].Streams != 1 {
			t.Fatalf("unexpected sessions %+v", ss)
		}
		a.send(toB, false)
		if id, _, ok := where.recv(); !ok || id != a.ssrc {
			t.Fatal("audio sent to wrong port")
		}
	}
	prepare := func(who *party, dir string, extra bool) *Reoffer {
		t.Helper()
		p := new(Reoffer)
		body := who.sdp(dir)
		if extra {
			body = append(body, []byte("m=video 20000 RTP/AVP 96\r\na=rtpmap:96 VP8/90000\r\n")...)
		}
		if _, err := r.Offer(ctx, SDP{Key: "k", Body: body, Reoffer: p}); err != nil {
			t.Fatal(err)
		}
		return p
	}
	answer := func(p *Reoffer, dir string, provisional bool) {
		t.Helper()
		if _, err := r.Answer(ctx, SDP{Key: "k", FromCaller: true, Body: a.sdp(dir), Provisional: provisional, Reoffer: p}); err != nil {
			t.Fatal(err)
		}
	}
	before := r.FreePorts()
	p := prepare(next, "sendonly", true)
	check(false, b)
	answer(p, "recvonly", true)
	check(false, b)
	p.Finish(false)
	if r.FreePorts() != before {
		t.Fatal("refused extra stream leaked sockets")
	}
	check(false, b)
	noAnswer := prepare(next, "sendonly", false)
	noAnswer.Finish(true)
	check(false, b)
	p = prepare(next, "sendonly", false)
	answer(p, "recvonly", true)
	answer(p, "recvonly", false)
	check(false, b)
	p.Finish(true)
	check(true, next)
	// Refused resume must not stop an existing hold.
	prepare(b, "sendrecv", false).Finish(false)
	check(true, next)
	stale := prepare(next, "sendonly", false)
	answer(stale, "recvonly", false)
	resume := prepare(b, "sendrecv", false)
	answer(resume, "sendrecv", false)
	resume.Finish(true)
	stale.Finish(true)
	check(false, b)
	exchange(t, a, b, toB, toA, 2)
	// A racing hangup must not let a late result revive any sockets.
	later := prepare(next, "sendonly", true)
	answer(later, "recvonly", false)
	if _, err := r.Delete(ctx, "k"); err != nil {
		t.Fatal(err)
	}
	later.Finish(true)
	later.Finish(false)
	if len(r.Sessions()) != 0 || r.FreePorts() != free {
		t.Fatal("late answer restored a deleted session or lost ports")
	}
}

// TestReofferCopiedBeforeItsAnswer: the nodes that stand by for the session get a copy
// of what the parties have agreed on before the party that asked for it hears that it
// counts. They hear nothing of a change that was refused. One that nobody has copied is
// told like any other.
func TestReofferCopiedBeforeItsAnswer(t *testing.T) {
	failover.SetFloating([]netip.Addr{netip.MustParseAddr("127.0.0.1")})
	defer failover.SetFloating(nil)
	ctx, r := t.Context(), relay(t)
	a, b := newParty(t, "127.0.0.1", 0xa), newParty(t, "127.0.0.1", 0xb)
	change := func(p *Reoffer, offer, answer string) {
		t.Helper()
		if _, err := r.Offer(ctx, SDP{Key: "k", FromCaller: true, Body: a.sdp(offer), Reoffer: p}); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Answer(ctx, SDP{Key: "k", Body: b.sdp(answer), Reoffer: p}); err != nil {
			t.Fatal(err)
		}
	}
	change(nil, "sendrecv", "sendrecv")
	var copied []bool // whether the call was on hold in each copy
	copies, told := true, make(chan string, 8)
	r.OnAgreed = func(key string) bool {
		if snap, ok := r.Snapshot(key); ok && copies {
			copied = append(copied, snap.Held)
		}
		return copies
	}
	r.OnChange = func(key string, _ bool) { told <- key }
	for i, tc := range []struct {
		offer, answer string
		taken         bool
		copied        []bool
	}{{"sendonly", "recvonly", false, nil}, {"sendonly", "recvonly", true, []bool{true}}, {"sendrecv", "sendrecv", true, []bool{true, false}}} {
		p := new(Reoffer)
		change(p, tc.offer, tc.answer)
		if p.Finish(tc.taken); !slices.Equal(copied, tc.copied) {
			t.Errorf("change %d: the copies say %v as its answer goes on, want %v", i+1, copied, tc.copied)
		}
	}
	select {
	case <-told:
		t.Error("a change that has been copied is told again")
	case <-time.After(50 * time.Millisecond):
	}
	copies = false
	p := new(Reoffer)
	change(p, "sendonly", "recvonly")
	p.Finish(true)
	select {
	case <-told:
	case <-time.After(time.Second):
		t.Error("nobody was told of a change that has not been copied")
	}
}

// A rejected m-line remains part of the SDP numbering. A subsequent
// active stream can follow it without reusing the declined line's slot.
func TestReofferRetainsMediaLineOrder(t *testing.T) {
	failover.SetFloating([]netip.Addr{netip.MustParseAddr("127.0.0.1")})
	defer failover.SetFloating(nil)
	ctx := t.Context()
	r := relay(t)
	a, b := newParty(t, "127.0.0.1", 0xa), newParty(t, "127.0.0.1", 0xb)
	if _, err := r.Offer(ctx, SDP{Key: "k", FromCaller: true, Body: a.sdp("sendrecv")}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Answer(ctx, SDP{Key: "k", Body: b.sdp("sendrecv")}); err != nil {
		t.Fatal(err)
	}
	apply := func(off, ans string) {
		t.Helper()
		p := new(Reoffer)
		defer p.Finish(false)
		if _, err := r.Offer(ctx, SDP{Key: "k", FromCaller: true, Reoffer: p, Body: append(a.sdp("sendrecv"), off...)}); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Answer(ctx, SDP{Key: "k", Reoffer: p, Body: append(b.sdp("sendrecv"), ans...)}); err != nil {
			t.Fatal(err)
		}
		p.Finish(true)
	}
	const video = "m=video 29000 RTP/AVP 96\r\n"
	const disabled = "m=video 0 RTP/AVP 96\r\n"
	const text = "m=text 30000 RTP/AVP 98\r\n"
	before := r.FreePorts()
	apply(video, disabled)
	if r.FreePorts() != before {
		t.Fatal("declined video retained ports")
	}
	apply(disabled+text, disabled+text)
	if r.FreePorts() != before-2 {
		t.Fatal("expected a single additional stream")
	}
	apply(disabled+text, disabled+text)
	if r.FreePorts() != before-2 {
		t.Fatal("existing text stream allocated twice")
	}
	apply(video+text, video+text)
	if r.FreePorts() != before-4 {
		t.Fatal("expected separate audio, video and text streams")
	}

	snap, ok := r.Snapshot("k")
	if !ok || len(snap.Streams) != 3 {
		t.Fatal("missing snapshot")
	}
	replica := relay(t, Interface{Bind: netip.MustParseAddr("127.0.0.2")})
	if err := replica.Restore(snap); err != nil {
		t.Fatal(err)
	}
	for _, line := range []int{0, 1, 2} {
		src, dst := r.sessions["k"].streamAt(line), replica.sessions["k"].streamAt(line)
		if src == nil || dst == nil || src.b[0].port != dst.b[0].port {
			t.Fatalf("line %d changed ports on restore", line)
		}
	}
}
