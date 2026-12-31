package media

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

func TestAudioArrivalBoundaries(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.10")
	sess := &session{floatAddr: addr}
	r := &Relay{recs: newRecordings(), sessions: map[string]*session{"test": sess}}
	st := &stream{sess: sess, audio: true}
	var totals trafficShard
	var seq uint16
	sample := func(at time.Duration, id uint32, want float64) {
		t.Helper()
		seq++
		var pkt [12]byte
		pkt[0] = 0x80
		binary.BigEndian.PutUint16(pkt[2:], seq)
		binary.BigEndian.PutUint32(pkt[4:], uint32(seq)*160)
		binary.BigEndian.PutUint32(pkt[8:], id)
		st.fromA.observeArrival(pkt[:], at, st, &totals)
		if got := st.fromA.snapshot().MaxGapMs; got != want {
			t.Fatalf("at %v: got %v ms, want %v", at, got, want)
		}
	}
	const ms = time.Millisecond
	sample(0, 1, 0)
	first, err := json.Marshal(st.fromA.snapshot())
	if err != nil || strings.Contains(string(first), "max_gap_ms") {
		t.Fatalf("first arrival %s, %v", first, err)
	}
	seq++ // one real loss that must remain in the total
	sample(20*ms, 1, 20)
	sample(20*ms+750*time.Microsecond, 1, 20)
	sample(101*ms, 1, 80.25)
	sample(400*ms, 2, 80.25) // new source
	st.fromA.offloaded.Store(true)
	sample(920*ms, 2, 80.25) // kernel handled the intervening traffic
	sess.setHeld(true)
	sess.setHeld(true)
	sample(1200*ms, 2, 80.25)
	sample(1400*ms, 2, 80.25)
	sess.setHeld(false)
	sample(2000*ms, 2, 80.25)
	sess.setHeld(true)
	sess.setHeld(false)
	sample(3000*ms, 2, 80.25) // no traffic while held
	if len(r.Standby(addr)) != 1 {
		t.Fatal("not on standby")
	}
	sample(4000*ms, 2, 80.25)
	if len(r.Activate(addr)) != 1 {
		t.Fatal("not promoted")
	}
	seq += 100 // seen by the other owner only
	sample(5000*ms, 2, 80.25)
	if d := st.fromA.snapshot(); d.Lost != 1 || d.JitterMs != 0 || totals.sequenceGaps.Load() != 1 {
		t.Fatalf("cross-owner sequence error %+v", d)
	}
	sample(5101*ms, 2, 101)
	st.setAudioPaused(true)
	st.setAudioPaused(false)
	seq += 35
	sample(7000*ms, 2, 101)
	if st.fromA.snapshot().Lost != 1 {
		t.Fatal("pause counted as packet loss")
	}
	st = &stream{sess: sess}
	sample(0, 3, 0)
	sample(1000*ms, 3, 0) // non-audio
	st = &stream{sess: sess, audio: true}
	sample(0, 4, 0)
	sample(875*time.Microsecond, 4, 0.875)
	var sum DirStats
	for _, n := range []float64{5, 81.1, 17} {
		addStats(&sum, DirStats{MaxGapMs: n})
	}
	if sum.MaxGapMs != 81.1 {
		t.Fatal(sum)
	}
}

func TestAudioArrivalRelayAndFinalStats(t *testing.T) {
	r := relay(t)
	ctx := context.Background()
	caller, callee := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
	offer, err := r.Offer(ctx, SDP{Key: "gap", CallID: "call", FromCaller: true, Body: caller.sdp("sendrecv")})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := r.Answer(ctx, SDP{Key: "gap", CallID: "call", Body: callee.sdp("sendrecv")})
	if err != nil {
		t.Fatal(err)
	}
	exchange(t, caller, callee, target(t, answer), target(t, offer), 5)
	active := r.Sessions()[0].Stats
	if active.FromCaller.MaxGapMs <= 0 || active.FromCallee.MaxGapMs <= 0 || active.FromCaller.Lost != 1 || active.FromCallee.Lost != 0 {
		t.Fatalf("active %+v", active)
	}
	final, err := r.Delete(ctx, "gap")
	if err != nil || final.FromCaller != active.FromCaller || final.FromCallee != active.FromCallee {
		t.Fatalf("active %+v final %+v err %v", active, final, err)
	}
}

func TestAudioArrivalReofferAndRemoval(t *testing.T) {
	failover.SetFloating([]netip.Addr{netip.MustParseAddr("127.0.0.1")})
	defer failover.SetFloating(nil)
	r := relay(t)
	a, b := newParty(t, "127.0.0.1", 0xa), newParty(t, "127.0.0.1", 0xb)
	toB, toA := setUp(t, r, "k", a.sdp("sendrecv"), b.sdp("sendrecv"))
	exchange(t, a, b, toB, toA, 5)
	first := r.Sessions()[0].Stats
	st := r.sessions["k"].streamAt(0)
	reoffer(t, r, "k", faxSDP(a.port()), nil)
	if st.pauseEpoch.Load() != 0 {
		t.Fatal("rejected offer changed sampling")
	}
	reoffer(t, r, "k", faxSDP(a.port()), faxSDP(b.port()))
	if st.pauseEpoch.Load() != 1 {
		t.Fatal("fax failed to pause audio measurements")
	}
	reoffer(t, r, "k", a.sdp("sendrecv"), b.sdp("sendrecv"))
	if st.pauseEpoch.Load() != 2 {
		t.Fatal("audio did not start a new interval")
	}
	mixed := func(p *party, dir string, port int) []byte {
		return []byte(fmt.Sprintf("v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\na=%s\r\nm=video %d RTP/AVP 96\r\na=rtpmap:96 VP8/90000\r\na=sendrecv\r\n", port, dir, p.port()))
	}
	reoffer(t, r, "k", mixed(a, "inactive", a.port()), mixed(b, "inactive", b.port()))
	snap, ok := r.Snapshot("k")
	if !ok || snap.Held || len(snap.Streams) != 2 || !snap.Streams[0].AudioPaused || snap.Streams[1].AudioPaused || st.pauseEpoch.Load() != 3 {
		t.Fatal("audio hold with active video not isolated")
	}
	replica := relay(t, Interface{Bind: netip.MustParseAddr("127.0.0.2")})
	if err := replica.Restore(snap); err != nil {
		t.Fatal(err)
	}
	if replica.sessions["k"].streamAt(0).pauseEpoch.Load()&1 == 0 {
		t.Fatal("standby lost the audio pause")
	}
	reoffer(t, r, "k", mixed(a, "sendrecv", a.port()), mixed(b, "sendrecv", b.port()))
	if st.pauseEpoch.Load() != 4 {
		t.Fatal("voice did not resume")
	}
	reoffer(t, r, "k", mixed(a, "inactive", 0), mixed(b, "inactive", 0))
	if r.sessions["k"].streamAt(0) != nil {
		t.Fatal("removed audio stream retained")
	}
	for i := 0; i < 2; i++ {
		current := r.Sessions()[0].Stats
		if current.FromCaller != first.FromCaller || current.FromCallee != first.FromCallee {
			t.Fatalf("history changed after removal: %+v, want %+v", current, first)
		}
	}
	final, err := r.Delete(t.Context(), "k")
	if err != nil || !final.Any() || final.FromCaller != first.FromCaller || final.FromCallee != first.FromCallee {
		t.Fatalf("lost media history after removal: %+v, %v", final, err)
	}
}
