package media

import (
	"net/netip"
	"testing"
	"time"
)

func onNetAudio(t *testing.T, otherID string) (*Relay, *party, *party, netip.AddrPort, netip.AddrPort) {
	t.Helper()
	r := relay(t)
	a, b := newParty(t, "127.0.0.1", 1), newParty(t, "127.0.0.1", 2)
	offer := func(key, id string, body []byte) []byte {
		o, err := r.Offer(t.Context(), SDP{Key: key, CallID: id, FromCaller: true, Body: body})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	answer := func(key, id string, body []byte) []byte {
		o, err := r.Answer(t.Context(), SDP{Key: key, CallID: id, Body: body})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	out := offer("second", otherID, offer("first", "paired", a.sdp("sendrecv")))
	in := answer("first", "paired", answer("second", otherID, b.sdp("sendrecv")))
	r.Answered("first")
	r.Answered("second")
	return r, a, b, target(t, in), target(t, out)
}

func TestLocalAudioBothDirections(t *testing.T) {
	r, a, b, in, out := onNetAudio(t, "paired")
	exchange(t, a, b, in, out, 1)
	if r.Traffic()[0].LocalPackets != 0 {
		t.Fatal("first packets must establish the reciprocal socket path")
	}
	exchange(t, a, b, in, out, 5)
	until := time.Now().Add(time.Second)
	for r.Traffic()[0].RTPPacketsOut < 24 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	traffic := r.Traffic()[0]
	if traffic.LocalPackets != 10 || traffic.RTPPacketsIn != 24 || traffic.RTPPacketsOut != 24 || traffic.RTPBytesIn != 24*172 || traffic.RTPBytesOut != 24*172 || traffic.SequenceGaps != 2 {
		t.Fatalf("both legs should account for each packet: %+v", traffic)
	}
	for _, key := range []string{"first", "second"} {
		s, err := r.Delete(t.Context(), key)
		if err != nil || s.FromCaller.Packets != 6 || s.FromCallee.Packets != 6 || s.FromCaller.Lost != 1 || s.FromCallee.Lost != 0 {
			t.Fatalf("bad per-leg accounting for %s: %+v %v", key, s, err)
		}
	}
}

func TestLocalAudioFallback(t *testing.T) {
	r, a, b, in, out := onNetAudio(t, "another-call")
	exchange(t, a, b, in, out, 4)
	if r.Traffic()[0].LocalPackets != 0 {
		t.Fatal("reciprocal addresses alone joined unrelated sessions")
	}

	r, a, b, in, out = onNetAudio(t, "paired")
	exchange(t, a, b, in, out, 1)
	x, y := r.sessions["first"], r.sessions["second"]
	// In-progress changes must never block a packet or use stale settings.
	for _, s := range []*session{x, y} {
		func() { s.mu.Lock(); defer s.mu.Unlock(); exchange(t, a, b, in, out, 2) }()
	}
	if r.Traffic()[0].LocalPackets != 0 {
		t.Fatal("bypassed the socket path during negotiation")
	}
	exchange(t, a, b, in, out, 2)
	if r.Traffic()[0].LocalPackets != 4 {
		t.Fatal("local delivery did not resume")
	}
	// A stale source must not deliver or teach the new path.
	bad := newParty(t, "127.0.0.1", 123)
	bad.send(in, false)
	until := time.Now().Add(time.Second)
	for r.Traffic()[0].SourceDrops == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if got := r.Traffic()[0]; got.SourceDrops != 1 || got.LocalPackets != 4 {
		t.Fatalf("unexpected source: %+v", got)
	}
	a.send(in, false)
	if id, from, ok := b.recv(); !ok || id != a.ssrc || from != out {
		t.Fatalf("wrong source after rejection: %d %v", id, from)
	}
}

// Exercise the eligibility checks directly so no fake codec or keys are
// used by a live pump. The two inner sockets start out fully reciprocal.
func TestLocalAudioGuards(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.10")
	at := func(port uint16) netip.AddrPort { return netip.AddrPortFrom(addr, port) }
	r := &Relay{}
	build := func(port int) *stream {
		f := Interface{Bind: addr, Advertise: addr}
		st := &stream{audio: true, sess: &session{callID: "same", relay: r, ifA: f, ifB: f, answered: true}}
		for i := 0; i < 2; i++ {
			l := &leg{port: port + i, traffic: &trafficShard{}}
			if i == 0 {
				st.a[0] = l
			} else {
				st.b[0] = l
			}
			l.latch.Store(true)
			r.legs.Store(at(uint16(l.port)), legRef{st, i, 0})
		}
		return st
	}
	x, y := build(46000), build(46100)
	p := pumper{r: r, st: x, in: x.a[0], side: 0, other: 1}
	src, dst := at(55000), at(55001)
	u, v := at(46001), at(46100)
	x.a[0].peer.Store(&src)
	x.b[0].peer.Store(&v)
	y.a[0].peer.Store(&u)
	y.b[0].peer.Store(&dst)
	pkt := make([]byte, 12)
	pkt[0] = 0x80
	check := func(label string, allowed bool) {
		t.Helper()
		st, side := p.localAudio(pkt, src)
		if allowed && (st != y || side != 1) || !allowed && st != nil {
			t.Errorf("%s: unexpected path", label)
		}
	}
	check("plain", true)
	for _, st := range []*stream{x, y} {
		st.rec.Store(&recorder{})
		check("recording", false)
		st.rec.Store(nil)
		st.sec[0].Store(&srtpPair{})
		check("protected", false)
		st.sec[0].Store(nil)
		st.sess.srtp[1] = true
		check("waiting for keys", false)
		st.sess.srtp[1] = false
		st.webLive[1].Store(&webrtcSide{})
		check("WebRTC", false)
		st.webLive[1].Store(nil)
		st.gen[0].Store(&generator{})
		check("injection", false)
		st.gen[0].Store(nil)
		st.xc[1].Store(&xcoder{})
		check("transcoding", false)
		st.xc[1].Store(nil)
		st.udptl.Store(true)
		check("fax", false)
		st.udptl.Store(false)
		st.sess.standby.Store(true)
		check("standby", false)
		st.sess.standby.Store(false)
		st.sess.retired = true
		check("retired", false)
		st.sess.retired = false
		st.over.Store(true)
		check("ended", false)
		st.over.Store(false)
		for _, leg := range []*leg{st.a[0], st.b[0]} {
			leg.latch.Store(false)
			check("unconfirmed", false)
			leg.latch.Store(true)
			leg.closed.Store(true)
			check("closed", false)
			leg.closed.Store(false)
		}
	}
	y.a[0].peer.Store(&dst)
	check("not reciprocal", false)
	y.a[0].peer.Store(&u)
	y.b[0].peer.Store(&u)
	check("loop", false)
	y.b[0].peer.Store(&dst)
	check("restored", true)
}
