package media

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

// TestRelayFailover: a call on a floating address (an SRTP phone, PCMA,
// translated to PCMU for the core) is copied to a standby relay as it
// goes, through a JSON snapshot as the cluster carries it. The standby
// keeps the copy quietly (no media time-out); when it takes over, the
// call goes on through it: same ports, the translation made again, and
// the phone's SRTP still decrypts after its sequence numbers wrapped (the
// rollover counter came with the copy). The two relays sit on two loopback
// addresses here; the parties are told to send to the standby's, as the
// network does when a floating address moves.
func TestRelayFailover(t *testing.T) {
	failover.SetFloating([]netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")})
	defer failover.SetFloating(nil)
	owner, err := NewRelay([]Interface{{Bind: netip.MustParseAddr("127.0.0.1")}}, 42100, 42199, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	standby, err := NewRelay([]Interface{{Bind: netip.MustParseAddr("127.0.0.2")}}, 42100, 42199, 50*time.Millisecond, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	changes := make(chan string, 64)
	owner.OnChange = func(key string, deleted bool) { changes <- fmt.Sprintf("%s %v", key, deleted) }
	phone, core := newSRTPParty(t, 0x1111), newSRTPParty(t, 0x2222)
	key, _ := newCrypto("1", suite(t, "AES_CM_128_HMAC_SHA1_80"))
	ctx := context.Background()
	out, err := owner.Offer(ctx, SDP{Key: "k", CallID: "c", FromCaller: true, CallerSRTP: true, Transcode: true, Body: srtpSDP(phone, "RTP/SAVP", key)})
	if err != nil {
		t.Fatal(err)
	}
	coreSDP := fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n", core.port())
	ans, err := owner.Answer(ctx, SDP{Key: "k", CallID: "c", FromCaller: false, Transcode: true, Body: []byte(coreSDP)})
	if err != nil {
		t.Fatal(err)
	}
	_, lines := cryptoOf(t, ans)
	if len(lines) != 1 {
		t.Fatalf("the phone's answer:\n%s", ans)
	}
	toPhoneSide, toCoreSide := target(t, ans), target(t, out)
	ptx, _ := newSRTPContext(key.Key)      // what the phone sends
	prx, _ := newSRTPContext(lines[0].Key) // what the phone receives
	seq := uint16(65530)
	// exchange: the phone's SRTP PCMA reaches the core as PCMU, and the
	// core's PCMU reaches the phone as SRTP PCMA it can decrypt.
	exchange := func(phoneTo, coreTo netip.AddrPort, n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			enc, err := ptx.protectRTP(nil, rtpPacket(phone.ssrc, seq, make([]byte, 160)))
			if err != nil {
				t.Fatal(err)
			}
			seq++
			phone.write(t, phoneTo, enc)
			got := core.recvRaw(time.Second)
			if len(got) != 172 || got[1]&0x7F != 0 {
				t.Fatalf("packet %d: the core got % x", i, got[:min(len(got), 12)])
			}
			back := make([]byte, 172)
			back[0], back[1] = 0x80, 0
			binary.BigEndian.PutUint16(back[2:], uint16(i))
			binary.BigEndian.PutUint32(back[4:], uint32(i)*160)
			binary.BigEndian.PutUint32(back[8:], core.ssrc)
			core.write(t, coreTo, back)
			got = phone.recvRaw(time.Second)
			if got == nil {
				t.Fatalf("packet %d: nothing reached the phone", i)
			}
			if dec, err := prx.unprotectRTP(got); err != nil || dec[1]&0x7F != 8 {
				t.Fatalf("packet %d to the phone: %v", i, err)
			}
		}
	}
	exchange(toPhoneSide, toCoreSide, 12) // the phone's sequence numbers wrap
	// The owner said what changed: the SDP, then each party it latched.
	deadline := time.After(time.Second)
	for n := 0; n < 4; n++ {
		select {
		case <-changes:
		case <-deadline:
			t.Fatalf("only %d changes reported", n)
		}
	}
	snap, ok := owner.Snapshot("k")
	if !ok {
		t.Fatal("no snapshot")
	}
	raw, _ := json.Marshal(snap)
	var copied Snapshot
	if err := json.Unmarshal(raw, &copied); err != nil {
		t.Fatal(err)
	}
	if copied.Addr != netip.MustParseAddr("127.0.0.1") || copied.Streams[0].SRTP[0] == nil || copied.Streams[0].Xcode[0] == nil ||
		copied.Streams[0].SRTP[0].Recv[phone.ssrc].ROC != 1 {
		t.Fatalf("snapshot %s", raw)
	}
	if err := standby.Restore(copied); err != nil {
		t.Fatal(err)
	}
	if err := standby.Restore(copied); err != nil { // again: brought up to date in place
		t.Fatal(err)
	}
	counts := func(wantActive, wantStandby int) {
		t.Helper()
		if a, b := standby.RelayCounts(); a != wantActive || b != wantStandby {
			t.Fatalf("active=%d standby=%d, want %d and %d", a, b, wantActive, wantStandby)
		}
	}
	counts(0, 1)
	si := standby.Sessions()
	if len(si) != 1 || !si[0].Standby || si[0].Transcoding != "PCMA ↔ PCMU" || si[0].SRTP == "" {
		t.Fatalf("standby copy %+v", si)
	}
	time.Sleep(100 * time.Millisecond)
	if q := standby.Idle(time.Now(), nil); len(q) != 0 {
		t.Fatalf("a standby copy timed out: %+v", q)
	}
	if _, ok := standby.Snapshot("k"); ok {
		t.Fatal("a standby copy must not be copied on")
	}
	// The owner is gone; the standby takes the address.
	_, _ = owner.Delete(ctx, "k")
	if keys := standby.Activate(netip.MustParseAddr("127.0.0.1")); len(keys) != 1 {
		t.Fatalf("activated %v", keys)
	}
	moved := func(ap netip.AddrPort) netip.AddrPort {
		return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), ap.Port())
	}
	counts(1, 0)
	exchange(moved(toPhoneSide), moved(toCoreSide), 10)
	if si := standby.Sessions(); si[0].Standby || si[0].Stats.FromCaller.Packets < 10 {
		t.Fatalf("after taking over: %+v", si)
	}
	if _, ok := standby.Snapshot("k"); !ok {
		t.Fatal("the new owner must copy the call on")
	}
	// Giving the address up again makes it a copy.
	if keys := standby.Standby(netip.MustParseAddr("127.0.0.1")); len(keys) != 1 {
		t.Fatalf("standby %v", keys)
	}
	counts(0, 1)
	standby.DropStandby("k")
	counts(0, 0)
	if len(standby.Sessions()) != 0 || standby.FreePorts() != owner.FreePorts() {
		t.Fatalf("after dropping the copy: %d sessions, %d and %d free ports", len(standby.Sessions()), standby.FreePorts(), owner.FreePorts())
	}
}

// A copy may wait much longer than either media timeout. A watchdog tick
// between promotion and the first packet must not tear down that call.
func TestRelayActivationIdleGrace(t *testing.T) {
	r := relay(t)
	r.SetTimeouts(time.Minute, 3*time.Minute)
	vip := netip.MustParseAddr("192.0.2.20")
	old := time.Now().Add(-time.Hour)
	for _, key := range []string{"silent", "held"} {
		s := &session{relay: r, key: key, floatAddr: vip, created: old, held: key == "held"}
		s.standby.Store(true)
		r.sessions[key] = s
	}
	before := time.Now()
	if len(r.Activate(vip)) != 2 {
		t.Fatal("missing promoted sessions")
	}
	now := time.Now()
	if q := r.Idle(now, nil); len(q) != 0 {
		t.Fatalf("timed out immediately after promotion: %+v", q)
	}
	if q := r.Idle(now.Add(2*time.Minute), nil); len(q) != 1 || q[0].Key != "silent" || q[0].Since.Before(before) || q[0].Since.After(now) {
		t.Fatalf("normal idle timeout did not start at promotion: %+v", q)
	}
	if q := r.Idle(now.Add(4*time.Minute), nil); len(q) != 2 {
		t.Fatalf("held copy did not expire: %+v", q)
	}
	for _, si := range r.Sessions() {
		if !si.Created.Equal(old) || !si.LastSeen.IsZero() {
			t.Fatal("promotion rewrote call or packet history")
		}
	}
}

// Count silence afresh once after a disputed election, without changing
// timestamps used by the console.
func TestRelayIdleAfterPartition(t *testing.T) {
	for _, held := range []bool{false, true} {
		t.Run(fmt.Sprintf("held=%v", held), func(t *testing.T) {
			r := relay(t)
			r.SetTimeouts(time.Minute, 3*time.Minute)
			vip := netip.MustParseAddr("192.0.2.20")
			now := time.Now()
			old := now.Add(-time.Hour)
			s := &session{relay: r, key: "quiet", created: old, floatAddr: vip, held: held}
			s.activated.Store(now.Add(-10 * time.Minute).UnixNano())
			r.sessions[s.key] = s
			q := r.Idle(now, nil)
			if len(q) != 1 {
				t.Fatalf("missing idle session: %v", q)
			}
			if addr, since := q[0].Floating(); addr != vip || !since.Equal(old) {
				t.Fatalf("copy from %v on %v", since, addr)
			}
			q[0].DeferIdle()
			now = now.Add(time.Hour)
			if _, ok := r.ReleaseIdle(r.Idle(now, nil)[0], now, time.Time{}); ok {
				t.Fatal("released before the route could return")
			}
			limit := time.Minute
			if held {
				limit *= 3
			}
			if len(r.Idle(now.Add(limit), nil)) != 0 {
				t.Fatal("route grace shorter than the configured timeout")
			}
			if info := r.Sessions()[0]; !info.Created.Equal(old) || !info.LastSeen.IsZero() {
				t.Fatal("watchdog changed call or packet history")
			}
			now = now.Add(limit + time.Second)
			q = r.Idle(now, nil)
			if len(q) != 1 {
				t.Fatal("silent session never expired after reunion")
			}
			if _, ok := r.ReleaseIdle(q[0], now, time.Time{}); !ok {
				t.Fatal("uncontested session should expire")
			}
			if _, ok := r.ReleaseIdle(q[0], now, time.Time{}); ok {
				t.Fatal("same observation released a session twice")
			}
		})
	}
}

func TestRelayStaleIdle(t *testing.T) {
	for _, event := range []string{"traffic A", "traffic B", "standby", "reacquired", "hold", "resumed", "reoffer", "answer", "reload", "reuse"} {
		t.Run(event, func(t *testing.T) {
			r := relay(t)
			r.SetTimeouts(time.Minute, time.Minute)
			vip := netip.MustParseAddr("192.0.2.20")
			ctx := t.Context()
			caller := newParty(t, "127.0.0.1", 0xA)
			open := func() *session {
				if _, err := r.Offer(ctx, SDP{Key: "quiet", CallID: "same-id", FromCaller: true, Body: caller.sdp("sendrecv")}); err != nil {
					t.Fatal(err)
				}
				s := r.sessions["quiet"]
				s.floatAddr = vip
				return s
			}
			s := open()
			defer r.Delete(ctx, s.key)
			now := time.Now().Add(2 * time.Minute)
			q := r.Idle(now, nil)
			if len(q) != 1 {
				t.Fatal("missing initial quiet interval")
			}
			var answered time.Time
			switch event {
			case "traffic A":
				s.streams[0].fromA.last.Store(now.UnixNano())
			case "traffic B":
				s.streams[0].fromB.last.Store(now.UnixNano())
			case "standby":
				r.Standby(vip)
			case "reacquired":
				r.Standby(vip)
				r.Activate(vip)
			case "hold":
				s.setHeld(true)
			case "resumed":
				s.setHeld(true)
				s.setHeld(false)
			case "reoffer":
				s.version++
			case "answer":
				answered = now
			case "reload":
				r.SetTimeouts(0, time.Minute)
			case "reuse":
				r.Delete(ctx, s.key)
				s = open()
			}
			if _, ok := r.ReleaseIdle(q[0], now, answered); ok || r.sessions[s.key] != s {
				t.Fatalf("stale observation released a session after %s", event)
			}
		})
	}
}
