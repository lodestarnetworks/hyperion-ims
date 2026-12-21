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
	standby.DropStandby("k")
	if len(standby.Sessions()) != 0 || standby.FreePorts() != owner.FreePorts() {
		t.Fatalf("after dropping the copy: %d sessions, %d and %d free ports", len(standby.Sessions()), standby.FreePorts(), owner.FreePorts())
	}
}
