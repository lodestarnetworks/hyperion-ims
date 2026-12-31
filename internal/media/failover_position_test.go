package media

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
)

// positionCall is an SRTP phone in a call with a plain core party through a
// relay on a floating address. Each change the relay reports is published
// as the cluster does it: the session's snapshot at that moment replaces
// the one before. What was published last is all a successor has.
type positionCall struct {
	owner, successor        *Relay
	phone, core             *party
	toPhoneSide, toCoreSide netip.AddrPort
	fromPhone, atPhone      *srtpContext // the phone's ends of the two keys

	mu        sync.Mutex
	published []Snapshot
	crashed   bool // the owner publishes nothing more
}

func newPositionCall(t *testing.T, portMin int) *positionCall {
	t.Helper()
	return newPositionCallWith(t, portMin, "AES_CM_128_HMAC_SHA1_80")
}

func newPositionCallWith(t *testing.T, portMin int, suiteName string) *positionCall {
	t.Helper()
	ownerIP, successorIP := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")
	failover.SetFloating([]netip.Addr{ownerIP, successorIP})
	t.Cleanup(func() { failover.SetFloating(nil) })
	c := &positionCall{phone: newSRTPParty(t, 0x1111), core: newSRTPParty(t, 0x2222)}
	var err error
	if c.owner, err = NewRelay([]Interface{{Bind: ownerIP}}, portMin, portMin+99, time.Minute, time.Hour); err != nil {
		t.Fatal(err)
	}
	if c.successor, err = NewRelay([]Interface{{Bind: successorIP}}, portMin, portMin+99, time.Minute, time.Hour); err != nil {
		t.Fatal(err)
	}
	c.owner.OnChange = func(key string, deleted bool) {
		if snap, ok := c.owner.Snapshot(key); ok && !deleted {
			c.mu.Lock()
			defer c.mu.Unlock()
			if !c.crashed {
				c.published = append(c.published, snap)
			}
		}
	}
	t.Cleanup(func() {
		for _, r := range []*Relay{c.owner, c.successor} {
			_, _ = r.Delete(context.Background(), "k")
		}
	})
	key, _ := newCrypto("1", suite(t, suiteName))
	ctx := context.Background()
	out, err := c.owner.Offer(ctx, SDP{Key: "k", CallID: "c", FromCaller: true, CallerSRTP: true, Body: srtpSDP(c.phone, "RTP/SAVP", key)})
	if err != nil {
		t.Fatal(err)
	}
	ans, err := c.owner.Answer(ctx, SDP{Key: "k", CallID: "c", FromCaller: false, Body: plainSDP(c.core, "sendrecv")})
	if err != nil {
		t.Fatal(err)
	}
	_, lines := cryptoOf(t, ans)
	if len(lines) != 1 {
		t.Fatalf("the phone's answer:\n%s", ans)
	}
	c.toPhoneSide, c.toCoreSide = target(t, ans), target(t, out)
	c.fromPhone, _ = newSRTPContext(key.Key)
	c.atPhone, _ = newSRTPContext(lines[0].Key)
	return c
}

func (c *positionCall) publications() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.published)
}

// positions are what was published last of the streams with the phone.
func (c *positionCall) positions() string {
	s := c.last().Streams[0].SRTP[0]
	if s == nil {
		return "none"
	}
	return fmt.Sprintf("to the phone %+v, from it %+v", s.Send, s.Recv)
}

func (c *positionCall) last() Snapshot {
	for { // the first one can still be on its way
		c.mu.Lock()
		if n := len(c.published); n > 0 {
			defer c.mu.Unlock()
			return c.published[n-1]
		}
		c.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
}

// settled waits until what was published last satisfies ok, for at most a
// second: a crash can come at any time after that.
func (c *positionCall) settled(ok func(sent, received map[uint32]Rollov) bool) bool {
	for end := time.Now().Add(time.Second); ; time.Sleep(5 * time.Millisecond) {
		if s := c.last().Streams[0].SRTP[0]; s != nil && ok(s.Send, s.Recv) {
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}

// takeOver has the owner crash and the successor take the address with
// what was published last, carried as the cluster carries it.
func (c *positionCall) takeOver(t *testing.T) {
	t.Helper()
	raw, err := json.Marshal(c.last())
	if err != nil {
		t.Fatal(err)
	}
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	if err := c.successor.Restore(snap); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.crashed = true
	c.mu.Unlock()
	_, _ = c.owner.Delete(context.Background(), "k")
	if keys := c.successor.Activate(netip.MustParseAddr("127.0.0.1")); len(keys) != 1 {
		t.Fatalf("activated %v", keys)
	}
	moved := func(ap netip.AddrPort) netip.AddrPort {
		return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), ap.Port())
	}
	c.toPhoneSide, c.toCoreSide = moved(c.toPhoneSide), moved(c.toCoreSide)
}

// toPhone sends a packet from the core party and checks the phone can
// decrypt what reaches it.
func (c *positionCall) toPhone(t *testing.T, ssrc uint32, seq uint16) {
	t.Helper()
	c.core.write(t, c.toCoreSide, rtpPacket(ssrc, seq, make([]byte, 160)))
	got := c.phone.recvRaw(2 * time.Second)
	if got == nil {
		t.Fatalf("packet %d did not reach the phone", seq)
	}
	if _, err := c.atPhone.unprotectRTP(got); err != nil {
		t.Fatalf("packet %d reached the phone but does not decrypt: %v", seq, err)
	}
}

// toCore sends a protected packet from the phone and checks it gets through.
func (c *positionCall) toCore(t *testing.T, ssrc uint32, seq uint16) {
	t.Helper()
	enc, err := c.fromPhone.protectRTP(nil, rtpPacket(ssrc, seq, make([]byte, 160)))
	if err != nil {
		t.Fatal(err)
	}
	c.phone.write(t, c.toPhoneSide, enc)
	if c.core.recvRaw(2*time.Second) == nil {
		t.Fatalf("packet %d from the phone did not reach the core", seq)
	}
}

// TestCopyCarriesFirstPacket: the relay publishes a copy when it learns
// where a party sends from, which its first packet teaches it. The copy
// must have that packet's position in the stream to the other party too.
// Without it, a successor that takes over once the sequence numbers have
// wrapped protects with rollover counter 0 where the phone is at 1, and
// the phone rejects everything it sends: the caller goes silent for the
// rest of the call.
func TestCopyCarriesFirstPacket(t *testing.T) {
	c := newPositionCall(t, 42500)
	// Hold the relay between taking the first packet in and sending it on,
	// as a loaded host's scheduler can: it looks there whether the packet
	// ends the phone's ringback.
	st := firstStream(c.owner, "k")
	busy := &generator{st: st, kind: genRingback, stop: make(chan struct{}), decoders: map[uint8]codec.Codec{}}
	busy.mu.Lock()
	st.gen[0].Store(busy)
	before := c.publications()
	c.core.write(t, c.toCoreSide, rtpPacket(c.core.ssrc, 65530, make([]byte, 160)))
	for end := time.Now().Add(300 * time.Millisecond); c.publications() == before && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	busy.mu.Unlock()
	got := c.phone.recvRaw(2 * time.Second)
	if _, err := c.atPhone.unprotectRTP(got); err != nil {
		t.Fatalf("the first packet: %v", err)
	}
	for seq := uint16(65531); seq != 0; seq++ {
		c.toPhone(t, c.core.ssrc, seq)
	}
	if !c.settled(func(sent, _ map[uint32]Rollov) bool { _, ok := sent[c.core.ssrc]; return ok }) {
		t.Errorf("the copy lacks the position of the stream to the phone: %s", c.positions())
	}
	c.takeOver(t)
	for seq := range uint16(5) {
		c.toPhone(t, c.core.ssrc, seq)
	}
}

// TestCopyFollowsNewStream: a party that starts another RTP stream during
// a call (a transfer, music on hold, a handset changing codec) has a new
// SSRC, whose sequence numbers may wrap within seconds. The copy follows
// it, both ways.
func TestCopyFollowsNewStream(t *testing.T) {
	c := newPositionCall(t, 42600)
	c.toPhone(t, c.core.ssrc, 100)
	c.toCore(t, c.phone.ssrc, 100)
	const coreNext, phoneNext = 0x3333, 0x4444
	c.toPhone(t, coreNext, 65533)
	c.toCore(t, phoneNext, 65533)
	if !c.settled(func(sent, received map[uint32]Rollov) bool {
		_, a := sent[coreNext]
		_, b := received[phoneNext]
		return a && b
	}) {
		t.Errorf("the copy lacks the new streams: %s", c.positions())
	}
	c.toPhone(t, coreNext, 65534)
	c.toCore(t, phoneNext, 65534)
	c.takeOver(t)
	for seq := range uint16(5) {
		c.toPhone(t, coreNext, seq)
		c.toCore(t, phoneNext, seq)
	}
}

// TestCopyBoundsNewStreams: a party that changes its SSRC with every
// packet does not make the relay publish a copy for each.
func TestCopyBoundsNewStreams(t *testing.T) {
	c := newPositionCall(t, 42700)
	c.toCore(t, c.phone.ssrc, 1)
	c.toPhone(t, c.core.ssrc, 1)
	time.Sleep(50 * time.Millisecond)
	before, start := c.publications(), time.Now()
	const streams = 200
	for i := range uint32(streams) {
		c.toCore(t, 0x9000+i, 1)
	}
	time.Sleep(50 * time.Millisecond)
	allowed := positionBurst + int(time.Since(start)/positionEvery) + 1
	if n := c.publications() - before; n == 0 || n > allowed {
		t.Fatalf("%d copies published for %d streams, want 1 to %d", n, streams, allowed)
	}
}

// report sends an RTCP sender report from the core party and returns whether
// the phone takes what reaches it.
func (c *positionCall) report(t *testing.T, ssrc uint32) error {
	t.Helper()
	phone, core := c.phone.rtcp(t), c.core.rtcp(t)
	sr := []byte{0x80, 200, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 160}
	binary.BigEndian.PutUint32(sr[4:], ssrc)
	core.write(t, netip.AddrPortFrom(c.toCoreSide.Addr(), c.toCoreSide.Port()+1), sr)
	got := phone.recvRaw(2 * time.Second)
	if got == nil {
		t.Fatal("a report did not reach the phone")
	}
	_, err := c.atPhone.unprotectRTCP(got)
	return err
}

func (c *positionCall) reports(t *testing.T, ssrc uint32, n int) {
	t.Helper()
	for i := range n {
		if err := c.report(t, ssrc); err != nil {
			t.Fatalf("report %d of SSRC %#x: %v", i, ssrc, err)
		}
	}
}

// TestCopyKeepsRTCPAhead: SRTCP numbers its own packets. A successor that
// went on from the number in its copy would use again those the owner used
// since: the phone drops such packets as replays, and with the same key
// two packets under one number give away what they say. The copy may hold a
// number for the source, none yet, or not the source at all.
func TestCopyKeepsRTCPAhead(t *testing.T) {
	const later, listener = 0x3333, 0x4444
	port := 42800
	for _, suiteName := range []string{"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"} {
		t.Run(suiteName, func(t *testing.T) {
			c := newPositionCallWith(t, port, suiteName)
			port += 100
			c.toPhone(t, c.core.ssrc, 100)
			c.toCore(t, c.phone.ssrc, 100)
			c.reports(t, c.core.ssrc, 1) // teaches the relay where the core sends its reports from
			c.toPhone(t, later, 100)     // copied before its first report
			if !c.settled(func(sent, _ map[uint32]Rollov) bool { _, ok := sent[later]; return ok }) {
				t.Fatal("no copy with the later stream")
			}
			time.Sleep(100 * time.Millisecond) // the last copy is on its way
			at := c.publications()
			c.reports(t, c.core.ssrc, 40)
			c.reports(t, later, 5)
			c.reports(t, listener, 5) // sends no RTP: the copy does not have it
			if c.publications() != at {
				t.Fatal("the reports published a copy: this test needs them not to")
			}
			c.takeOver(t)
			c.reports(t, c.core.ssrc, 10)
			c.reports(t, later, 10)
			c.reports(t, listener, 10)
		})
	}
}

// TestLearnFromTheOtherSide: two nodes that could not see each other both
// carried the call. When the other gives way, this one goes on from where
// it left the phone: its reports count on, and a stream that began and
// wrapped over there still decrypts.
func TestLearnFromTheOtherSide(t *testing.T) {
	c := newPositionCall(t, 43000)
	const meanwhile = 0x5555
	c.toPhone(t, c.core.ssrc, 100)
	c.toCore(t, c.phone.ssrc, 100)
	c.reports(t, c.core.ssrc, 3)
	snap, _ := c.owner.Snapshot("k")
	if err := c.successor.Restore(snap); err != nil {
		t.Fatal(err)
	}
	c.successor.Activate(netip.MustParseAddr("127.0.0.1"))
	home := [2]netip.AddrPort{c.toPhoneSide, c.toCoreSide}
	away := func(ap netip.AddrPort) netip.AddrPort {
		return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), ap.Port())
	}
	c.toPhoneSide, c.toCoreSide = away(home[0]), away(home[1])
	c.reports(t, c.core.ssrc, 3)
	for _, seq := range []uint16{65534, 65535, 0, 1} {
		c.toPhone(t, meanwhile, seq)
	}
	theirs, ok := c.successor.Snapshot("k")
	if !ok {
		t.Fatal("no snapshot of the other side")
	}
	if !c.owner.Learn(theirs) {
		t.Fatal("the session was not taken for the same one")
	}
	c.toPhoneSide, c.toCoreSide = home[0], home[1]
	c.reports(t, c.core.ssrc, 3)
	c.toPhone(t, meanwhile, 2)
	c.toPhone(t, c.core.ssrc, 101)
	c.toCore(t, c.phone.ssrc, 101)
	other := theirs
	other.Incarnation = strings.Repeat("1", 32)
	if c.owner.Learn(other) {
		t.Error("learnt from another session's copy")
	}
}

// TestNewKeyOfThePhone: a phone that brings a new key of its own during a
// call, as when it resumes, gets a new key of the relay's too: both ends
// count from the start in both directions. One that keeps its key keeps the
// relay's, and both count on.
func TestNewKeyOfThePhone(t *testing.T) {
	for _, change := range []bool{true, false} {
		t.Run(map[bool]string{true: "a new key", false: "the same key"}[change], func(t *testing.T) {
			c := newPositionCall(t, 43100)
			for _, seq := range []uint16{65534, 65535, 0, 1} { // past the wrap, both ways
				c.toPhone(t, c.core.ssrc, seq)
				c.toCore(t, c.phone.ssrc, seq)
			}
			before := firstStream(c.owner, "k").sec[0].Load()
			key := before.theirs
			if change {
				key, _ = newCrypto("1", suite(t, "AES_CM_128_HMAC_SHA1_80"))
			}
			ctx := context.Background()
			if _, err := c.owner.Offer(ctx, SDP{Key: "k", CallID: "c", FromCaller: true, CallerSRTP: true, Body: srtpSDP(c.phone, "RTP/SAVP", key)}); err != nil {
				t.Fatal(err)
			}
			ans, err := c.owner.Answer(ctx, SDP{Key: "k", CallID: "c", FromCaller: false, Body: plainSDP(c.core, "sendrecv")})
			if err != nil {
				t.Fatal(err)
			}
			_, lines := cryptoOf(t, ans)
			if renewed := lines[0].Inline != before.ours.Inline; renewed != change {
				t.Fatalf("the relay's key changed: %v, the phone's: %v", renewed, change)
			}
			if change {
				c.fromPhone, _ = newSRTPContext(key.Key)
				c.atPhone, _ = newSRTPContext(lines[0].Key)
			}
			for seq := uint16(2); seq < 6; seq++ {
				c.toPhone(t, c.core.ssrc, seq)
				c.toCore(t, c.phone.ssrc, seq)
			}
		})
	}
}

// TestKeyKeepsItsCount: one direction's key changes and the other's does
// not. The one that stays goes on counting.
func TestKeyKeepsItsCount(t *testing.T) {
	st := &stream{}
	key := func() cryptoLine { l, _ := newCrypto("1", suite(t, "AES_CM_128_HMAC_SHA1_80")); return l }
	ours, theirs := key(), key()
	if err := st.useSRTP(0, ours, theirs, true); err != nil {
		t.Fatal(err)
	}
	first := st.sec[0].Load()
	if err := st.useSRTP(0, ours, key(), true); err != nil {
		t.Fatal(err)
	}
	second := st.sec[0].Load()
	if second.send != first.send || second.recv == first.recv {
		t.Error("the relay's key stayed and the party's changed: want the sending context kept and the receiving one new")
	}
	if err := st.useSRTP(0, key(), second.theirs, true); err != nil {
		t.Fatal(err)
	}
	if third := st.sec[0].Load(); third.send == second.send || third.recv != second.recv {
		t.Error("the relay's key changed and the party's stayed: want the receiving context kept and the sending one new")
	}
}
