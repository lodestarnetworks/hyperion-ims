package media

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// TestTranscodeAMRWithoutModes: a handset whose AMR mode-set names none
// of the codec's speech modes (9 is no AMR mode) has AMR without a
// mode-set: the call is translated, and the encoder towards the handset
// uses one of AMR's speech modes. It used to get mode 9, which crashed the
// process in opencore-amrnb.
func TestTranscodeAMRWithoutModes(t *testing.T) {
	r := relay(t)
	phone := newEndpoint(t, "AMR", 97, 8000, "mode-set=9", 0, 0)
	trunk := newEndpoint(t, "PCMA", 8, 8000, "", 0, 0)
	fromPhone, fromTrunk, offer, answer := call(t, r, phone, trunk, SDP{CalleeCodecs: []string{"PCMA"}})
	if f := formatsOf(t, offer); strings.Join(f, ",") != "PCMA" {
		t.Fatalf("the trunk was offered %v", f)
	}
	if f := formatsOf(t, answer); strings.Join(f, ",") != "AMR" {
		t.Fatalf("the handset was answered %v", f)
	}
	trunk.sendTone(fromTrunk, 1000, 10)
	pcm, pts, _, raw := phone.receive(300 * time.Millisecond)
	if pts[97] == 0 || len(pcm) == 0 {
		t.Fatalf("the handset got %v", pts)
	}
	for _, p := range raw {
		if len(p) < 14 || p[1]&0x7F != 97 {
			continue
		}
		// Bandwidth-efficient AMR (RFC 4867 section 4.3): a 4-bit CMR,
		// then the first frame's F bit and its type.
		if ft := (p[12]&0x07)<<1 | p[13]>>7; ft > 7 {
			t.Fatalf("a frame of type %d reached the handset", ft)
		}
	}
	phone.sendTone(fromPhone, 1000, 10)
	if _, pts, _, _ := trunk.receive(300 * time.Millisecond); pts[8] == 0 {
		t.Fatalf("the trunk got %v", pts)
	}
}

// TestTranscodeZeroClockRate: an rtpmap with a clock rate of 0 is taken at
// the codec's own rate, so the translation never divides by it. A handset
// offering PCMA/0 with DTMF to a carrier that takes PCMU only, then sending
// one audio packet and one RFC 4733 event, used to end the process with an
// integer divide by zero in the relay's pump.
func TestTranscodeZeroClockRate(t *testing.T) {
	r := relay(t)
	phone := newEndpoint(t, "PCMA", 8, 0, "", 101, 8000)
	trunk := newEndpoint(t, "PCMU", 0, 8000, "", 101, 8000)
	fromPhone, fromTrunk, _, answer := call(t, r, phone, trunk, SDP{CalleeCodecs: []string{"PCMU"}})
	if !strings.Contains(string(answer), "a=rtpmap:8 PCMA/8000") {
		t.Errorf("the handset must be answered at PCMA's clock rate:\n%s", answer)
	}
	phone.sendTone(fromPhone, 1000, 10)
	time.Sleep(30 * time.Millisecond)
	phone.send(fromPhone, 101, []byte{5, 0x0A, 0x03, 0x20}, true)
	_, pts, events, _ := trunk.receive(300 * time.Millisecond)
	if pts[0] < 8 || len(events) != 1 || events[0][12] != 5 {
		t.Fatalf("the carrier got %v and events %x", pts, events)
	}
	trunk.sendTone(fromTrunk, 600, 10)
	if _, pts, _, _ := phone.receive(300 * time.Millisecond); pts[8] < 8 {
		t.Fatalf("the handset got %v", pts)
	}
}

// TestTranscodeClockRates: what negotiation makes of rtpmap clock rates,
// and the checks below it.
func TestTranscodeClockRates(t *testing.T) {
	for _, c := range []struct {
		in   sdp.Codec
		ok   bool
		rate int
	}{
		{sdp.Codec{Name: "PCMA", Rate: 0}, true, 8000},
		{sdp.Codec{Name: "PCMA", Rate: 8000}, true, 8000},
		{sdp.Codec{Name: "PCMA", Rate: 16000}, false, 0},
		{sdp.Codec{Name: "PCMA", Rate: -8000}, false, 0},
		{sdp.Codec{Name: "G722", Rate: 0}, true, 8000},
		{sdp.Codec{Name: "G722", Rate: 8000}, true, 8000},
		{sdp.Codec{Name: "G722", Rate: 16000}, true, 16000},
		{sdp.Codec{Name: "G722", Rate: 32000}, false, 0},
		{sdp.Codec{Name: "NOSUCH", Rate: 8000}, false, 0},
	} {
		got, ok := asTranscoded(c.in)
		if ok != c.ok || (ok && got.Rate != c.rate) {
			t.Errorf("%s/%d: %v at %d", c.in.Name, c.in.Rate, ok, got.Rate)
		}
	}
	te := &sdp.Codec{PT: "101", Name: "TELEPHONE-EVENT", Rate: 8000}
	pcma, pcmu := sdp.Codec{PT: "8", Name: "PCMA", Rate: 8000}, sdp.Codec{PT: "0", Name: "PCMU", Rate: 8000}
	zero := pcma
	zero.Rate = 0
	for _, s := range []XcodeSpec{{From: zero, To: pcmu}, {From: pcmu, To: zero}} {
		// A translation made again from another node's snapshot.
		if x, err := s.make(); err == nil {
			x.close()
			t.Errorf("a translation %s/%d to %s/%d was made", s.From.Name, s.From.Rate, s.To.Name, s.To.Rate)
		}
	}
	// Below the checks, the clock is never a divisor.
	x, err := newXcoder(pcma, pcmu, te, te, 20)
	if err != nil {
		t.Fatal(err)
	}
	defer x.close()
	x.inClock = 0
	x.process(xcRTP(8, 1, 1000, make([]byte, 160)))
	if out := x.process(xcRTP(101, 2, 1160, []byte{1, 0x0A, 0, 160})); len(out) != 1 {
		t.Fatalf("the event became %d packets", len(out))
	}
}

// panicky is a codec that fails as a bug in a codec would.
type panicky struct{ closed bool }

func (p *panicky) SampleRate() int                               { return 8000 }
func (p *panicky) FrameSamples() int                             { return 160 }
func (p *panicky) Decode(b []byte, out []int16) ([]int16, error) { panic("a codec fault") }
func (p *panicky) Encode(pcm []int16) ([]byte, error)            { return nil, nil }
func (p *panicky) Close()                                        { p.closed = true }

// TestTranscodePanicEndsOnlyThatTranslation: a panic in a codec stops
// that direction's translation and nothing else.
func TestTranscodePanicEndsOnlyThatTranslation(t *testing.T) {
	x, err := newXcoder(sdp.Codec{PT: "8", Name: "PCMA", Rate: 8000}, sdp.Codec{PT: "0", Name: "PCMU", Rate: 8000}, nil, nil, 20)
	if err != nil {
		t.Fatal(err)
	}
	x.dec.Close()
	bad := &panicky{}
	x.dec = bad
	if out := x.process(xcRTP(8, 1, 1000, make([]byte, 160))); out != nil {
		t.Fatalf("a failed translation gave %d packets", len(out))
	}
	if !bad.closed || x.dec != nil {
		t.Fatal("the translation goes on after a panic")
	}
	if out := x.process(xcRTP(8, 2, 1160, make([]byte, 160))); out != nil {
		t.Fatalf("the stopped translation gave %d packets", len(out))
	}
}

func xcRTP(pt uint8, seq uint16, ts uint32, payload []byte) []byte {
	b := make([]byte, 12+len(payload))
	b[0], b[1] = 0x80, pt
	binary.BigEndian.PutUint16(b[2:], seq)
	binary.BigEndian.PutUint32(b[4:], ts)
	binary.BigEndian.PutUint32(b[8:], 0xC0DE)
	copy(b[12:], payload)
	return b
}

// TestTranscodeFrameAmplification: one packet gives at most 240 ms of
// audio, and a stream at most what plays in real time after a burst. A
// 1400-byte payload of NO_DATA entries used to be decoded to 37 s of audio
// and sent on as 1866 packets.
func TestTranscodeFrameAmplification(t *testing.T) {
	x, err := newXcoder(sdp.Codec{PT: "97", Name: "AMR", Rate: 8000}, sdp.Codec{PT: "8", Name: "PCMA", Rate: 8000}, nil, nil, 20)
	if err != nil {
		t.Skip(err)
	}
	defer x.close()
	chain := func(n int) []byte { // bandwidth-efficient: CMR, then n NO_DATA entries
		var bits []bool
		put := func(v, k int) {
			for i := k - 1; i >= 0; i-- {
				bits = append(bits, v>>i&1 == 1)
			}
		}
		put(15, 4)
		for i := range n {
			e := 15<<1 | 1
			if i < n-1 {
				e |= 0x20
			}
			put(e, 6)
		}
		p := make([]byte, (len(bits)+7)/8)
		for i, b := range bits {
			if b {
				p[i/8] |= 0x80 >> (i % 8)
			}
		}
		return p
	}
	if out := x.process(xcRTP(97, 1, 0, chain(1866))); len(out) != 0 {
		t.Fatalf("one packet became %d", len(out))
	}
	// 240 ms packets as fast as they can be sent.
	total, start := 0, time.Now()
	for i := range 200 {
		total += len(x.process(xcRTP(97, uint16(2+i), uint32(i*1920), chain(12))))
	}
	allowed := 2*time.Second + time.Since(start)*5/4 + 240*time.Millisecond
	if limit := int(allowed/(20*time.Millisecond)) + 1; total > limit {
		t.Fatalf("200 packets of 240 ms became %d packets in %v, more than %d", total, time.Since(start), limit)
	}
	if total == 0 {
		t.Fatal("no audio translated")
	}
}

// TestTranscodeAnswerG722At16000: a desk phone answers the G.722 the relay
// added with G722/16000 (its sampling rate, not its RTP clock). The call
// is translated, on the clock the phone wrote; the answer used to be
// refused, and the caller was sent the phone's answer untranslated.
func TestTranscodeAnswerG722At16000(t *testing.T) {
	r := relay(t)
	caller := newEndpoint(t, "PCMA", 8, 8000, "", 0, 0)
	phone := newEndpoint(t, "G722", 9, 16000, "", 0, 0)
	fromCaller, fromPhone, offer, answer := call(t, r, caller, phone, SDP{CalleeCodecs: []string{"G722"}})
	if f := formatsOf(t, offer); strings.Join(f, ",") != "G722" || !strings.Contains(string(offer), "a=rtpmap:9 G722/8000") {
		t.Fatalf("the phone was offered %v:\n%s", f, offer)
	}
	if f := formatsOf(t, answer); strings.Join(f, ",") != "PCMA" {
		t.Fatalf("the caller was answered %v", f)
	}
	phone.sendTone(fromPhone, 1000, 10)
	if pcm, pts, _, _ := caller.receive(300 * time.Millisecond); pts[8] < 8 || share(pcm, 8000, 1000) < 0.5 {
		t.Fatalf("the caller got %v, share %.2f", pts, share(pcm, 8000, 1000))
	}
	caller.sendTone(fromCaller, 1000, 10)
	_, pts, _, raw := phone.receive(300 * time.Millisecond)
	if pts[9] < 8 {
		t.Fatalf("the phone got %v", pts)
	}
	var last uint32
	for i, p := range raw {
		ts := binary.BigEndian.Uint32(p[4:8])
		if i > 0 && ts-last != 320 {
			t.Fatalf("timestamps step %d, not 20 ms at 16000", ts-last)
		}
		last = ts
	}
}

// TestTranscodeAnswerKeepsOfferedClock: an answer that gives a format the
// relay offered another clock rate gets the format as offered (the
// payload type is the relay's); one that names a codec the relay cannot
// translate is refused, and the refusal is logged with the codecs.
func TestTranscodeAnswerKeepsOfferedClock(t *testing.T) {
	r := relay(t)
	caller := newEndpoint(t, "PCMA", 8, 8000, "", 0, 0)
	trunk := newEndpoint(t, "PCMU", 0, 16000, "", 0, 0)
	fromCaller, _, _, answer := call(t, r, caller, trunk, SDP{CalleeCodecs: []string{"PCMU"}})
	if f := formatsOf(t, answer); strings.Join(f, ",") != "PCMA" {
		t.Fatalf("the caller was answered %v", f)
	}
	caller.sendTone(fromCaller, 1000, 10)
	_, pts, _, raw := trunk.receive(300 * time.Millisecond)
	if pts[0] < 8 {
		t.Fatalf("the trunk got %v", pts)
	}
	if step := binary.BigEndian.Uint32(raw[1][4:8]) - binary.BigEndian.Uint32(raw[0][4:8]); step != 160 {
		t.Fatalf("timestamps step %d, not 20 ms at 8000", step)
	}
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	ctx := context.Background()
	if _, err := r.Offer(ctx, SDP{Key: "u", CallID: "call-u", FromCaller: true, CalleeCodecs: []string{"PCMU"}, Body: caller.sdp()}); err != nil {
		t.Fatal(err)
	}
	odd := strings.Replace(string(trunk.sdp()), "a=rtpmap:0 PCMU/16000", "a=rtpmap:0 NOSUCH/8000", 1)
	if _, err := r.Answer(ctx, SDP{Key: "u", CallID: "call-u", Body: []byte(odd)}); !errors.Is(err, ErrNoCodec) {
		t.Fatalf("an answer with no codec the relay translates: %v", err)
	}
	if out := buf.String(); !strings.Contains(out, "level=WARN") || !strings.Contains(out, "call-u") || !strings.Contains(out, "NOSUCH/8000") {
		t.Fatalf("logged:\n%s", out)
	}
}
