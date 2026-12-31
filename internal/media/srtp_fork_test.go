package media

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// TestForkedDevicesCountForThemselves: every device of a group rings with the
// same relay key. One gives early media (183 with SDP) while the caller's
// sequence numbers wrap, and another answers. It has seen no packet of the
// call, so its audio starts at the beginning. When the first one answers after
// all, it goes on where it was.
func TestForkedDevicesCountForThemselves(t *testing.T) {
	r := relay(t)
	caller, first, second := newSRTPParty(t, 0x7777), newSRTPParty(t, 0x1111), newSRTPParty(t, 0x2222)
	ctx := context.Background()
	out, err := r.Offer(ctx, SDP{Key: "k", CallID: "c", FromCaller: true, CalleeSRTP: true, Body: plainSDP(caller, "sendrecv")})
	if err != nil {
		t.Fatal(err)
	}
	secured, err := r.SecureOffer("k", false, out)
	if err != nil {
		t.Fatal(err)
	}
	_, offered := cryptoOf(t, secured)
	relayKey := offered[0]
	var toCaller netip.AddrPort // where the caller sends its audio
	keys, heard := map[*party]cryptoLine{}, map[*party]*srtpContext{}
	answer := func(p *party, provisional bool) {
		t.Helper()
		if _, ok := keys[p]; !ok {
			keys[p], _ = newCrypto(relayKey.Tag, relayKey.Key.Suite)
			heard[p], _ = newSRTPContext(relayKey.Key)
		}
		ans, err := r.Answer(ctx, SDP{Key: "k", CallID: "c", FromCaller: false, Provisional: provisional, Body: srtpSDP(p, "RTP/SAVP", keys[p])})
		if err != nil {
			t.Fatal(err)
		}
		toCaller = target(t, ans)
	}
	seq := uint16(65510)
	hears := func(p *party, who string, packets int) {
		t.Helper()
		for i := range packets {
			caller.write(t, toCaller, rtpPacket(caller.ssrc, seq, make([]byte, 160)))
			seq++
			got := p.recvRaw(2 * time.Second)
			if got == nil {
				t.Fatalf("packet %d did not reach %s", i, who)
			}
			if _, err := heard[p].unprotectRTP(got); err != nil {
				t.Fatalf("packet %d at %s: %v", i, who, err)
			}
		}
	}
	answer(first, true)
	hears(first, "the first device, early", 50) // the numbers wrap
	answer(second, true)
	hears(second, "the second device, early", 50)
	answer(first, false)
	hears(first, "the first device, which answers", 50)
	if n := len(r.sessions["k"].streams[0].sdes[1].former); n != 1 {
		t.Errorf("%d former devices remembered, want 1", n)
	}
}
