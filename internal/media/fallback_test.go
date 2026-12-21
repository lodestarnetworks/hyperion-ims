package media

import (
	"bytes"
	"context"
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

var (
	handsetTakes = []string{"AMR-WB", "AMR", "EVS"}
	phoneTakes   = []string{"G722", "PCMA", "PCMU"}
)

// TestCodecFallback: an offer on its way to a phone that takes none of its
// codecs gets that kind of phone's codecs added, and nothing else; the
// relay translates when the phone picks one.
func TestCodecFallback(t *testing.T) {
	r := relay(t)
	desk := newEndpoint(t, "G722", 9, 8000, "", 101, 8000)
	// The handset answers with the payload types the relay offered it.
	handset := newEndpoint(t, "AMR-WB", 96, 16000, "mode-change-capability=2;max-red=0", 98, 16000)
	fromDesk, fromHandset, offer, answer := call(t, r, desk, handset, SDP{CalleeTakes: handsetTakes})
	if f := strings.Join(formatsOf(t, offer), ","); f != "G722,TELEPHONE-EVENT,AMR-WB,AMR,TELEPHONE-EVENT" {
		t.Fatalf("the handset must be offered the desk phone's codec, then AMR-WB and AMR: %s\n%s", f, offer)
	}
	if f := strings.Join(formatsOf(t, answer), ","); f != "G722,TELEPHONE-EVENT" || !strings.Contains(string(answer), "9 G722/8000") {
		t.Fatalf("the desk phone must be answered with its own G.722: %s\n%s", f, answer)
	}
	if s := r.Sessions(); len(s) != 1 || s[0].Transcoding != "G722 ↔ AMR-WB" {
		t.Fatalf("sessions: %+v", s)
	}
	desk.sendTone(fromDesk, 1000, 25)
	if pcm, pts, _, _ := handset.receive(300 * time.Millisecond); pts[96] < 20 || share(pcm[len(pcm)/3:], 16000, 1000) < 0.8 {
		t.Fatalf("handset side: %v, share %.2f", pts, share(pcm, 16000, 1000))
	}
	handset.sendTone(fromHandset, 600, 25)
	if pcm, pts, _, _ := desk.receive(300 * time.Millisecond); pts[9] < 20 || share(pcm[len(pcm)/3:], 16000, 600) < 0.8 {
		t.Fatalf("desk phone side: %v, share %.2f", pts, share(pcm, 16000, 600))
	}

	// The handset offers again (a hold, a session refresh). Where its
	// offer goes is not a phone this relay knows the kind of, so it
	// carries everything the relay translates, and the desk phone finds
	// its codec in it.
	ctx := context.Background()
	handset.pt, handset.tePT = 104, 100
	reoffer, err := r.Offer(ctx, SDP{Key: "t", FromCaller: false, Body: handset.sdp()})
	if err != nil {
		t.Fatal(err)
	}
	if f := strings.Join(formatsOf(t, reoffer), ","); !strings.HasPrefix(f, "AMR-WB,TELEPHONE-EVENT,") || !strings.Contains(f, "G722") || !strings.Contains(f, "PCMA") {
		t.Fatalf("the handset's new offer at the desk phone: %s", f)
	}
	reanswer, err := r.Answer(ctx, SDP{Key: "t", FromCaller: true, Body: desk.sdp()})
	if err != nil {
		t.Fatal(err)
	}
	if f := strings.Join(formatsOf(t, reanswer), ","); f != "AMR-WB,TELEPHONE-EVENT" || !strings.Contains(string(reanswer), "104 AMR-WB/16000") {
		t.Fatalf("the handset must be answered with its own AMR-WB: %s\n%s", f, reanswer)
	}
	if s := r.Sessions(); s[0].Transcoding != "G722 ↔ AMR-WB" {
		t.Fatalf("after the handset's new offer: %q", s[0].Transcoding)
	}
	handset.sendTone(target(t, reanswer), 600, 25)
	if pcm, pts, _, _ := desk.receive(300 * time.Millisecond); pts[9] < 20 || share(pcm[len(pcm)/3:], 16000, 600) < 0.8 {
		t.Fatalf("desk phone side after the handset's new offer: %v, share %.2f", pts, share(pcm, 16000, 600))
	}
}

// TestCodecFallbackLeavesOtherCallsAlone: an offer that has a codec the
// phone takes passes as it came and its packets are not touched; a party's
// own offer is never added to on its own account.
func TestCodecFallbackLeavesOtherCallsAlone(t *testing.T) {
	// Handset to handset.
	r := relay(t)
	a := newEndpoint(t, "AMR-WB", 104, 16000, "mode-change-capability=2;max-red=0", 100, 16000)
	b := newEndpoint(t, "AMR-WB", 104, 16000, "mode-change-capability=2;max-red=0", 100, 16000)
	fromA, _, offer, answer := call(t, r, a, b, SDP{CallerTakes: handsetTakes, CalleeTakes: handsetTakes})
	if !bytes.Equal(formatLine(offer), formatLine(a.sdp())) || strings.Join(formatsOf(t, answer), ",") != "AMR-WB,TELEPHONE-EVENT" {
		t.Fatalf("an offer with a codec the phone takes was changed:\n%s\n%s", offer, answer)
	}
	if s := r.Sessions(); s[0].Transcoding != "" {
		t.Fatalf("no translation expected: %q", s[0].Transcoding)
	}
	a.sendTone(fromA, 1000, 3)
	if _, _, _, raw := b.receive(150 * time.Millisecond); len(raw) != 3 || binary.BigEndian.Uint32(raw[0][8:12]) != 0xC0DE || !bytes.Equal(raw[0][:2], []byte{0x80, 104}) {
		t.Fatalf("packets must pass through unchanged: %d", len(raw))
	}
	if _, err := r.Delete(context.Background(), "t"); err != nil {
		t.Fatal(err)
	}

	// A desk phone's own offer, on a leg that knows only the caller's kind
	// (the registrar, for a call the phone makes): nothing is added.
	desk := newEndpoint(t, "G722", 9, 8000, "", 101, 8000)
	far := newEndpoint(t, "G722", 9, 8000, "", 101, 8000)
	_, _, offer, _ = call(t, r, desk, far, SDP{CallerTakes: phoneTakes})
	if !bytes.Equal(formatLine(offer), formatLine(desk.sdp())) {
		t.Fatalf("a phone's own offer was changed:\n%s", offer)
	}
	if _, err := r.Delete(context.Background(), "t"); err != nil {
		t.Fatal(err)
	}

	// A handset's offer on its way to a desk phone: G.722 and G.711 after
	// the handset's own, and neither Opus nor G.729.
	_, _, offer, _ = call(t, r, a, desk, SDP{CalleeTakes: phoneTakes})
	if f := strings.Join(formatsOf(t, offer), ","); f != "AMR-WB,TELEPHONE-EVENT,G722,PCMA,PCMU,TELEPHONE-EVENT" {
		t.Fatalf("the desk phone must be offered the handset's codec, then G.722 and G.711: %s", f)
	}
	if s := r.Sessions(); s[0].Transcoding != "AMR-WB ↔ G722" {
		t.Fatalf("handset to desk phone: %q", s[0].Transcoding)
	}
}

// formatLine is an SDP's m= line without its port.
func formatLine(body []byte) []byte {
	for _, l := range bytes.Split(body, []byte("\r\n")) {
		if bytes.HasPrefix(l, []byte("m=audio ")) {
			f := bytes.SplitN(l, []byte(" "), 3)
			return f[2]
		}
	}
	return nil
}
