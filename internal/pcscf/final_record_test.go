package pcscf

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

func TestCompactFinalRoundTrip(t *testing.T) {
	for _, ip := range []string{"192.0.2.10", "2001:db8:1234:5678:abcd::10"} {
		for _, id := range []string{"1234567890abcdef-aabbccdd", "call|one@ims.test", strings.Repeat("z", 300)} {
			original := legRecord{Version: 1, Since: 1111111111111111111, Answered: time.Unix(1776166000, 123456789).UTC(), Audio: &media.SessionToken{
				Key: calls.Key("pcscf", id, "term-7"), CallID: id, Addr: netip.MustParseAddr(ip), Incarnation: "0123456789abcdef0123456789abcdef"}}
			compact, ok := original.compactFinal()
			if !ok {
				t.Fatal("final marker missing")
			}
			legacy, err := json.Marshal(original)
			if err != nil {
				t.Fatal(err)
			}
			for _, data := range [][]byte{compact, legacy} {
				var got legRecord
				if err := readLegRecord(data, &got); err != nil || got.Version != original.Version || got.Since != original.Since || !got.Answered.Equal(original.Answered) || got.Leg != nil || got.Audio == nil || *got.Audio != *original.Audio {
					t.Fatalf("record changed: %+v %v", got, err)
				}
			}
			original.Leg = &sharedLeg{}
			if _, ok := original.compactFinal(); ok {
				t.Fatal("a call still in progress was compacted")
			}
		}
	}
}

func TestCompactFinalDelivery(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		name := "original"
		if replaced {
			name = "new session with same key"
		}
		t.Run(name, func(t *testing.T) {
			_, e := callEdges(t, "a", "b")
			a, b := e[0], e[1]
			at := netip.MustParseAddr("127.0.0.1")
			a.take(0)
			key := calls.Key("pcscf", legID, "term")
			audioOf(t, a.audioAt(t, at, 43900), at, key, legID, 43900)
			a.answer(t, legID, "term")
			a.Calls.Update(key, func(c *calls.Call) { c.Media = "builtin" })
			a.shareLeg(key)
			w := a.leg(key)
			if data, _, ok := a.CompactLegRecord(w.name); !ok || !json.Valid(data) {
				t.Fatal("live leg changed wire format")
			}
			a.Calls.End(key, 200, "", "ue")
			w = a.leg(key)
			data, until, ok := a.CompactLegRecord(w.name)
			if !ok || !until.Equal(w.until) || !bytes.HasPrefix(data, []byte(compactLegHeader)) {
				t.Fatal("missing compact final record")
			}
			r := b.audioAt(t, at, 43800)
			b.take(0)
			audioOf(t, r, at, key, legID, 43800)
			b.MediaCame([]string{key})
			before, ok := r.ActiveToken(key)
			if !ok {
				t.Fatal("missing original generation")
			}
			for n := 0; n < len(data); n++ {
				if _, err := b.KeepLeg(w.name, data[:n], w.rev, w.until); err == nil {
					t.Fatalf("accepted truncated record of length %d", n)
				}
			}
			for _, pos := range []int{1, 2, 35, 40} {
				bad := bytes.Clone(data)
				bad[pos] = 255
				if _, err := b.KeepLeg(w.name, bad, w.rev, w.until); err == nil {
					t.Fatalf("accepted malformed record at %d", pos)
				}
			}
			if _, err := b.KeepLeg("another", data, w.rev, w.until); err == nil {
				t.Fatal("accepted wrong leg name")
			}
			w.data = data
			if replaced {
				w.data[19] ^= 1
			}
			b.hearsLeg(t, w)
			if replaced {
				time.Sleep(30 * time.Millisecond)
				if tok, ok := r.ActiveToken(key); !ok || tok != before {
					t.Fatal("different generation was removed")
				}
			} else {
				eventually(t, "the exact audio generation to end", func() bool { return r.FreePorts() == r.PortPairs() })
			}
			if b.liveLegs() != 0 || len(b.records()) != 0 {
				t.Fatal("the final marker reopened or recorded an old call")
			}
		})
	}
}
