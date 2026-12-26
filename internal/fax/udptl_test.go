package fax

import "testing"

// received unpacks a datagram and returns the sequence numbers of the
// IFPs it yields, checking each carries its own (data[1] is its number).
func received(t *testing.T, rx *udptl, p []byte) []int {
	t.Helper()
	ifps, err := rx.unpack(p)
	if err != nil {
		t.Fatal(err)
	}
	var seqs []int
	for _, f := range ifps {
		if len(f.data) < 2 || f.data[1] != byte(f.seq) {
			t.Fatalf("seq %d carries % x", f.seq, f.data)
		}
		seqs = append(seqs, int(f.seq))
	}
	return seqs
}

// TestUDPTLForgedJump: one datagram with a sequence number far ahead (a
// forged or stray one) no longer moves the expected number: every genuine
// packet after it was dropped as late (MSG-13).
func TestUDPTLForgedJump(t *testing.T) {
	tx, rx := newUDPTL(3, 400), newUDPTL(3, 400)
	for i := 0; i < 3; i++ {
		received(t, rx, tx.pack([]byte{0xD0, byte(i)}))
	}
	if got := received(t, rx, []byte{0x7F, 0x00, 0x02, 0xD0, 0x00}); len(got) != 0 { // seq 32512
		t.Fatalf("forged datagram gave %v", got)
	}
	for i := 3; i < 200; i++ {
		if got := received(t, rx, tx.pack([]byte{0xD0, byte(i)})); len(got) != 1 || got[0] != i {
			t.Fatalf("genuine %d gave %v", i, got)
		}
	}
	// Forged datagrams that do not follow one another never take over.
	for i, seq := range []uint16{9000, 20000, 9001, 31000} {
		if got := received(t, rx, []byte{byte(seq >> 8), byte(seq), 0x02, 0xD0, byte(seq)}); len(got) != 0 {
			t.Fatalf("forged %d gave %v", i, got)
		}
		if got := received(t, rx, tx.pack([]byte{0xD0, byte(200 + i)})); len(got) != 1 {
			t.Fatalf("genuine after forged %d gave %v", i, got)
		}
	}
}

// TestUDPTLRestart: a sender that starts its numbering again (or jumps
// past a long loss) is followed once a few of its packets have come in a
// row, with those recovered from the redundancy; going backwards wedged
// the stream for 32768 packets.
func TestUDPTLRestart(t *testing.T) {
	tx, rx := newUDPTL(3, 400), newUDPTL(3, 400)
	for i := 0; i < 500; i++ {
		tx.pack([]byte{0xD0, byte(i)})
	}
	for i := 500; i < 505; i++ {
		received(t, rx, tx.pack([]byte{0xD0, byte(i)}))
	}
	tx = newUDPTL(3, 400) // numbering from 0 again
	var got []int
	for i := 0; i < 10; i++ {
		got = append(got, received(t, rx, tx.pack([]byte{0xD0, byte(i)}))...)
	}
	if len(got) != 10 {
		t.Fatalf("after the restart: %v", got)
	}
	for i, s := range got {
		if s != i {
			t.Fatalf("after the restart: %v", got)
		}
	}
	// Late and duplicate packets are dropped, as before.
	if got := received(t, rx, tx.pack([]byte{0xD0, 10})); len(got) != 1 {
		t.Fatalf("next: %v", got)
	}
	tx2 := newUDPTL(3, 400)
	for i := 0; i < 8; i++ {
		tx2.pack([]byte{0xD0, byte(i)})
	}
	if got := received(t, rx, tx2.pack([]byte{0xD0, 8})); len(got) != 0 {
		t.Fatalf("late: %v", got)
	}
}

// FuzzUDPTL: unpacking any datagram, twice (as a duplicate), neither
// panics nor yields IFPs out of order.
func FuzzUDPTL(f *testing.F) {
	tx := newUDPTL(3, 400)
	f.Add(tx.pack([]byte{1, 2, 3}))
	f.Add(tx.pack([]byte{0xD0, 1}))
	f.Add([]byte{0x7F, 0x00, 0x02, 0xD0, 0xEE})
	f.Add([]byte{0x00, 0x05, 0x81, 0x00, 0x00, 0x03, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) {
		rx := newUDPTL(3, 400)
		for range 2 {
			ifps, err := rx.unpack(b)
			if err != nil && len(ifps) != 0 {
				t.Fatal("IFPs with an error")
			}
			if len(ifps) > 64 {
				t.Fatalf("%d IFPs from one datagram", len(ifps))
			}
			for i := 1; i < len(ifps); i++ {
				if int16(ifps[i].seq-ifps[i-1].seq) <= 0 {
					t.Fatalf("IFPs out of order: %d then %d", ifps[i-1].seq, ifps[i].seq)
				}
			}
		}
	})
}
