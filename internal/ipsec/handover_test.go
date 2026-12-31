package ipsec

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

// TestKernelHandover: a node that takes associations over from another one
// begins above the numbers that one has used, and does not forget what it has
// received itself. It needs what TestKernelDatapath does, but no address.
func TestKernelHandover(t *testing.T) {
	if os.Getenv("HYPERION_IPSEC_NETNS") != "1" {
		t.Skip("needs root in a dedicated network namespace (HYPERION_IPSEC_NETNS=1)")
	}
	m, err := NewManager(4096, 8192)
	if err != nil {
		t.Fatal(err)
	}
	pc := netip.MustParseAddr("10.99.1.1")
	made := func(turn int, key byte, alg, ealg string) *SA {
		return &SA{UE: netip.MustParseAddr("10.99.1.2"), PCSCF: pc, PortUC: 6100, PortUS: 6101, SPIUC: 31001, SPIUS: 31002, PortPC: 5100, PortPS: 5101,
			SPIPC: 4100, SPIPS: 4101, Alg: alg, EAlg: ealg, IK: bytes.Repeat([]byte{key}, 16), CK: append(bytes.Repeat([]byte{key + 1}, 8), bytes.Repeat([]byte{key + 2}, 8)...), Turn: turn}
	}
	put := func(sa *SA) *SA {
		t.Helper()
		if err := m.Install(sa); err != nil {
			t.Fatal(err)
		}
		return sa
	}
	inKernel := func(sa *SA) (states []*netlink.XfrmState) {
		t.Helper()
		for _, id := range sa.ids() {
			st, err := netlink.XfrmStateGet(id)
			if err != nil {
				t.Fatalf("SPI %d: %v", id.Spi, err)
			}
			states = append(states, st)
		}
		return states
	}
	numbers := func(what string, sa *SA, turn uint32) {
		t.Helper()
		for i, st := range inKernel(sa) {
			want := turn << 24
			if i < toUE {
				want = 0 // it sends nothing by these
			}
			if st.Replay == nil || st.Replay.OSeq != want {
				t.Errorf("%s: the association with SPI %d goes on after %v, want %#x", what, st.Spi, st.Replay, want)
			}
			if auth, _ := AuthAlgo(sa.Alg, sa.IK); !sameAlgo(st.Auth, auth) {
				t.Errorf("%s: the kernel has another integrity key for SPI %d", what, st.Spi)
			}
			if crypt, _ := CryptAlgo(sa.EAlg, sa.CK); !sameAlgo(st.Crypt, crypt) {
				t.Errorf("%s: the kernel has another encryption key for SPI %d", what, st.Spi)
			}
		}
	}
	empty := func(what string) {
		t.Helper()
		states, _ := netlink.XfrmStateList(netlink.FAMILY_ALL)
		policies, _ := netlink.XfrmPolicyList(netlink.FAMILY_ALL)
		if len(states) != 0 || len(policies) != 0 {
			t.Fatalf("%s: %d states and %d policies are left", what, len(states), len(policies))
		}
	}
	for _, c := range [][2]string{{"hmac-sha-1-96", "aes-cbc"}, {"hmac-md5-96", "des-ede3-cbc"}, {"hmac-sha-1-96", "null"}} {
		what := c[0] + " " + c[1]
		numbers(what+", agreed here", put(made(0, 7, c[0], c[1])), 0)
		m.Remove(made(0, 7, c[0], c[1]))
		sa := put(made(1, 7, c[0], c[1]))
		numbers(what+", handed over", sa, 1)

		// Some packets have come in. A later turn leaves that as it is.
		in := inKernel(sa)[0]
		in.Replay = &netlink.XfrmReplayState{Seq: 77, BitMap: 5}
		for _, err := range []error{m.h.XfrmStateDel(in), m.h.XfrmStateAdd(in)} {
			if err != nil {
				t.Fatal(err)
			}
		}
		later := made(4, 7, c[0], c[1])
		if err := m.Raise(later); err != nil {
			t.Fatal(err)
		}
		numbers(what+", raised", later, 4)
		put(made(2, 7, c[0], c[1]))
		numbers(what+", an earlier turn after that", later, 4)
		if r := inKernel(sa)[0].Replay; r == nil || r.Seq != 77 || r.BitMap != 5 {
			t.Errorf("%s: what has been received is not known any more: %v", what, r)
		}

		// Another node has received some since. That is known here then, and what this
		// one has received itself is still. The rest goes on as it is, where it is.
		added := inKernel(sa)[0].Statistics.AddTime
		time.Sleep(time.Until(time.Unix(int64(added)+1, 0)) + 10*time.Millisecond) // the kernel tells whole seconds
		heard := made(4, 7, c[0], c[1])
		heard.Received = [2]Received{{Seq: 80, Seen: 0b1001}, {Seq: 3, Seen: 0b111}}
		if err := m.Raise(heard); err != nil {
			t.Fatal(err)
		}
		heard.Received = [2]Received{{Seq: 60, Seen: 1}, {}} // an earlier word
		if err := m.Raise(heard); err != nil {
			t.Fatal(err)
		}
		heard.Received, heard.Kernel = [2]Received{}, true
		if got := m.ReceivedBy(heard); got != [2]Received{{Seq: 80, Seen: 1<<20 | 0b101001}, {Seq: 3, Seen: 0b111}} {
			t.Errorf("%s: received by now: %b", what, got)
		}
		numbers(what+", with what another node has received", later, 4)
		if now := inKernel(sa)[0].Statistics.AddTime; now != added {
			t.Errorf("%s: the association was taken out for that, and added again: %d, was %d", what, now, added)
		}

		// Restored without its keys.
		back := made(0, 7, c[0], c[1])
		back.IK, back.CK, back.Kernel = nil, nil, true
		if !m.Recall(back) || !back.Same(later) || back.Turn != 4 || len(back.IK) != 16 || (len(back.CK) == 16) != (c[1] != "null") {
			t.Errorf("%s: recalled %+v", what, back)
		}

		// Another agreement under the same SPIs, as handsets make them.
		numbers(what+", agreed anew", put(made(1, 40, c[0], c[1])), 1)
		m.Remove(sa)
		empty(what)
		if gone := made(0, 7, c[0], c[1]); m.Recall(&SA{UE: gone.UE, PCSCF: pc, SPIPS: gone.SPIPS, Kernel: true}) {
			t.Errorf("%s: recalled what the kernel does not have", what)
		}
	}

	fresh := made(1, 7, "hmac-sha-1-96", "null") // handed over with what was received
	fresh.Received = [2]Received{{Seq: 9, Seen: 0b11}, {}}
	if got := m.ReceivedBy(put(fresh)); got != fresh.Received {
		t.Errorf("handed over with %b, the kernel has %b", fresh.Received, got)
	}
	m.Remove(fresh)

	put(made(255, 7, "hmac-sha-1-96", "null"))
	if err := m.Install(made(256, 7, "hmac-sha-1-96", "null")); err == nil {
		t.Error("an association goes on although its numbers are used up")
	}
	m.Remove(made(0, 7, "hmac-sha-1-96", "null"))

	// The SPI belongs to an association with another host.
	other := made(1, 7, "hmac-sha-1-96", "null")
	other.UE, other.SPIUC, other.SPIUS, other.SPIPC = netip.MustParseAddr("10.99.1.3"), 31003, 31004, 4102
	put(other)
	if err := m.Install(made(1, 7, "hmac-sha-1-96", "null")); !errors.Is(err, ErrTaken) {
		t.Errorf("an association with the SPI of another host's: %v", err)
	}
	numbers("the other host's", other, 1)
	m.Remove(other)
	empty("at the end")
}

// TestReceivedElsewhere: two nodes have received packets of one SA. What either has
// had is known, and one that neither has had is not taken for received: it may be on
// its way.
func TestReceivedElsewhere(t *testing.T) {
	for _, tc := range []struct{ a, b, both Received }{
		{Received{}, Received{}, Received{}},
		{Received{5, 0b11111}, Received{}, Received{5, 0b11111}},
		{Received{5, 0b11111}, Received{5, 0b10001}, Received{5, 0b11111}},
		{Received{7, 0b1}, Received{5, 0b11111}, Received{7, 0b1111101}},
		{Received{100, 0b1}, Received{69, 0b11}, Received{100, 1<<31 | 0b1}},
		{Received{100, 0b1}, Received{5, 0b11111}, Received{100, 0b1}},
	} {
		if x, y := tc.a.With(tc.b), tc.b.With(tc.a); x != tc.both || y != tc.both {
			t.Errorf("%b and %b: %b and %b, want %b", tc.a, tc.b, x, y, tc.both)
		}
		a, b := SA{Turn: 1, Received: [2]Received{1: tc.a}}, SA{Turn: 1, Received: [2]Received{1: tc.b}}
		if a.Behind(&b) != (tc.a != tc.both) {
			t.Errorf("%b is behind %b: %v", tc.a, tc.b, a.Behind(&b))
		}
		if a.Learn(&b); a.Behind(&b) || b.Behind(&a) != (tc.b != tc.both) || a.Behind(&SA{Turn: 1}) || !a.Behind(&SA{Turn: 2}) {
			t.Errorf("after it has learnt of %b it has %b", tc.b, a.Received)
		}
	}
}

// TestSameAssociation: another agreement between the same ports is another
// association, also under the same SPIs. Keys that one side does not know say
// nothing.
func TestSameAssociation(t *testing.T) {
	one := SA{UE: netip.MustParseAddr("10.99.1.2"), PCSCF: netip.MustParseAddr("10.99.1.1"), PortUC: 1, PortUS: 2, PortPC: 3, PortPS: 4, SPIUC: 5, SPIUS: 6, SPIPC: 7, SPIPS: 8,
		Alg: "hmac-sha-1-96", EAlg: "null", IK: []byte("0123456789abcdef"), CK: []byte("fedcba9876543210")}
	for _, tc := range []struct {
		name   string
		change func(sa *SA)
		same   bool
	}{
		{"itself", func(sa *SA) {}, true},
		{"handed over", func(sa *SA) { sa.Turn, sa.Kernel = 3, true }, true},
		{"without its keys", func(sa *SA) { sa.IK, sa.CK = nil, nil }, true},
		{"with another key", func(sa *SA) { sa.IK = []byte("another key 0123") }, false},
		{"with another SPI", func(sa *SA) { sa.SPIPC = 9 }, false},
		{"from another port", func(sa *SA) { sa.PortUC = 9 }, false},
		{"another host's", func(sa *SA) { sa.UE = netip.MustParseAddr("10.99.1.3") }, false},
	} {
		sa := one
		tc.change(&sa)
		if one.Same(&sa) != tc.same || sa.Same(&one) != tc.same {
			t.Errorf("%s: the same: %v", tc.name, !tc.same)
		}
	}
}

// TestKernelSameSPIsAgain: a handset that has attached anew agrees on an
// association under the SPIs that its last one had, at the same address. The
// kernel has the new keys then, in both directions, and counts from the start.
func TestKernelSameSPIsAgain(t *testing.T) {
	if os.Getenv("HYPERION_IPSEC_NETNS") != "1" {
		t.Skip("needs root in a dedicated network namespace (HYPERION_IPSEC_NETNS=1)")
	}
	m, err := NewManager(4096, 8192)
	if err != nil {
		t.Fatal(err)
	}
	made := func(key byte) *SA {
		return &SA{UE: netip.MustParseAddr("10.99.1.2"), PCSCF: netip.MustParseAddr("10.99.1.1"), PortUC: 6100, PortUS: 6101, SPIUC: 1111, SPIUS: 2222, PortPC: 5100, PortPS: 5101,
			SPIPC: 4100, SPIPS: 4101, Alg: "hmac-sha-1-96", EAlg: "aes-cbc", IK: bytes.Repeat([]byte{key}, 16), CK: bytes.Repeat([]byte{key + 1}, 16)}
	}
	for _, key := range []byte{7, 20, 20} { // the last one again, as after a restart
		sa := made(key)
		if err := m.Install(sa); err != nil {
			t.Fatal(err)
		}
		auth, _ := AuthAlgo(sa.Alg, sa.IK)
		crypt, _ := CryptAlgo(sa.EAlg, sa.CK)
		for _, id := range sa.ids() {
			st, err := netlink.XfrmStateGet(id)
			if err != nil {
				t.Fatalf("SPI %d: %v", id.Spi, err)
			}
			if !sameAlgo(st.Auth, auth) || !sameAlgo(st.Crypt, crypt) {
				t.Errorf("key %d: the kernel has other keys for SPI %d", key, st.Spi)
			}
		}
	}
	m.Remove(made(20))
	if states, _ := netlink.XfrmStateList(netlink.FAMILY_ALL); len(states) != 0 {
		t.Errorf("%d states are left", len(states))
	}
}
