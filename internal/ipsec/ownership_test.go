package ipsec

import "testing"

func TestInboundSPIOwnership(t *testing.T) {
	for _, pool := range [][2]uint32{{65536, 66536}, {32768, 67536}, {67616, 102384}} {
		lo, hi := pool[0], pool[1]
		if inboundOwned(lo-1, lo, hi) || !inboundOwned(lo, lo, hi) || !inboundOwned(hi-1, lo, hi) || inboundOwned(hi, lo, hi) {
			t.Fatal("cleanup can only own allocated interval", pool)
		}
	}
}
