// Package stripe provides counters that many cores can increment without
// sharing a cache line (the per-message counters of the transport and
// transaction layers).
package stripe

import (
	"math/rand/v2"
	"sync/atomic"
)

const n = 32

type cell struct {
	v atomic.Uint64
	_ [56]byte // keep cells on separate cache lines
}

// Counter is a striped monotonic counter.
type Counter struct{ cells [n]cell }

// Add adds d.
func (c *Counter) Add(d uint64) { c.cells[rand.Uint32()%n].v.Add(d) }

// Load returns the total.
func (c *Counter) Load() uint64 {
	var t uint64
	for i := range c.cells {
		t += c.cells[i].v.Load()
	}
	return t
}
