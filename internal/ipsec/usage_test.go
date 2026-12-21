package ipsec

import (
	"sync"
	"testing"
)

func usageManager() *Manager {
	return &Manager{min: 4096, max: 4099, next: make(map[[2]uint32]uint32), used: make(map[uint32]bool), Disabled: true}
}

func TestSPIUsage(t *testing.T) {
	m := usageManager()
	// Reservations restored before the first scrape, and pending, not installed yet.
	m.Reserve(8192, 8192, 8195, 8196)
	pc, ps, err := m.AllocSPIs()
	if err != nil {
		t.Fatal(err)
	}
	ranges := [][2]uint32{{0, 0}, {8192, 8196}}
	check := func(a, b SPIStats) {
		t.Helper()
		got := m.Usage(ranges)
		if got[0] != a || got[1] != b {
			t.Fatalf("got %+v, want %+v %+v", got, a, b)
		}
	}
	check(SPIStats{2, 3, 0}, SPIStats{2, 4, 0})
	// The final identifier cannot form a pair. Partial allocation must roll back.
	if _, _, err = m.AllocSPIs(); err == nil {
		t.Fatal("expected exhaustion")
	}
	check(SPIStats{2, 3, 1}, SPIStats{2, 4, 0})
	m.Reserve(8193, 8194, 8194)
	if _, _, err = m.AllocSPIsIn(8192, 8196); err == nil {
		t.Fatal("expected exhaustion")
	}
	check(SPIStats{2, 3, 1}, SPIStats{4, 4, 1})
	m.ReleaseSPIs(pc, ps, pc, 8194, 8194)
	check(SPIStats{0, 3, 1}, SPIStats{3, 4, 1})
	// Reload with one range widened. The high endpoint is exclusive.
	ranges[1][1] = 8197
	check(SPIStats{0, 3, 1}, SPIStats{4, 5, 0})
	m.ReleaseSPIs(8192, 8193, 8195, 8196)
	check(SPIStats{0, 3, 1}, SPIStats{0, 5, 0})
	if m.Count() != 0 {
		t.Fatal("leaked SPI")
	}
}

func TestSPIUsageConcurrent(t *testing.T) {
	m := usageManager()
	ranges := [][2]uint32{{10000, 10032}}
	var g sync.WaitGroup
	for i := 0; i < 8; i++ {
		g.Go(func() {
			for j := 0; j < 250; j++ {
				a, b, err := m.AllocSPIsIn(10000, 10032)
				if err != nil {
					t.Error(err)
					return
				}
				s := m.Usage(ranges)[0]
				if s.Allocated < 2 || s.Allocated > 16 || s.Allocated%2 != 0 || s.Capacity != 32 || s.Exhaustions != 0 {
					t.Errorf("inconsistent snapshot: %+v", s)
					return
				}
				m.ReleaseSPIs(a, b)
			}
		})
	}
	g.Wait()
	if m.Usage(ranges)[0].Allocated != 0 {
		t.Fatal("leaked SPI after parallel release")
	}
}
