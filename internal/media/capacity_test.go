package media

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

func capacityRelay(t testing.TB) *Relay {
	t.Helper()
	ip := netip.MustParseAddr("127.0.0.1")
	r, err := NewRelay([]Interface{
		{Name: "core", Bind: ip},
		{Name: "high", Bind: ip, PortMin: 49000, PortMax: 49007},
		{Name: "low", Bind: ip, PortMin: 9500, PortMax: 9503},
		{Name: "shared", Bind: ip, PortMin: 9500, PortMax: 9503},
		{Name: "default-alias", Bind: ip},
	}, 48000, 48019, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCapacitySnapshot(t *testing.T) {
	r := capacityRelay(t)
	defer func() {
		for _, s := range r.Sessions() {
			r.Delete(context.Background(), s.Key)
		}
	}()
	check := func(count, free, low int) {
		t.Helper()
		n, f, total, pools := r.Capacity()
		want := []PoolUsage{{Pool: "default", Free: 10, All: 10}, {Pool: "dedicated_1", Free: low, All: 2}, {Pool: "dedicated_2", Free: 4, All: 4}}
		if n != count || n != len(r.Sessions()) || f != free || f != r.FreePorts() || total != 16 || total != r.PortPairs() || !slices.Equal(pools, want) {
			t.Fatalf("sessions=%d free=%d pairs=%d pools=%+v", n, f, total, pools)
		}
		pools[0].Free = -1 // modifying the returned slice must not change later snapshots
	}
	check(0, 16, 2)
	party := newParty(t, "127.0.0.1", 1)
	d := SDP{Key: "call", CallID: "private-id", FromCaller: true, CallerIface: "shared", CalleeIface: "low", Body: party.sdp("sendrecv")}
	if _, err := r.Offer(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	check(1, 14, 0)
	r.sessions["call"].standby.Store(true)
	check(1, 14, 0)
	r.sessions["call"].standby.Store(false)
	d.Key = "pending"
	if _, err := r.Offer(context.Background(), d); !errors.Is(err, ErrNoPorts) {
		t.Fatalf("full pool: %v", err)
	}
	check(2, 14, 0)
	for _, key := range []string{"pending", "call"} {
		if _, err := r.Delete(context.Background(), key); err != nil {
			t.Fatal(err)
		}
	}
	check(0, 16, 2)
}

func TestCapacityConcurrent(t *testing.T) {
	r := capacityRelay(t)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 1000; j++ {
				_, free, total, pools := r.Capacity()
				var f, all int
				for _, pool := range pools {
					if pool.Free < 0 || pool.Free > pool.All {
						t.Errorf("invalid pool %+v", pool)
						return
					}
					f += pool.Free
					all += pool.All
				}
				if f != free || all != total || total != 16 {
					t.Errorf("inconsistent snapshot %+v", pools)
					return
				}
			}
		}()
	}
	close(start)
	for i := 0; i < 60; i++ {
		p, err := r.allocPair(r.iface("shared"))
		if err != nil {
			t.Error(err)
			break
		}
		p[0].conn.Close()
		p[1].conn.Close()
		r.release(p[0].pool, p[0].port)
	}
	wg.Wait()
	if r.FreePorts() != 16 {
		t.Fatal("port leak")
	}
}

func BenchmarkRelayCapacity(b *testing.B) {
	r := capacityRelay(b)
	for i := 0; i < 10000; i++ {
		k := strconv.Itoa(i)
		r.sessions[k] = &session{relay: r, key: k, created: time.Unix(int64(i), 0)}
	}
	b.Run("SessionList", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if len(r.Sessions()) != 10000 {
				b.Fatal()
			}
		}
	})
	b.Run("Capacity", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			n, _, _, _ := r.Capacity()
			if n != 10000 {
				b.Fatal()
			}
		}
	})
}
