package media

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// TestPacedRelay is an opt-in sizing experiment. Use an isolated loopback
// namespace with a high enough file limit (4 sockets/anchor on the relay).
// HYPERION_MEDIA_BENCH_STREAMS=500 go test -count=1 -run '^TestPacedRelay$' -v
// One child runs the real UDP relay. The parent sends and receives both sides
// of each call, so endpoint CPU and allocations are excluded from getrusage.
// No signaling transport, encryption, recording or transcoding is exercised.
func TestPacedRelay(t *testing.T) {
	v := os.Getenv("HYPERION_MEDIA_BENCH_STREAMS")
	if v == "" {
		t.Skip("opt-in: set HYPERION_MEDIA_BENCH_STREAMS")
	}
	count, err := strconv.Atoi(v)
	if err != nil || count < 1 || count > 4000 {
		t.Fatal("choose 1 to 4000 streams")
	}
	if os.Getenv("HYPERION_MEDIA_BENCH_CHILD") == "1" {
		if err := measureRelay(t, count); err != nil {
			fmt.Fprintln(os.Stderr, err)
			t.FailNow()
		}
		return
	}
	local := netip.MustParseAddr("127.0.0.1")
	sockets := make([]*net.UDPConn, 2*count)
	ports := make([]uint16, len(sockets))
	var wg sync.WaitGroup
	var received, unexpected atomic.Uint64
	defer func() {
		for _, c := range sockets {
			if c != nil {
				c.Close()
			}
		}
		wg.Wait()
	}()
	for i := range sockets {
		c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
		if err != nil {
			t.Fatal(err)
		}
		sockets[i] = c
		ports[i] = c.LocalAddr().(*net.UDPAddr).AddrPort().Port()
		wg.Go(func() {
			buf := make([]byte, 2048)
			for {
				n, _, err := c.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				if n != 172 || binary.BigEndian.Uint32(buf[8:12]) != uint32((i^1)+1) {
					unexpected.Add(1)
					continue
				}
				received.Add(1)
			}
		})
	}
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), path, "-test.run=^TestPacedRelay$")
	cmd.Env = append(os.Environ(), "HYPERION_MEDIA_BENCH_CHILD=1")
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		input.Close()
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	in, out := json.NewEncoder(input), json.NewDecoder(output)
	if err := in.Encode(ports); err != nil {
		t.Fatal(err)
	}
	var ingress []uint16
	if err := out.Decode(&ingress); err != nil || len(ingress) != len(ports) {
		t.Fatalf("relay setup: %v", err)
	}
	p := make([]byte, 172)
	p[0] = 0x80
	send := func(i, seq int) {
		binary.BigEndian.PutUint16(p[2:], uint16(seq))
		binary.BigEndian.PutUint32(p[4:], uint32(seq*160))
		binary.BigEndian.PutUint32(p[8:], uint32(i+1))
		if _, err := sockets[i].WriteToUDPAddrPort(p, netip.AddrPortFrom(local, ingress[i])); err != nil {
			t.Fatal(err)
		}
	}
	for i := range sockets {
		send(i, 0)
	}
	end := time.Now().Add(3 * time.Second)
	for received.Load() != uint64(len(sockets)) && time.Now().Before(end) {
		time.Sleep(time.Millisecond)
	}
	if received.Load() != uint64(len(sockets)) {
		t.Fatal("warm-up failed")
	}
	var ready bool
	if err := in.Encode(true); err != nil {
		t.Fatal(err)
	}
	if err := out.Decode(&ready); err != nil || !ready {
		t.Fatalf("relay start: %v", err)
	}
	start := time.Now()
	const frames = 250
	for seq := 1; seq <= frames; seq++ {
		// Stagger pairs across 20 one-millisecond bins.
		for group := 0; group < 20; group++ {
			time.Sleep(time.Until(start.Add(time.Duration(20*(seq-1)+group) * time.Millisecond)))
			for i := group * 2; i < len(sockets); i += 40 {
				send(i, seq)
				send(i+1, seq)
			}
		}
	}
	elapsed := time.Since(start)
	sent := uint64(frames * len(sockets))
	end = time.Now().Add(time.Second)
	for received.Load() < sent+uint64(len(sockets)) && time.Now().Before(end) {
		time.Sleep(time.Millisecond)
	}
	if err := in.Encode(true); err != nil {
		t.Fatal(err)
	}
	var result relayMeasurement
	if err := out.Decode(&result); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	got := received.Load() - uint64(len(sockets))
	t.Logf("streams=%d media_seconds=%.4f sent=%d received=%d unexpected=%d delivered_pps=%.0f relay_cpu_seconds=%.4f relay_cpu_cores=%.3f relay_cpu_ns_per_sent=%.1f relay_alloc_bytes_per_sent=%.2f relay_mallocs_per_sent=%.4f relay_heap_at_start=%d relay_stacks_at_start=%d relay_goroutines=%d", count, elapsed.Seconds(), sent, got, unexpected.Load(), float64(got)/elapsed.Seconds(), result.CPU.Seconds(), float64(result.CPU)/float64(elapsed), float64(result.CPU)/float64(sent), float64(result.Bytes)/float64(sent), float64(result.Mallocs)/float64(sent), result.Heap, result.Stacks, result.Goroutines)
	if got != sent || unexpected.Load() != 0 {
		t.Error("media delivery mismatch")
	}
	if elapsed > 5200*time.Millisecond {
		t.Error("load generator missed pacing budget")
	}
}

type relayMeasurement struct {
	CPU                          time.Duration
	Bytes, Mallocs, Heap, Stacks uint64
	Goroutines                   int
}

func measureRelay(t *testing.T, count int) error {
	in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	var ports []uint16
	if err := in.Decode(&ports); err != nil {
		return err
	}
	if len(ports) != 2*count {
		return fmt.Errorf("invalid endpoint count")
	}
	r, err := NewRelay([]Interface{{Bind: netip.MustParseAddr("127.0.0.1")}}, 12000, 29999, time.Minute, time.Hour)
	if err != nil {
		return err
	}
	defer func() {
		for i := range count {
			r.Delete(t.Context(), strconv.Itoa(i))
		}
	}()
	ingress := make([]uint16, len(ports))
	for i := range count {
		key := strconv.Itoa(i)
		for side := range 2 {
			body := fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\n", ports[i*2+side])
			d := SDP{Key: key, FromCaller: side == 0, Body: []byte(body)}
			fn := r.Offer
			if side == 1 {
				fn = r.Answer
			}
			if _, err := fn(t.Context(), d); err != nil {
				return err
			}
		}
		st := r.sessions[key].streams[0]
		ingress[2*i], ingress[2*i+1] = uint16(st.a[0].port), uint16(st.b[0].port)
	}
	if err := out.Encode(ingress); err != nil {
		return err
	}
	var ack bool
	if err := in.Decode(&ack); err != nil {
		return err
	}
	runtime.GC()
	var before, after runtime.MemStats
	var begin, end syscall.Rusage
	runtime.ReadMemStats(&before)
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &begin); err != nil {
		return err
	}
	if err := out.Encode(true); err != nil {
		return err
	}
	if err := in.Decode(&ack); err != nil {
		return err
	}
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &end); err != nil {
		return err
	}
	runtime.ReadMemStats(&after)
	return out.Encode(relayMeasurement{
		CPU:   time.Duration(end.Utime.Nano() + end.Stime.Nano() - begin.Utime.Nano() - begin.Stime.Nano()),
		Bytes: after.TotalAlloc - before.TotalAlloc, Mallocs: after.Mallocs - before.Mallocs,
		Heap: before.HeapAlloc, Stacks: before.StackInuse, Goroutines: runtime.NumGoroutine(),
	})
}
