package transport

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

type scriptedUDPReader func([]ipv4.Message) (int, error)

func (read scriptedUDPReader) ReadBatch(msgs []ipv4.Message, _ int) (int, error) {
	return read(msgs)
}

// Control read sizes here. Scheduling and socket queue depth must not decide
// whether a test actually exercises a full batch or a partial one.
func TestUDPBatchAllocationAndBurst(t *testing.T) {
	m := NewManager(nil)
	defer m.Close()
	var got []*sip.Message
	l := &Listener{Cfg: ListenerConfig{Addr: netip.MustParseAddrPort("127.0.0.1:5060")}}
	l.Handler = func(msg *sip.Message) { got = append(got, msg) }
	peer := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:5062"))
	steps := []struct{ width, count int }{
		{1, 1}, {2, 1}, {2, 2}, {4, 2}, {4, 4}, {8, 8}, {16, 16},
		{32, 32}, {32, 1}, {32, 32},
	}
	var slots []*byte
	step, sent := 0, 0
	read := scriptedUDPReader(func(msgs []ipv4.Message) (int, error) {
		if step == len(steps) {
			return 0, net.ErrClosed
		}
		want := steps[step]
		if len(msgs) != want.width || cap(msgs) != 32 {
			t.Fatalf("read %d offered %d/%d slots, want %d/32", step, len(msgs), cap(msgs), want.width)
		}
		for i, msg := range msgs[:cap(msgs)] {
			if i >= want.width {
				if msg.Buffers != nil {
					t.Fatalf("read %d allocated idle slot %d", step, i)
				}
				continue
			}
			if len(msg.Buffers) != 1 || len(msg.Buffers[0]) != 65536 || cap(msg.Buffers[0]) != 65536 {
				t.Fatalf("read %d slot %d is not a single full-size buffer", step, i)
			}
			ptr := &msg.Buffers[0][0]
			if i == len(slots) {
				for j, old := range slots {
					if ptr == old {
						t.Fatalf("slots %d and %d share a buffer", j, i)
					}
				}
				slots = append(slots, ptr)
			} else if ptr != slots[i] {
				t.Fatalf("read %d replaced slot %d", step, i)
			}
		}
		for i := 0; i < want.count; i++ {
			b := fmt.Sprintf("MESSAGE sip:b@example.test SIP/2.0\r\nCall-ID: %03d\r\nContent-Length: 3\r\n\r\n%03d", sent, sent)
			msgs[i].Addr = peer
			msgs[i].N = copy(msgs[i].Buffers[0], b)
			sent++
		}
		step++
		return want.count, nil
	})
	m.readDatagrams(l, nil, read)
	if step != len(steps) || len(got) != sent {
		t.Fatalf("ran %d/%d reads and delivered %d/%d messages", step, len(steps), len(got), sent)
	}
	for i, msg := range got {
		id := fmt.Sprintf("%03d", i)
		if msg.CallID() != id || string(msg.Body) != id {
			t.Fatalf("message %d changed after buffer reuse", i)
		}
	}
}

func TestUDPBatchFullDatagramOwnership(t *testing.T) {
	for _, tc := range []struct {
		network, bind string
		size          int
	}{
		{"udp4", "127.0.0.1:0", 65535 - 20 - 8}, // maximum IPv4 UDP payload
		{"udp6", "[::1]:0", 65536 - 40 - 8},     // fits a 64 KiB loopback MTU
	} {
		t.Run(tc.network, func(t *testing.T) {
			m := NewManager(nil)
			defer m.Close()
			got := make(chan *sip.Message, 2)
			l, err := m.Listen(ListenerConfig{Proto: "UDP", Addr: netip.MustParseAddrPort(tc.bind)}, func(msg *sip.Message) { got <- msg })
			if err != nil {
				if tc.network == "udp6" && (errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL)) {
					t.Skipf("no IPv6 loopback: %v", err)
				}
				t.Fatal(err)
			}
			c, err := net.DialUDP(tc.network, nil, net.UDPAddrFromAddrPort(l.LocalAddr()))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err := c.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			// Send the second only after the first arrives, forcing slot zero
			// to be used again. Keep both parsed messages until then.
			const header = "MESSAGE sip:b@example.test SIP/2.0\r\nCall-ID: %c\r\nContent-Length: %05d\r\n\r\n"
			bodyLen := tc.size - len(fmt.Sprintf(header, 'A', 0))
			var held []*sip.Message
			for _, id := range []byte{'A', 'B'} {
				packet := append([]byte(fmt.Sprintf(header, id, bodyLen)), bytes.Repeat([]byte{id}, bodyLen)...)
				if n, err := c.Write(packet); err != nil || n != tc.size {
					t.Fatalf("sent %d/%d bytes: %v", n, tc.size, err)
				}
				select {
				case msg := <-got:
					held = append(held, msg)
				case <-time.After(3 * time.Second):
					t.Fatalf("missing %d-byte datagram, parse errors %d", tc.size, m.Stats.ParseErrors.Load())
				}
			}
			src := c.LocalAddr().(*net.UDPAddr).AddrPort()
			src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
			for i, msg := range held {
				id := byte('A' + i)
				if msg.CallID() != string(id) || !bytes.Equal(msg.Body, bytes.Repeat([]byte{id}, bodyLen)) {
					t.Fatalf("datagram %c truncated or overwritten, body length %d", id, len(msg.Body))
				}
				if msg.Recv == nil || msg.Recv.Loopback || msg.Recv.Local != l.LocalAddr() || msg.Recv.Src != src {
					t.Fatal("missing UDP socket metadata")
				}
			}
		})
	}
}

// Compare per-reader user-space buffer costs without opening sockets.
func BenchmarkUDPBatchAllocation(b *testing.B) {
	for _, width := range []int{1, 2, 32} {
		b.Run(fmt.Sprintf("slots-%d", width), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				msgs := make([]ipv4.Message, 0, batchSize)
				for len(msgs) < width {
					msgs = growUDPBatch(msgs)
				}
				runtime.KeepAlive(msgs)
			}
		})
	}
}
