package diameter

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

// TestWatchdogNeverSkips: on an idle connection a watchdog request goes
// out every interval (with its jitter), never every other one. A peer
// with an idle limit a little above the interval (the voice OCS on
// the edge proxy drops a connection quiet for 45 s; the interval is 30 s) must
// never see the connection go quiet for longer.
func TestWatchdogNeverSkips(t *testing.T) {
	if testing.Short() {
		t.Skip("takes half a minute")
	}
	quiet := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	server := NewNode(Config{OriginHost: "ocs.test", OriginRealm: "test", AllowUnknownPeers: true, Logger: quiet})
	// Both ends have an application in common (credit control, as the OCS).
	ro := AppSpec{ID: 4}
	nop := func(ctx context.Context, p *Peer, req *Message) *Message { return req.Answer().Result(ResultSuccess) }
	server.Handle(ro, 272, nop)
	addr, err := server.Listen("tcp", "127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close(t.Context())

	// Between the two: it notes when watchdog requests pass, and hangs up
	// on a client quiet for ten seconds (the interval is six).
	const idleLimit = 10 * time.Second
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	var mu sync.Mutex
	var seen []time.Time
	connections, dropped := 0, 0
	go func() {
		for {
			c, err := front.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			connections++
			mu.Unlock()
			go func(c net.Conn) {
				defer c.Close()
				up, err := net.Dial("tcp", addr.String())
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(c, up); c.Close() }()
				for {
					_ = c.SetReadDeadline(time.Now().Add(idleLimit))
					raw, err := ReadMessage(c)
					if err != nil {
						if ne, ok := err.(net.Error); ok && ne.Timeout() {
							mu.Lock()
							dropped++
							mu.Unlock()
						}
						return
					}
					if m, err := Decode(raw); err == nil && m.Code == CmdDeviceWatchdog && m.Flags&FlagRequest != 0 {
						mu.Lock()
						seen = append(seen, time.Now())
						mu.Unlock()
					}
					if _, err := up.Write(raw); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	client := NewNode(Config{OriginHost: "scscf.test", OriginRealm: "test", WatchdogInterval: 6 * time.Second, Logger: quiet,
		Peers: []PeerConfig{{Host: "ocs.test", Realm: "test", Address: front.Addr().String(), Transport: "tcp", Connect: true}}})
	client.Handle(ro, 258, nop)
	client.Start()
	defer client.Close(t.Context())

	time.Sleep(33 * time.Second)
	mu.Lock()
	defer mu.Unlock()
	if connections != 1 || dropped != 0 {
		t.Fatalf("%d connections, %d dropped for being quiet: the watchdog left gaps (requests at %v)", connections, dropped, seen)
	}
	if len(seen) < 4 {
		t.Fatalf("only %d watchdog requests in 33 s at a 6 s interval", len(seen))
	}
	for i := 1; i < len(seen); i++ {
		if gap := seen[i].Sub(seen[i-1]); gap > 8500*time.Millisecond {
			t.Fatalf("%.1f s between watchdog requests %d and %d", gap.Seconds(), i, i+1)
		}
	}
}
