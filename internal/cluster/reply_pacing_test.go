package cluster

import (
	"testing"
	"testing/synctest"
	"time"
)

// Virtual time advances only while the writer is blocked. A heartbeat
// must cut into the wait without moving the next piece's deadline.
func TestRPCPartsPacing(t *testing.T) {
	for _, tc := range []struct {
		name   string
		binary bool
		gap    time.Duration
	}{
		{"json", false, 3 * time.Millisecond},
		{"binary", true, time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, l := testReplyLink()
				var w replyWriter
				reply := &Frame{T: "rpcr", ID: 7, Body: make([]byte, 3*replyPiece), splitReply: true, ReplyBinary: tc.binary}
				ordinary := &Frame{T: "items"}
				l.out <- reply
				l.out <- ordinary
				start := time.Now()
				piece := func(i int) {
					t.Helper()
					f, urgent := w.next(l)
					if urgent || f == nil || f.ID != 7 || f.Part == nil || f.Part.Offset != i*replyPiece {
						t.Fatalf("expected reply piece %d", i)
					}
					if got, want := time.Since(start), time.Duration(i)*tc.gap; got != want {
						t.Fatalf("piece %d at %v, want %v", i, got, want)
					}
				}
				piece(0)
				ping := &Frame{T: "ping"}
				time.AfterFunc(tc.gap/2, func() { l.urgent <- ping })
				if f, urgent := w.next(l); f != ping || !urgent || time.Since(start) != tc.gap/2 {
					t.Fatal("heartbeat did not interrupt the wait immediately")
				}
				piece(1)
				piece(2)
				if f, urgent := w.next(l); f != ordinary || urgent || time.Since(start) != 2*tc.gap {
					t.Fatal("ordinary traffic waited after the final piece")
				}

				l.out <- reply
				start = time.Now()
				piece(0)
				// An already slow write must not pay for another interval.
				// Subsequent starts are paced from the actual new start.
				time.Sleep(5 * tc.gap)
				start = time.Now().Add(-tc.gap)
				piece(1)
				piece(2)
				l.out <- reply
				start = time.Now()
				piece(0)
				time.AfterFunc(tc.gap/2, func() { close(l.quit) })
				if f, urgent := w.next(l); f != nil || urgent || time.Since(start) != tc.gap/2 {
					t.Fatal("closing the link did not interrupt the wait immediately")
				}
			})
		})
	}
}
