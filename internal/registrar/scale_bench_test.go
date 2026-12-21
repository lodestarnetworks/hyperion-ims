package registrar

import (
	"fmt"
	"testing"
	"time"
)

// Preload a fresh store outside the timer, with one binding per independent
// registration. Measure only the named store operation, not the SIP stack.
func BenchmarkScaleRegistrar(b *testing.B) {
	for _, n := range []int{1000, 100000} {
		b.Run(fmt.Sprintf("%d", n), func(b *testing.B) {
			s := New()
			now := time.Now()
			last := Registration{}
			for i := 0; i < n; i++ {
				id := fmt.Sprintf("u%d@ims.invalid", i)
				last = Registration{IMPI: id, IMPU: "sip:" + id, Contacts: []*Contact{{URI: "sip:" + id, Expires: now.Add(time.Hour)}}}
				s.Save(last)
			}
			s.TakeChanges()
			b.Run("ByIMPI", func(b *testing.B) {
				for b.Loop() {
					if len(s.ByIMPI(last.IMPI)) != 1 {
						b.Fatal("missing identity")
					}
				}
			})
			b.Run("Counts", func(b *testing.B) {
				for b.Loop() {
					if r, c, _ := s.Counts(); r != n || c != n {
						b.Fatal("missing records")
					}
				}
			})
			b.Run("ExpireIdle", func(b *testing.B) {
				for b.Loop() {
					if len(s.Expire(now)) != 0 {
						b.Fatal("unexpected expiry")
					}
				}
			})
			b.Run("Refresh", func(b *testing.B) {
				for b.Loop() {
					if r, _ := s.Save(last); len(r.Contacts) != 1 {
						b.Fatal("missing binding")
					}
				}
			})
		})
	}
}
