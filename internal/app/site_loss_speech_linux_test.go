//go:build linux

package app

import (
	"testing"
	"time"
)

// Tests use nanoseconds on one synthetic timeline. Index zero in came is
// the receiver of index one's sends, including any errors made writing them.
func TestLossTalkFreshBoundary(t *testing.T) {
	k := &lossTalk{cut: 1}
	k.tried[1][0] = k.cut
	k.came[0][0].Store(k.cut + int64(lossFreshAge))
	k.tried[1][1] = k.cut + int64(20*time.Millisecond)
	k.came[0][1].Store(k.tried[1][1] + int64(lossFreshAge) + 1)
	s := k.speech(0, 0, 2, k.cut+int64(81*time.Millisecond))
	if s.fresh != 1 || s.firstFresh != 60*time.Millisecond || s.late != 1 ||
		s.maxAge != 60*time.Millisecond+1 || s.maxSendGap != 20*time.Millisecond || s.ready(1) {
		t.Fatalf("60 ms is on time, one nanosecond more breaks the run: %+v", s)
	}
}

func TestLossTalkQueuedSpeech(t *testing.T) {
	const step = int64(20 * time.Millisecond)
	k := &lossTalk{cut: 1}
	burst := k.cut + 54*step
	for i := range 50 {
		k.tried[1][i] = k.cut + int64(i)*step
		k.came[0][i].Store(burst)
	}
	k.sent.Store(50)
	if s := k.speech(0, 0, 50, burst); k.heard(0, 0) != 50 || s.late != 50 || s.missing != 0 ||
		s.maxAge != 1080*time.Millisecond || s.fresh != 0 || s.ready(50) {
		t.Fatalf("queued audio must still be heard but must not prove recovery: %+v", s)
	}
	for i := 50; i < 100; i++ {
		k.tried[1][i] = burst + int64(i-49)*step
		k.came[0][i].Store(k.tried[1][i] + 1)
	}
	now := k.came[0][99].Load()
	if s := k.speech(0, 0, 100, now); !s.ready(50) || s.firstFresh != 1100*time.Millisecond+1 ||
		s.late != 50 || s.fresh != 50 || s.maxSendGap != 120*time.Millisecond {
		t.Fatalf("new speech after the burst: %+v", s)
	}
	if k.speech(0, 0, 100, now+int64(lossFreshAge)+1).ready(50) {
		t.Fatal("a past run counted after the sender stopped")
	}
}

func TestLossTalkFreshTail(t *testing.T) {
	const step = int64(20 * time.Millisecond)
	k := &lossTalk{cut: 1}
	// Fifty fresh packets, a hole, then four fresh packets. The last
	// one being fresh alone does not suffice.
	for i := range 57 {
		k.tried[1][i] = k.cut + int64(i)*step
		if i != 50 && i != 56 {
			k.came[0][i].Store(k.tried[1][i] + 1)
		}
	}
	if s := k.speech(0, 0, 55, k.came[0][54].Load()); s.ready(50) || s.run != 4 || s.missing != 1 {
		t.Fatalf("missing packet did not break run: %+v", s)
	}
	if s := k.speech(0, 0, 57, k.tried[1][56]); !s.ready(50) || s.run != 5 {
		t.Fatalf("one packet still in flight prevented recovery: %+v", s)
	}
	if k.speech(0, 0, 57, k.tried[1][56]+int64(lossFreshAge)+1).ready(50) {
		t.Fatal("an overdue trailing packet did not invalidate the run")
	}
}

func TestLossTalkDirectionAndCut(t *testing.T) {
	k := &lossTalk{cut: 100}
	// The marker fell between the sends. The first packet reaching
	// receiver one was sent before the cut, even though it arrived later.
	k.tried[0][0], k.tried[1][0] = 99, 101
	k.came[1][0].Store(150)
	k.came[0][0].Store(170)
	k.tried[0][1], k.tried[1][1] = 114, 115
	k.failed[0][1] = true
	k.came[0][1].Store(120)
	k.tried[0][2], k.tried[1][2] = 130, 132
	k.came[0][2].Store(140)
	a, b := k.speech(0, 0, 3, 175), k.speech(1, 0, 3, 175)
	if !a.ready(3) || a.firstFresh != 20 || a.maxAge != 69 || a.maxSendGap != 17 || a.missing+a.writeErrors != 0 {
		t.Fatalf("receiver zero, including out-of-order arrivals: %+v", a)
	}
	if b.writeErrors != 1 || b.missing != 1 || b.fresh+b.late+b.invalid != 0 || b.ready(1) {
		t.Fatalf("receiver one, one failed write and one packet never delivered: %+v", b)
	}
	if s := k.speech(0, 2, 3, 175); s.fresh != 1 || s.firstFresh != 40 {
		t.Fatalf("later sequence window included earlier speech: %+v", s)
	}
	if k.speech(0, 4, 3, 175).ready(1) {
		t.Fatal("a future window counted as recovery")
	}
}

func TestLossTalkInvalidTiming(t *testing.T) {
	k := &lossTalk{cut: 10}
	for _, tc := range []struct {
		side, from, total int
		now               int64
	}{
		{-1, 0, 0, 20}, {2, 0, 0, 20}, {0, -1, 0, 20}, {0, 0, -1, 20},
		{0, 0, lossTalkMax + 1, 20}, {0, 0, 0, 9}, {0, 0, 1, 20},
	} {
		if s := k.speech(tc.side, tc.from, tc.total, tc.now); s.invalid == 0 || s.ready(1) {
			t.Errorf("invalid measurement accepted: %+v %+v", tc, s)
		}
	}
	k.tried[1][0] = 15
	k.came[0][0].Store(14)
	if s := k.speech(0, 0, 1, 25); s.invalid != 1 || s.fresh != 0 {
		t.Errorf("negative age accepted: %+v", s)
	}
	k.came[0][0].Store(16)
	k.failed[1][0] = true
	if s := k.speech(0, 0, 1, 25); s.invalid != 1 || s.ready(1) {
		t.Errorf("arrival attributed to a failed write: %+v", s)
	}
}

func TestLossTalkLongQueueCannotHideGap(t *testing.T) {
	k := &lossTalk{cut: 1}
	const step = int64(20 * time.Millisecond)
	// A delayed stream keeps arriving every 20 ms. Fresh speech then
	// resumes and satisfies the tail check for a full second.
	for i := range 250 {
		tx := k.cut + int64(i)*step
		k.tried[1][i] = tx
		if i < 200 {
			k.came[0][i].Store(tx + int64(500*time.Millisecond))
		} else {
			k.came[0][i].Store(tx + 1)
		}
	}
	end := k.cut + 250*step
	s := k.speech(0, 0, 250, end)
	if !s.ready(50) || s.late != 200 {
		t.Fatalf("unexpected tail %+v", s)
	}
	if gap := k.freshGap(0, 250, end); gap != 4*time.Second+1 {
		t.Fatalf("late speech hid the four second gap: %v", gap)
	}
}

func TestLossTalkFreshGapWindow(t *testing.T) {
	k := &lossTalk{cut: 100}
	k.lost = 1
	for i, rx := range []int64{115, 122, 117, 160, 184, 200} {
		k.tried[0][i] = int64(99 + 5*i)
		k.came[1][i].Store(rx)
	}
	// From the cut to 117, 122, 160, 184, then stop at 190.
	if gap := k.freshGap(1, 6, 190); gap != 38 {
		t.Errorf("reordered stream: %v", gap)
	}
	if gap := k.freshGap(1, 6, 119); gap != 17 {
		t.Errorf("initial gap: %v", gap)
	}
	if gap := k.freshGap(1, 6, 300); gap != 100 {
		t.Errorf("end of stream: %v", gap)
	}
	if gap := k.freshGap(0, 6, 190); gap != 90 {
		t.Errorf("silent direction: %v", gap)
	}
}

func TestLossTalkDuringDrainDoesNotProveTakeover(t *testing.T) {
	k := &lossTalk{cut: 1}
	for i := range 56 {
		k.tried[1][i] = k.cut + int64(i)*int64(20*time.Millisecond)
		k.came[0][i].Store(k.tried[1][i] + 1)
	}
	// 50 pairs completed during the drain. Pair 50 may have started
	// before takeover. Pairs 51 through 55 are the first valid tail.
	for total := 50; total <= 56; total++ {
		s := k.speech(0, 0, total, k.came[0][total-1].Load())
		if !s.ready(50) || s.readyAfter(50, 51) != (total == 56) {
			t.Fatalf("total %d: %+v", total, s)
		}
	}
}
