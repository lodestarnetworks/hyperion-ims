package rf

import (
	"testing"
	"time"
)

// TestRecordNumbers: every node numbers a call's records alike, by the time
// since the answer, so that one that takes the call over uses no number twice.
func TestRecordNumbers(t *testing.T) {
	at := time.Now()
	ac := &acct{rec: Record{Answered: at}, every: 300 * time.Second}
	for _, tc := range []struct {
		after time.Duration
		want  uint32
	}{{-time.Second, 0}, {0, 0}, {299 * time.Second, 0}, {300 * time.Second, 1}, {301 * time.Second, 1}, {2 * time.Hour, 24}} {
		if got := ac.numberAt(at.Add(tc.after)); got != tc.want {
			t.Errorf("%v after the answer: %d, want %d", tc.after, got, tc.want)
		}
	}
	if ac.every = 0; ac.numberAt(at.Add(time.Hour)) != 0 {
		t.Error("a number without interim records")
	}
}
