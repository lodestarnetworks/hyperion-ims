package media

import (
	"errors"
	"testing"
)

func TestRecordActiveGeneration(t *testing.T) {
	r, vip := ownershipRelay(t)
	recordTo(t, r)
	old := ownershipLeg(t, r, "leg", "call", 1)
	if !r.DeleteActive(old) {
		t.Fatal("old session not released")
	}
	current := ownershipLeg(t, r, "leg", "call", 1)
	defer r.DeleteActive(current)
	reject := func(want SessionToken) {
		t.Helper()
		if err := r.RecordActive(want, RecordRule); !errors.Is(err, ErrNoRecording) || recordersOf(r) != 0 {
			t.Fatal("stale recording request reached relay", err)
		}
	}
	reject(old)
	other := current
	other.CallID = "different"
	reject(other)
	other = current
	other.Addr = vip.Next()
	reject(other)
	r.Standby(vip)
	reject(current)
	r.Activate(vip)
	if err := r.RecordActive(current, RecordRule); err != nil || recordersOf(r) != 1 {
		t.Fatal("current recording did not resume", err)
	}
}
