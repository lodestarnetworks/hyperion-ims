package codec

import (
	"errors"
	"fmt"
	"slices"
	"testing"
)

// TestModeSetParsing: a mode-set keeps only the codec's speech modes; one
// that names none of them is no mode-set (nil: every mode), as an absent
// one (RFC 4867 section 8.1).
func TestModeSetParsing(t *testing.T) {
	for _, c := range []struct {
		s    string
		n    int
		want []int
	}{
		{"", 8, nil},
		{" ", 9, nil},
		{"0,2,7", 8, []int{0, 2, 7}},
		{"7, 2 ,0,2", 8, []int{0, 2, 7}},
		{"0,2,9", 8, []int{0, 2}},
		{"8", 8, nil}, // AMR's SID
		{"8", 9, []int{8}},
		{"9", 9, nil}, // AMR-WB's SID
		{"-1", 9, nil},
		{"12,100", 8, nil},
		{"abc", 8, nil},
		{"-5,-2", 9, nil},
		{"0-8", 9, nil},
		{"0-8,2", 9, []int{2}},
	} {
		if got := modeSet(c.s, c.n); !slices.Equal(got, c.want) {
			t.Errorf("modeSet(%q, %d) = %v; want %v", c.s, c.n, got, c.want)
		}
	}
}

// TestAMRModeOnlyFromSpeechModes: the encoder's mode is always one of the
// codec's speech modes, whatever the far end's mode-set held. The codec
// libraries index tables with it: opencore-amrnb crashes the process on 9.
func TestAMRModeOnlyFromSpeechModes(t *testing.T) {
	defer SetAMRWBRate(0)
	SetAMRWBRate(0)
	for _, c := range []struct {
		wb   bool
		set  []int
		want int
	}{
		{false, []int{9}, 7},
		{false, []int{8}, 7},
		{false, []int{-1}, 7},
		{false, []int{100}, 7},
		{false, []int{12, 2}, 2},
		{true, []int{9}, 2},
		{true, []int{-1}, 2},
		{true, []int{100, -3}, 2},
		{true, []int{9, 1}, 1},
	} {
		got := amrMode(c.wb, false, c.set, 0)
		if got != c.want {
			t.Errorf("wb=%v mode-set %v: mode %d, want %d", c.wb, c.set, got, c.want)
		}
		if got < 0 || got >= amrSpeechModes(c.wb) {
			t.Errorf("wb=%v mode-set %v: mode %d is no speech mode", c.wb, c.set, got)
		}
	}
}

// TestCheckModeSets: a session whose mode-set names no speech mode is
// taken as one without a mode-set, by Check and by New, for AMR, AMR-WB
// and EVS alike (the encoder still only ever uses a speech mode:
// TestAMRModeOnlyFromSpeechModes); options the codec cannot honour are
// refused before any codec library is touched.
func TestCheckModeSets(t *testing.T) {
	for _, c := range []struct {
		name, fmtp string
		ok         bool
	}{
		{"AMR", "mode-set=9", true},
		{"AMR", "mode-set=8", true},
		{"AMR", "mode-set=-1", true},
		{"AMR", "mode-set=12,100", true},
		{"AMR", "mode-set=0-7", true},
		{"AMR", "mode-set=0,2,4,7", true},
		{"AMR", "", true},
		{"AMR", "crc=1", false},
		{"AMR", "mode-set=9;robust-sorting=1", false},
		{"AMR-WB", "mode-set=9", true},
		{"AMR-WB", "mode-set=8", true},
		{"AMR-WB", "interleaving=4", false},
		{"AMR-WB", "mode-change-capability=2;max-red=0", true},
		{"EVS", "evs-mode-switch=1;mode-set=-1", true},
		{"EVS", "mode-set=9", true},
		{"EVS", "evs-mode-switch=1;mode-set=0,1,2", true},
		{"EVS", "br=13.2", true},
		{"PCMA", "mode-set=9", true},
	} {
		err := Check(Format{Name: c.name, Fmtp: c.fmtp})
		if (err == nil) != c.ok {
			t.Errorf("Check %s %q: %v", c.name, c.fmtp, err)
		}
		if c.ok {
			// Where the codec library is there, the codec is made and
			// encodes in one of its speech modes.
			if cd, err := New(Format{Name: c.name, Fmtp: c.fmtp}); err == nil {
				if a, isAMR := cd.(*amr); isAMR && (a.mode < 0 || a.mode >= amrSpeechModes(a.wb)) {
					t.Errorf("New %s %q: mode %d", c.name, c.fmtp, a.mode)
				}
				cd.Close()
			}
			continue
		}
		if !errors.Is(err, ErrUnsupported) {
			t.Errorf("Check %s %q: %v is not ErrUnsupported", c.name, c.fmtp, err)
		}
		if cd, err := New(Format{Name: c.name, Fmtp: c.fmtp}); err == nil {
			cd.Close()
			t.Errorf("New %s %q made a codec", c.name, c.fmtp)
		}
	}
}

// TestAMREncoderRefusesBadModes: the last check before C. Encoding with a
// mode outside the codec's speech modes is an error, never a call into
// the library (with opencore-amrnb, mode 9 was a SIGSEGV that ended the
// process).
func TestAMREncoderRefusesBadModes(t *testing.T) {
	for _, wb := range []bool{false, true} {
		t.Run(fmt.Sprintf("wb=%v", wb), func(t *testing.T) {
			enc, err := openAMR(wb, true)
			if err != nil {
				t.Skipf("no codec library: %v", err)
			}
			defer enc.close()
			pcm := tone(amrFrameSamples(wb)*50, 1000, amrFrameSamples(wb), 8000)
			for _, mode := range []int{-1, amrSpeechModes(wb), 9, 12, 100} {
				if b, err := enc.encode(mode, pcm); err == nil {
					t.Errorf("mode %d encoded to %d bytes", mode, len(b))
				}
			}
			if _, err := enc.encode(0, pcm[:10]); err == nil {
				t.Error("a short frame was encoded")
			}
			if b, err := enc.encode(amrSpeechModes(wb)-1, pcm); err != nil || len(b) < 2 {
				t.Errorf("the top mode: %d bytes, %v", len(b), err)
			}
		})
	}
}
