package codec

import (
	"fmt"
	"testing"
)

// TestEVSPlusModeSet: with a plug-in, the AMR-WB IO mode Hyperion sends is
// the highest speech mode of the session's mode-set. A mode-set naming
// none is no mode-set, and the default 12.65 kbit/s is sent: mode-set=-1
// with evs-mode-switch=1 used to index amrWBRates[-1] on the first frame
// and end the process. mode -1: EVS's own modes, not AMR-WB IO.
func TestEVSPlusModeSet(t *testing.T) {
	f := withGoFake(t)
	for _, c := range []struct {
		fmtp string
		ok   bool
		mode int
	}{
		{"evs-mode-switch=1;mode-set=-1", true, 2},
		{"evs-mode-switch=1;mode-set=-5,-2", true, 2},
		{"evs-mode-switch=1;mode-set=9", true, 2},
		{"evs-mode-switch=1;mode-set=0-8", true, 2},
		{"mode-set=-1;br=5.9", true, -1},
		{"evs-mode-switch=1;mode-set=-1,2", true, 2},
		{"evs-mode-switch=1;mode-set=9,1", true, 1},
		{"evs-mode-switch=1;mode-set=0,1,2,8", true, 8},
		{"evs-mode-switch=1", true, 2},
	} {
		// As the MRF and the relay make it from an offer they answer.
		session := EVSSessionFmtp(c.fmtp, EVSAnswerFmtp(c.fmtp))
		f.params = nil
		err := func() (err error) {
			defer func() {
				if p := recover(); p != nil {
					err = fmt.Errorf("panic: %v", p)
				}
			}()
			cd, err := New(Format{Name: "EVS", ClockRate: 16000, Fmtp: session})
			if err != nil {
				return err
			}
			defer cd.Close()
			if _, ok := cd.(*evsPlus); !ok {
				return fmt.Errorf("made a %T", cd)
			}
			_, err = cd.Encode(make([]int16, cd.FrameSamples()))
			return err
		}()
		switch {
		case !c.ok && err == nil:
			t.Errorf("%q: accepted", c.fmtp)
		case c.ok && err != nil:
			t.Errorf("%q: %v", c.fmtp, err)
		case c.ok && c.mode < 0 && (len(f.params) != 1 || f.params[0].io):
			t.Errorf("%q: sent %+v, want EVS", c.fmtp, f.params)
		case c.ok && c.mode >= 0 && (len(f.params) != 1 || !f.params[0].io || f.params[0].bitrate != amrWBRates[c.mode]):
			t.Errorf("%q: sent %+v, want AMR-WB IO mode %d", c.fmtp, f.params, c.mode)
		}
	}
	// A plug-in codec never asks for a rate outside the table, whatever
	// its state.
	e := &evsPlus{io: true, ioMode: -1}
	if p := e.params(); p.bitrate != amrWBRates[2] {
		t.Errorf("IO mode -1 sent as %+v", p)
	}
}
