//go:build cgo && linux

package codec

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// buildFakeEVS compiles the test stand-in plug-in (testdata/fake_evs.c).
func buildFakeEVS(t *testing.T) string {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		if cc, err = exec.LookPath("gcc"); err != nil {
			t.Skip("no C compiler to build the test plug-in")
		}
	}
	out := filepath.Join(t.TempDir(), "libfake-evs.so")
	if b, err := exec.Command(cc, "-shared", "-fPIC", "-O2", "-I.", "-o", out, "testdata/fake_evs.c").CombinedOutput(); err != nil {
		t.Fatalf("building the test plug-in: %v\n%s", err, b)
	}
	return out
}

// TestPluginLibrary loads a plug-in from a shared library and carries a
// tone through it in EVS-sized frames.
func TestPluginLibrary(t *testing.T) {
	path := buildFakeEVS(t)
	if err := LoadPlugins([]string{path}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { UnregisterPlugin("EVS") })
	if ps := Plugins(); len(ps) != 1 || ps[0].Name != "EVS" || ps[0].Path != path || ps[0].Version != "test stand-in, not EVS" {
		t.Fatalf("plug-ins %+v", ps)
	}
	if c, ok := Lookup("EVS"); !ok || !strings.HasPrefix(c.Source, "plug-in "+path) {
		t.Fatalf("EVS entry %+v (%v)", c, Missing())
	}
	enc, err := New(Format{Name: "EVS", ClockRate: 16000, Fmtp: "br=13.2-24.4;bw=nb-swb"})
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	dec, _ := New(Format{Name: "EVS", ClockRate: 16000, Fmtp: "br=13.2-24.4;bw=nb-swb"})
	defer dec.Close()
	frame, rate := enc.FrameSamples(), enc.SampleRate()
	in := tone(rate, 500, frame*25, 8000)
	var out []int16
	for i := 0; i < 25; i++ {
		p, err := enc.Encode(in[i*frame : (i+1)*frame])
		if err != nil || len(p) != 33 {
			t.Fatalf("frame %d: %v, %d bytes", i, err, len(p))
		}
		if out, err = dec.Decode(p, out); err != nil {
			t.Fatal(err)
		}
	}
	if len(out) != len(in) || toneShare(out[frame:], rate, 500) < 0.8 {
		t.Fatalf("%d samples, 500 Hz share %.2f", len(out), toneShare(out[frame:], rate, 500))
	}
	// Bad plug-ins are refused and reported.
	if err := LoadPlugins([]string{"relative.so"}); err == nil {
		t.Fatal("a relative path was accepted")
	}
	missing := filepath.Join(t.TempDir(), "nothing.so")
	if err := LoadPlugins([]string{missing}); err == nil || Missing()["plug-in "+missing] == "" {
		t.Fatalf("a missing file: %v, %v", err, Missing())
	}
}
