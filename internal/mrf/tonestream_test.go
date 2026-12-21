package mrf

import "testing"

func drain(src Source, rate int) (samples int, peak int16) {
	buf := make([]int16, 160)
	for i := 0; i < 1_000_000; i++ {
		n := src.Read(buf, rate)
		for _, v := range buf[:n] {
			if v < 0 {
				v = -v
			}
			if v > peak {
				peak = v
			}
		}
		samples += n
		if n < len(buf) {
			break
		}
	}
	return
}

func TestToneStream(t *testing.T) {
	// One second of 1000 Hz at the default level.
	src, ok := ToneStream("tone_stream://%(1000,0,1000)")
	if !ok {
		t.Fatal("not read")
	}
	if n, peak := drain(src, 8000); n != 8000 || peak < 10000 {
		t.Fatalf("1 s tone: %d samples, peak %d", n, peak)
	}
	// Level, quiet after the tone, two tones, three times round.
	src, ok = ToneStream("v=-30;L=3;%(100,150,440,660);%(50,0,913.8)")
	if !ok {
		t.Fatal("not read")
	}
	n, peak := drain(src, 16000)
	if want := 3 * (100 + 150 + 50) * 16; n != want {
		t.Fatalf("%d samples, want %d", n, want)
	}
	if peak < 500 || peak > 2200 {
		t.Fatalf("peak %d at -30 dB with two frequencies", peak)
	}
	// For ever: still playing after a minute.
	src, _ = ToneStream("%(400,200,400,450);loops=-1")
	buf := make([]int16, 8000)
	for i := 0; i < 60; i++ {
		if got := src.Read(buf, 8000); got != len(buf) {
			t.Fatalf("an endless tone ended after %d s", i)
		}
	}
	for _, bad := range []string{"", "v=-10", "%(,)", "%(100,0)", "nonsense"} {
		if _, ok := ToneStream(bad); ok {
			t.Fatalf("%q was read as a tone", bad)
		}
	}
}
