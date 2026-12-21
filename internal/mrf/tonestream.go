package mrf

import (
	"math"
	"strconv"
	"strings"
	"time"
)

// ToneStream reads a tone written the way FreeSWITCH scripts write them
// (teletone, "tone_stream://"):
//
//	%(1000,0,1000)                      one second of 1000 Hz
//	v=-12;%(250,180,697,1209)           a DTMF "1" at -12 dB, then 180 ms quiet
//	%(274,0,913.8);%(274,0,1370.6)      one tone after another
//	L=3;%(400,200,400,450)              the whole stream three times
//
// Each %(on,off,f1[,f2...]) is a tone of the summed frequencies for "on"
// milliseconds followed by "off" milliseconds of silence. v= sets the
// level in dB for what follows; L= (or a trailing ;loops=) repeats the
// stream, -1 for ever. ok is false when nothing in it could be played.
func ToneStream(spec string) (Source, bool) {
	spec = strings.TrimPrefix(strings.TrimSpace(spec), "tone_stream://")
	loops := 1
	level := dbLevel(-7)
	var steps []ToneStep
	var levels []float64
	for _, part := range strings.Split(spec, ";") {
		part = strings.TrimSpace(part)
		switch {
		case part == "":
		case strings.HasPrefix(part, "%(") && strings.HasSuffix(part, ")"):
			f := strings.Split(part[2:len(part)-1], ",")
			if len(f) < 3 {
				continue
			}
			on, err1 := strconv.ParseFloat(strings.TrimSpace(f[0]), 64)
			off, err2 := strconv.ParseFloat(strings.TrimSpace(f[1]), 64)
			if err1 != nil || err2 != nil || on < 0 || off < 0 || on > 3_600_000 || off > 3_600_000 {
				continue
			}
			var freqs []float64
			for _, s := range f[2:] {
				if hz, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil && hz >= 20 && hz <= 7000 {
					freqs = append(freqs, hz)
				}
			}
			if on > 0 {
				steps = append(steps, ToneStep{Freqs: freqs, Dur: time.Duration(on * float64(time.Millisecond))})
				levels = append(levels, level)
			}
			if off > 0 {
				steps = append(steps, ToneStep{Dur: time.Duration(off * float64(time.Millisecond))})
				levels = append(levels, level)
			}
		default:
			k, v, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			switch k {
			case "v":
				if db, err := strconv.ParseFloat(v, 64); err == nil {
					level = dbLevel(db)
				}
			case "L", "loops":
				if n, err := strconv.Atoi(v); err == nil {
					loops = n
				}
			}
		}
	}
	if len(steps) == 0 {
		return nil, false
	}
	return &toneStream{steps: steps, levels: levels, loops: loops}, true
}

func dbLevel(db float64) float64 {
	if db > 0 {
		db = 0
	}
	if db < -63 {
		db = -63
	}
	return math.Pow(10, db/20)
}

// toneStream plays steps, each at its own level, a number of times.
type toneStream struct {
	steps  []ToneStep
	levels []float64
	loops  int // times through; below 1 means for ever
	done   int
	cur    *toneSource
	at     int
}

func (t *toneStream) Read(pcm []int16, rate int) int {
	n := 0
	for n < len(pcm) {
		if t.cur == nil {
			if t.at >= len(t.steps) {
				t.at = 0
				t.done++
				if t.loops >= 1 && t.done >= t.loops {
					return n
				}
			}
			t.cur = &toneSource{steps: []ToneStep{t.steps[t.at]}, level: t.levels[t.at]}
		}
		got := t.cur.Read(pcm[n:], rate)
		n += got
		if n < len(pcm) {
			t.cur = nil
			t.at++
		}
	}
	return n
}
