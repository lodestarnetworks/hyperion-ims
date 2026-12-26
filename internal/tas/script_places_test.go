package tas

import (
	"errors"
	"log/slog"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
)

// TestScriptPlaces (LIVE-10): a long-running line (music, radio, hold
// music) cannot take the places kept for short scripts, a number's own
// cap holds while other places are free, and every script still counts
// against max_running.
func TestScriptPlaces(t *testing.T) {
	const total, reserve = 16, 2
	music := lineOf(config.ServiceNumber{Number: "re:^(16[0-9]|17[0-6])$", App: "script"})
	star := lineOf(config.ServiceNumber{Number: "re:^[*#]104$", App: "script"})
	t0 := time.Now()
	later := t0.Add(2 * scriptLongLived)

	t.Run("reserve", func(t *testing.T) {
		var p scriptPlaces
		var held []*scriptPlace
		for i := 0; i < total-reserve; i++ {
			pl, why := p.take(music, total, reserve, t0)
			if pl == nil {
				t.Fatalf("music script %d refused (%s) with places free", i, why)
			}
			held = append(held, pl)
		}
		if pl, why := p.take(music, total, reserve, later); pl != nil || why != "tas.scripts.reserve" {
			t.Fatalf("a long-running line took a reserved place (%s)", why)
		}
		for i := 0; i < reserve; i++ {
			if pl, why := p.take(star, total, reserve, later); pl == nil {
				t.Fatalf("short script %d refused (%s) while reserved places are free", i, why)
			}
		}
		if pl, why := p.take(star, total, reserve, later); pl != nil || why != "tas.scripts.max_running" {
			t.Fatalf("a script beyond max_running: %v (%s)", pl != nil, why)
		}
		p.release(held[0])
		if pl, _ := p.take(music, total, reserve, later); pl != nil {
			t.Fatal("a long-running line took a reserved place another script gave back")
		}
		if pl, _ := p.take(star, total, reserve, later); pl == nil {
			t.Fatal("a short script refused a place given back")
		}
		if n := p.count(); n != total {
			t.Fatalf("%d places taken, want %d", n, total)
		}
	})

	t.Run("young line", func(t *testing.T) {
		// Until one of its scripts has run for a while a line is not known
		// to be long-running, so it may take a reserved place.
		var p scriptPlaces
		for i := 0; i < total-reserve; i++ {
			p.take(music, total, reserve, t0)
		}
		if pl, why := p.take(music, total, reserve, t0.Add(scriptLongLived/2)); pl == nil {
			t.Fatalf("refused (%s)", why)
		}
	})

	t.Run("own cap", func(t *testing.T) {
		var p scriptPlaces
		radio := lineOf(config.ServiceNumber{Number: "re:^2027$", App: "script", MaxRunning: 3})
		var held []*scriptPlace
		for i := 0; i < 3; i++ {
			pl, _ := p.take(radio, total, reserve, t0)
			held = append(held, pl)
		}
		if pl, why := p.take(radio, total, reserve, t0); pl != nil || why != "the number's max_running" {
			t.Fatalf("a fourth script of a number capped at 3: %v (%s)", pl != nil, why)
		}
		if pl, _ := p.take(music, total, reserve, t0); pl == nil {
			t.Fatal("another number refused")
		}
		p.release(held[1])
		if pl, _ := p.take(radio, total, reserve, t0); pl == nil {
			t.Fatal("a capped number refused after one of its scripts ended")
		}
	})

	t.Run("release", func(t *testing.T) {
		var p scriptPlaces
		a, _ := p.take(music, total, reserve, t0)
		b, _ := p.take(star, total, reserve, t0)
		p.release(a)
		p.release(a)
		p.release(b)
		if p.count() != 0 || len(p.lines) != 0 {
			t.Fatalf("%d places taken and %d lines left after every script ended", p.count(), len(p.lines))
		}
	})

	t.Run("lines", func(t *testing.T) {
		mobile := lineOf(config.ServiceNumber{Number: "150", From: "^447[0-9]+$", App: "script"})
		other := lineOf(config.ServiceNumber{Number: "150", App: "script"})
		own := lineOf(config.ServiceNumber{Number: "441632960000", Incoming: true, App: "script"})
		dialled := lineOf(config.ServiceNumber{Number: "441632960000", App: "script"})
		if mobile.key == other.key || own.key == dialled.key || eventSocketLine.key == other.key {
			t.Fatalf("entries counted together: %q %q %q %q", mobile.key, other.key, own.key, dialled.key)
		}
	})
}

// TestScriptPlacesDefaults (LIVE-10): the reserve is an eighth of
// max_running unless set, so a configuration without the new settings
// keeps 8 of the 64 places for short scripts, and small limits have none.
func TestScriptPlacesDefaults(t *testing.T) {
	for _, c := range []struct {
		s              config.Scripts
		total, reserve int
	}{
		{config.Scripts{}, 64, 8},
		{config.Scripts{MaxRunning: 2}, 2, 0},
		{config.Scripts{MaxRunning: 100}, 100, 12},
		{config.Scripts{Reserve: -1}, 64, 0},
		{config.Scripts{MaxRunning: 10, Reserve: 3}, 10, 3},
		{config.Scripts{MaxRunning: 10, Reserve: 30}, 10, 9},
	} {
		if total, reserve := c.s.Places(); total != c.total || reserve != c.reserve {
			t.Errorf("%+v: %d places, %d reserved; want %d, %d", c.s, total, reserve, c.total, c.reserve)
		}
	}
}

// TestScriptPlacesForNumbers (LIVE-10): script processes started for
// numbers hold their places until they are reaped; a number's own cap and
// the reserve apply to them.
func TestScriptPlacesForNumbers(t *testing.T) {
	c := config.Default()
	c.ApplyDefaults()
	c.TAS.Scripts.MaxRunning = 4
	c.TAS.Scripts.Reserve = 1
	s := &TAS{Env: core.NewEnv(c, slog.New(slog.DiscardHandler), nil, events.NewBus(16), nil)}
	radio := lineOf(config.ServiceNumber{Number: "re:^2027$", App: "script", MaxRunning: 2})
	music := lineOf(config.ServiceNumber{Number: "re:^(16[0-9])$", App: "script"})
	star := lineOf(config.ServiceNumber{Number: "re:^[*#]104$", App: "script"})
	var runs []*scriptRun
	t.Cleanup(func() {
		for _, sc := range runs {
			sc.stop()
		}
	})
	start := func(l scriptLine) error {
		sc, err := s.startScript("test", l, []string{"/bin/sh", "-c", "cat >/dev/null"}, nil)
		if err == nil {
			runs = append(runs, sc)
		}
		return err
	}
	running := func(want int) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for s.ScriptsRunning() != want {
			if time.Now().After(deadline) {
				t.Fatalf("%d scripts running, want %d", s.ScriptsRunning(), want)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	for i := 0; i < 2; i++ {
		if err := start(radio); err != nil {
			t.Fatal(err)
		}
	}
	if err := start(radio); !errors.Is(err, errScriptsBusy) {
		t.Fatalf("a third script of a number capped at 2: %v", err)
	}
	if err := start(music); err != nil {
		t.Fatal(err)
	}
	// The radio and music scripts have run for long: only short scripts
	// may have the last place.
	s.scripts.mu.Lock()
	for _, l := range s.scripts.lines {
		for _, pl := range l {
			pl.started = pl.started.Add(-2 * scriptLongLived)
		}
	}
	s.scripts.mu.Unlock()
	if err := start(music); !errors.Is(err, errScriptsBusy) {
		t.Fatalf("a long-running line in the reserved place: %v", err)
	}
	if err := start(star); err != nil {
		t.Fatalf("a short script refused the reserved place: %v", err)
	}
	if err := start(star); !errors.Is(err, errScriptsBusy) {
		t.Fatalf("a script beyond max_running: %v", err)
	}
	// A place comes back when its process has been reaped.
	runs[0].stop()
	running(3)
	if err := start(radio); !errors.Is(err, errScriptsBusy) {
		t.Fatalf("a long-running line in the reserved place: %v", err)
	}
	if err := start(star); err != nil {
		t.Fatalf("a short script refused the place given back: %v", err)
	}
	for _, sc := range runs {
		sc.stop()
	}
	running(0)
	if n := len(s.scripts.lines); n != 0 {
		t.Fatalf("%d lines left after every script ended", n)
	}
}

// TestScriptReserveKeepsCallers: the reserve holds back music and radio
// lines, not callers to a subscriber's own line (a business line whose
// callers wait while the desk phone rings) or calls the event socket placed,
// which take their place only once answered.
func TestScriptReserveKeepsCallers(t *testing.T) {
	const total, reserve = 64, 8
	music := lineOf(config.ServiceNumber{Number: "re:^(16[0-9]|17[0-6])$", App: "script"})
	business := lineOf(config.ServiceNumber{Number: "+441632960100", App: "script", Incoming: true})
	t0 := time.Now()
	later := t0.Add(2 * scriptLongLived)
	var p scriptPlaces
	for i := 0; i < 55; i++ {
		if pl, why := p.take(music, total, reserve, t0); pl == nil {
			t.Fatalf("music place %d refused: %s", i, why)
		}
	}
	if pl, why := p.take(business, total, reserve, t0); pl == nil {
		t.Fatalf("business call refused: %s", why)
	}
	if pl, why := p.take(eventSocketLine, total, reserve, t0); pl == nil {
		t.Fatalf("alarm call refused: %s", why)
	}
	// 57 places taken, so the last 8 are the reserve, and both lines have
	// had a call running for two minutes.
	if pl, why := p.take(music, total, reserve, later); pl != nil || why != "tas.scripts.reserve" {
		t.Fatalf("a music line took a reserved place (refusal %q)", why)
	}
	if pl, why := p.take(business, total, reserve, later); pl == nil {
		t.Fatalf("a business-line caller was refused with places free: %s", why)
	}
	if pl, why := p.take(eventSocketLine, total, reserve, later); pl == nil {
		t.Fatalf("an answered alarm call was refused with places free: %s", why)
	}
	for p.count() < total {
		if pl, why := p.take(business, total, reserve, later); pl == nil {
			t.Fatalf("business call refused at %d running: %s", p.count(), why)
		}
	}
	if pl, why := p.take(business, total, reserve, later); pl != nil || why != "tas.scripts.max_running" {
		t.Fatalf("a business call beyond max_running (refusal %q)", why)
	}
}
