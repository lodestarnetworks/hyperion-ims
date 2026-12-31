package app

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// recordingsIn lists the files in a recordings directory, without their days.
func recordingsIn(dir string) (out []string) {
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			out = append(out, filepath.Base(p))
		}
		return nil
	})
	return out
}

// TestRecordingsOfAnEarlierRun: the service starts where an earlier run of it
// has crashed while calls were recorded. What it left can be played soon after,
// whichever version it was of. What is older than the retention goes instead. It
// is the same when recording has been switched off since.
func TestRecordingsOfAnEarlierRun(t *testing.T) {
	for _, on := range []bool{true, false} {
		t.Run(fmt.Sprintf("recording on %v", on), func(t *testing.T) {
			hss := &fakeHSS{}
			hss.start(t)
			var dir string
			a, _ := startIMS(t, hss, func(c *config.Config) {
				c.Media.Recording = config.Recording{Enabled: on, RetentionDays: 30}
				dir = filepath.Join(c.Data.Dir, "recordings")
				day := filepath.Join(dir, "2026-12-26")
				if err := os.MkdirAll(day, 0o750); err != nil {
					t.Fatal(err)
				}
				for name, days := range map[string]int{
					"150405-a.wav.part": 0, "150406-b.wav.caller.raw": 1, "150406-b.wav.callee.raw": 1, "150409-e.wav": 29,
					"150407-c.wav.part": 31, "150408-d.wav.caller.raw": 31, "150408-d.wav.callee.raw": 31, "150410-f.wav": 31,
				} {
					p, at := filepath.Join(day, name), time.Now().AddDate(0, 0, -days)
					if err := os.WriteFile(p, make([]byte, 1000), 0o640); err != nil {
						t.Fatal(err)
					}
					if err := os.Chtimes(p, at, at); err != nil {
						t.Fatal(err)
					}
				}
			})
			want := []string{"150405-a.wav", "150406-b.wav", "150409-e.wav"}
			eventuallyApp(t, "three recordings that can be played, and nothing else", func() bool { return slices.Equal(recordingsIn(dir), want) })
			// A day later, as the service still runs.
			old := filepath.Join(dir, "2026-12-26", want[2])
			if err := os.Chtimes(old, time.Now().AddDate(0, 0, -31), time.Now().AddDate(0, 0, -31)); err != nil {
				t.Fatal(err)
			}
			a.expireRecordings()
			if got := recordingsIn(dir); !slices.Equal(got, want[:2]) {
				t.Errorf("left by the retention: %v", got)
			}
		})
	}
}

// TestRecordingOfStoppedService: a service of its own is stopped with a recorded
// call up. The call ends with it, and its recording can be played.
func TestRecordingOfStoppedService(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	dir := t.TempDir()
	a, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.PCSCF.Media = "builtin"
		cfg.Media.Builtin.Address = "127.0.0.1"
		cfg.Media.Builtin.PortMin, cfg.Media.Builtin.PortMax = 33100, 33199
		cfg.Media.Recording = config.Recording{Enabled: true, All: true, Dir: dir, Rate: 8000}
	})
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(t.Context(), 600); err != nil {
			t.Fatal(err)
		}
	}
	aliceRTP, bobRTP := rtpSocket(t), rtpSocket(t)
	alice.MediaPort = portOf(aliceRTP)
	offers := make(chan []byte, 1)
	bob.SetOnInvite(func(_ *ua.Dialog, inv *sip.Message) (int, []byte) {
		offers <- inv.Body
		return 200, bob.SDP(portOf(bobRTP))
	})
	_, res, err := alice.Call(t.Context(), "tel:+447700900102")
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	var seq uint16
	rtpBetween(t, aliceRTP, bobRTP, sdpTarget(t, res.Body), sdpTarget(t, <-offers), 50, &seq)
	a.Close()
	files := recordingsIn(dir)
	if len(files) != 1 || !strings.HasSuffix(files[0], ".wav") {
		t.Fatalf("left when the service has stopped: %v", files)
	}
	if n := voices(t, a, files[0]); min(n[0], n[1]) < 45*160 {
		t.Errorf("%d samples of the caller and %d of the callee, of %d", n[0], n[1], 50*160)
	}
}
