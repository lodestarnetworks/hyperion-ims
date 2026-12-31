package media

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

func pcma(uint8) (sdp.Codec, bool) { return sdp.Codec{PT: "8", Name: "PCMA", Rate: 8000}, true }

// loud is the sample that a byte of A-law stands for.
func loud(t *testing.T, code byte) int16 {
	t.Helper()
	dec, err := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	if err != nil {
		t.Fatal(err)
	}
	pcm, err := dec.Decode([]byte{code}, nil)
	if err != nil || len(pcm) != 1 || pcm[0] == 0 {
		t.Fatalf("A-law %#x is %v (%v)", code, pcm, err)
	}
	return pcm[0]
}

// written waits until something that a party has said is in the file.
func written(t *testing.T, rec *recorder) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !rec.heard.Load(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("nothing is written into the recording")
		}
	}
}

// hang has the disk answer no recorder until the function is called that it
// returns.
func hang(r *Relay) (answer func()) {
	for range cap(r.recs.disk) {
		r.recs.disk <- struct{}{}
	}
	return sync.OnceFunc(func() {
		for range cap(r.recs.disk) {
			<-r.recs.disk
		}
	})
}

// recordTo has a relay record into a directory that goes with the test, when the
// recordings are complete.
func recordTo(t *testing.T, r *Relay) (dir string) {
	dir = t.TempDir()
	t.Cleanup(func() { r.StopRecordings(10 * time.Second) })
	r.SetRecording(dir, 8000)
	return dir
}

// newRecorder is a recorder of the node "a" that no relay has, once it has made
// its file.
func newRecorder(dir, name string, rate int) (*recorder, error) {
	c := &recordings{dir: dir, rate: rate, disk: make(chan struct{}, 1)}
	rec := c.newRecorder("a", name)
	go func() { _ = rec.run(dir, name) }()
	<-rec.made
	return rec, rec.err
}

// finish ends its recording, and returns the file when it is complete ("" when
// nothing was heard, or when it had ended before).
func (rec *recorder) finish() (string, error) {
	select {
	case <-rec.ended:
		return "", nil
	default:
		close(rec.ended)
	}
	for end := time.Now().Add(10 * time.Second); exists(rec.file() + partSuffix); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			return "", errors.New("the recording is not completed")
		}
	}
	if !exists(rec.file()) {
		return "", nil
	}
	return rec.file(), nil
}

// say has a party say one sound for n packets, from a sequence number on.
func say(rec *recorder, side int, seq uint16, n int, code byte) {
	for i := range uint16(n) {
		for len(rec.queue) == cap(rec.queue) {
			time.Sleep(time.Millisecond) // nobody talks as fast as this
		}
		rec.write(side, rtpPacket(uint32(side+1), seq+i, bytes.Repeat([]byte{code}, 160)), pcma)
	}
}

// heard reads a recording: its sample rate and what each party said.
func heard(t *testing.T, path string) (rate int, sides [2][]int16) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	if len(b) < 44 || string(b[:4]) != "RIFF" || string(b[8:16]) != "WAVEfmt " || string(b[36:40]) != "data" ||
		le.Uint16(b[20:]) != 1 || le.Uint16(b[22:]) != 2 || le.Uint16(b[34:]) != 16 || le.Uint32(b[28:]) != 4*le.Uint32(b[24:]) {
		t.Fatalf("%s is no stereo WAV: % x", path, b[:min(len(b), 44)])
	}
	if le.Uint32(b[4:]) != uint32(len(b)-8) || le.Uint32(b[40:]) != uint32(len(b)-44) || (len(b)-44)%4 != 0 {
		t.Fatalf("%s: %d bytes, and its header says %d and %d", path, len(b), le.Uint32(b[4:]), le.Uint32(b[40:]))
	}
	for i := 44; i < len(b); i += 4 {
		sides[0] = append(sides[0], int16(le.Uint16(b[i:])))
		sides[1] = append(sides[1], int16(le.Uint16(b[i+2:])))
	}
	return int(le.Uint32(b[24:])), sides
}

// runs shortens what a party said to its sounds and their lengths, the silence
// before the first of them left out.
type run struct {
	level int16
	n     int
}

func runs(pcm []int16) (out []run) {
	for _, v := range pcm {
		if len(out) == 0 && v == 0 {
			continue
		}
		if len(out) == 0 || out[len(out)-1].level != v {
			out = append(out, run{level: v})
		}
		out[len(out)-1].n++
	}
	return out
}

func filesIn(t *testing.T, dir string) (out []string) {
	t.Helper()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			out = append(out, filepath.Base(p))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestRecordingOfBothParties: both parties talk at once. Each is on a channel of
// its own, at the time of its packets: one that is lost leaves silence, and two
// that change places are put right. Until the end the file is not one that the
// console offers.
func TestRecordingOfBothParties(t *testing.T) {
	dir := t.TempDir()
	rec, err := newRecorder(dir, "call", 8000)
	if err != nil {
		t.Fatal(err)
	}
	rec.start = rec.start.Add(-time.Second)
	say(rec, 0, 10, 1, 0x12)
	say(rec, 1, 65535, 3, 0x91) // its sequence numbers wrap, its timestamps do not matter
	say(rec, 0, 11, 1, 0x13)
	say(rec, 0, 14, 1, 0x15) // packet 12 is lost, 13 comes late
	say(rec, 0, 13, 1, 0x14)
	if got := filesIn(t, dir); len(got) != 1 || got[0] != filepath.Base(rec.file())+".part" {
		t.Fatalf("during the call: %v", got)
	}
	if _, err := RecordingPath(dir, rec.file()+".part"); err == nil {
		t.Error("a recording can be fetched before its end")
	}
	path, err := rec.finish()
	if err != nil || path != rec.file() || !strings.HasSuffix(path, "-call.wav") {
		t.Fatalf("finished as %q, %v", path, err)
	}
	say(rec, 0, 15, 1, 0x12) // too late: nothing happens
	if again, err := rec.finish(); again != "" || err != nil {
		t.Errorf("finished again as %q, %v", again, err)
	}
	if got := filesIn(t, dir); len(got) != 1 || got[0] != filepath.Base(path) {
		t.Fatalf("after the call: %v", got)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm()&0o027 != 0 {
		t.Errorf("anybody can open the recording: %v, %v", st.Mode(), err)
	}
	rate, sides := heard(t, path)
	if rate != 8000 || len(sides[0]) < 8000+5*160 {
		t.Errorf("%d samples at %d Hz of a call that is silent for a second first", len(sides[0]), rate)
	}
	a, b, c, d := loud(t, 0x12), loud(t, 0x13), loud(t, 0x14), loud(t, 0x15)
	if got, want := runs(sides[0]), []run{{a, 160}, {b, 160}, {0, 160}, {c, 160}, {d, 160}}; !slices.Equal(got, want) {
		t.Errorf("the caller's channel has %v, want %v", got, want)
	}
	if got := runs(sides[1]); len(got) == 0 || got[0].level != loud(t, 0x91) {
		t.Errorf("the callee's channel has %v", got)
	}
}

// TestRecordingWithAnotherClock: a phone changes to a codec whose RTP clock runs
// at another speed, and later back, and keeps its SSRC. Nothing that it has said is
// overwritten, and after a pause it goes on at the right time.
func TestRecordingWithAnotherClock(t *testing.T) {
	for _, clocks := range [][2]int{{8000, 48000}, {16000, 8000}} {
		rec, err := newRecorder(t.TempDir(), "call", 8000)
		if err != nil {
			t.Fatal(err)
		}
		codecs := []sdp.Codec{{PT: "8", Name: "PCMA", Rate: clocks[0]}, {PT: "0", Name: "PCMU", Rate: clocks[1]}}
		ts := uint32(1<<32 - 9000) // it starts again from 0 on the way
		speak := func(i int) {
			for seq := range uint16(50) {
				pkt := rtpPacket(7, seq, bytes.Repeat([]byte{0x12}, 160))
				binary.BigEndian.PutUint32(pkt[4:], ts)
				rec.write(0, pkt, func(uint8) (sdp.Codec, bool) { return codecs[i], true })
				ts += uint32(clocks[i] / 50)
			}
		}
		speak(0)
		speak(1)
		rec.start = rec.start.Add(-5 * time.Second)
		speak(0)
		path, err := rec.finish()
		if err != nil {
			t.Fatal(err)
		}
		_, sides := heard(t, path)
		got := runs(sides[0])
		if len(got) != 4 || got[0].n != 50*160 || got[1].n != 50*160 || got[2].level != 0 || got[3] != got[0] || got[1].level == got[0].level {
			t.Errorf("from %d to %d Hz and back: %v", clocks[0], clocks[1], got)
		}
		if at := len(sides[0]) - 50*160; at < 5*8000 || at > 15*8000 {
			t.Errorf("from %d to %d Hz and back: it goes on after %.2f s, and not 5", clocks[0], clocks[1], float64(at)/8000)
		}
	}
}

// TestRecordingWhenTimestampsJump: a party, or an exchange before it, begins to
// count anew and keeps the SSRC, as some do after a hold. It is recorded all the
// same: at the time when it speaks, and after what it has said. What the network
// has held up for some seconds is still put where it was said.
func TestRecordingWhenTimestampsJump(t *testing.T) {
	for _, jump := range []uint32{1 << 30, 3 << 30} { // forward and back
		rec, err := newRecorder(t.TempDir(), "call", 8000)
		if err != nil {
			t.Fatal(err)
		}
		ts, want := uint32(1<<31), []run{}
		speak := func(code byte) {
			for seq := range uint16(50) {
				pkt := rtpPacket(7, seq, bytes.Repeat([]byte{code}, 160))
				binary.BigEndian.PutUint32(pkt[4:], ts)
				rec.write(0, pkt, pcma)
				ts += 160
			}
			want = append(want, run{loud(t, code), 50 * 160})
		}
		speak(0x12)
		ts += jump
		speak(0x13)
		rec.start = rec.start.Add(-5 * time.Second)
		speak(0x14)
		rec.start = rec.start.Add(-20 * time.Second)
		ts += jump
		speak(0x15)
		path, err := rec.finish()
		if err != nil {
			t.Fatal(err)
		}
		_, sides := heard(t, path)
		if got := runs(sides[0]); len(got) != 5 || !slices.Equal(got[:3], want[:3]) || got[3].level != 0 || got[4] != want[3] {
			t.Errorf("jumps by %d: recorded %v, want %v and a pause before the last", jump, got, want)
		}
		if at := len(sides[0]) - 50*160; at < 25*8000 || at > 35*8000 {
			t.Errorf("jumps by %d: it goes on after %.2f s, and not 25", jump, float64(at)/8000)
		}
	}
}

// TestSilentRecordingLeavesNoFile: nobody was heard.
func TestSilentRecordingLeavesNoFile(t *testing.T) {
	dir := t.TempDir()
	rec, err := newRecorder(dir, "call", 16000)
	if err != nil {
		t.Fatal(err)
	}
	if path, err := rec.finish(); path != "" || err != nil {
		t.Errorf("finished as %q, %v", path, err)
	}
	if got := filesIn(t, dir); len(got) != 0 {
		t.Errorf("left: %v", got)
	}
}

// TestRecordingNamesAreTheirOwn: recordings of one second and one Call-ID, begun
// at once, by any number of services, are in files of their own. So is one that
// begins when another has just ended.
func TestRecordingNamesAreTheirOwn(t *testing.T) {
	dir, now := t.TempDir(), time.Date(2026, 12, 26, 15, 4, 5, 0, time.UTC)
	var mu sync.Mutex
	names := map[string]*os.File{}
	open := func() string {
		f, path, err := openRecording(dir, now, "call")
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			t.Error(err)
		} else if names[path] != nil {
			t.Errorf("two recordings in %s", path)
		}
		names[path] = f
		return path
	}
	first := open()
	if want := filepath.Join(dir, "2026-12-26", "150405-call.wav"); first != want {
		t.Errorf("the first one is %s, want %s", first, want)
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { open() })
	}
	wg.Wait()
	if _, err := completeRecording(names[first], first, 8000, 1); err != nil {
		t.Fatal(err)
	}
	names[first].Close()
	open()
	// An earlier version's recorder is at work under the next name.
	raw := filepath.Join(dir, "2026-12-26", "150405-call-23.wav.caller.raw")
	if err := os.WriteFile(raw, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	if path := open(); !strings.HasSuffix(path, "-call-24.wav") {
		t.Errorf("recorded in %s beside an earlier version", path)
	}
	if len(names) != 23 {
		t.Errorf("%d names for 23 recordings", len(names))
	}
	for _, f := range names {
		f.Close()
	}
}

// TestRetentionBesideNewRecording: the day's directory is empty when the
// retention comes by, and a recorder is about to use it.
func TestRetentionBesideNewRecording(t *testing.T) {
	dir := t.TempDir()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				ExpireRecordings(dir, 1)
			}
		}
	})
	for range 300 {
		rec, err := newRecorder(dir, "call", 8000)
		if err != nil {
			t.Error(err)
			break
		}
		if !strings.HasSuffix(rec.file(), "-call.wav") {
			t.Errorf("recorded in %s: there was no directory at first", rec.file())
			break
		}
		if _, err := rec.finish(); err != nil {
			t.Error(err)
			break
		}
	}
	close(stop)
	wg.Wait()
}

// anchor sets a session up for a call.
func anchor(t *testing.T, r *Relay, key, callID string) {
	t.Helper()
	p := newParty(t, "127.0.0.1", 1)
	if _, err := r.Offer(t.Context(), SDP{Key: key, CallID: callID, FromCaller: true, Body: p.sdp("sendrecv")}); err != nil {
		t.Fatal(err)
	}
}

func recordersOf(r *Relay) int {
	r.recs.mu.Lock()
	defer r.recs.mu.Unlock()
	return len(r.recs.calls)
}

// TestCallIsRecordedOnce: a call has several sessions, some of them on a relay
// that has replaced another one. All of them ask for a recording at once, and
// there is one. It ends with its own session, not with another. Then a session
// that is left may be recorded.
func TestCallIsRecordedOnce(t *testing.T) {
	before, r := relay(t), relay(t)
	r.ShareRecordings(before)
	dir := recordTo(t, r)
	at := map[string]*Relay{"a": before, "b": before, "c": r, "d": r, "other": r}
	for key, r := range at {
		id := "call"
		if key == "other" {
			id = key
		}
		anchor(t, r, key, id)
	}
	var mu sync.Mutex
	files := map[string][]string{}
	var wg sync.WaitGroup
	for range 5 {
		for key, r := range at {
			wg.Go(func() {
				path, err := r.StartRecording(key)
				if err != nil {
					t.Error(err)
				}
				mu.Lock()
				defer mu.Unlock()
				files[path] = append(files[path], key)
			})
		}
	}
	wg.Wait()
	if len(files) != 2 || len(filesIn(t, dir)) != 2 {
		t.Fatalf("two calls are recorded in %v: %v", files, filesIn(t, dir))
	}
	recording, first := "", ""
	for _, key := range []string{"a", "b", "c", "d"} {
		if firstStream(at[key], key).rec.Load() != nil {
			recording += key
		}
	}
	if len(recording) != 1 {
		t.Fatalf("recorders on the sessions %q of one call", recording)
	}
	for path, keys := range files {
		if !slices.Contains(keys, "other") {
			first = path
		}
	}
	left := ""
	for _, key := range []string{"a", "b", "c", "d"} {
		switch {
		case key == recording:
		case left == "":
			left = key
		default:
			if st, _ := at[key].Delete(t.Context(), key); st.Recording != "" {
				t.Errorf("session %s says it was recorded in %s", key, st.Recording)
			}
		}
	}
	if recordersOf(r) != 2 {
		t.Error("the recording has ended with another session of the call")
	}
	say(firstStream(at[recording], recording).rec.Load(), 0, 1, 1, 0x12)
	if st, _ := at[recording].Delete(t.Context(), recording); st.Recording != first {
		t.Errorf("recorded in %q, want %q", st.Recording, first)
	}
	if again, err := at[left].StartRecording(left); err != nil || again == first {
		t.Errorf("recorded again in %q, %v", again, err)
	}
}

// TestRecordingOfEndingCall: a call ends just as its recording begins. Nothing
// is left of it.
func TestRecordingOfEndingCall(t *testing.T) {
	r := relay(t)
	dir := recordTo(t, r)
	for range 100 {
		anchor(t, r, "k", "call")
		var wg sync.WaitGroup
		wg.Go(func() {
			if _, err := r.StartRecording("k"); err != nil && err != ErrNoRecording {
				t.Error(err)
			}
		})
		wg.Go(func() { _, _ = r.Delete(t.Context(), "k") })
		wg.Wait()
	}
	if n := recordersOf(r); n != 0 {
		t.Errorf("%d recorders without a call", n)
	}
	for end := time.Now().Add(5 * time.Second); len(filesIn(t, dir)) > 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("left: %v", filesIn(t, dir))
		}
	}
}

// TestStopRecordings: the service stops while many long calls are recorded. A
// moment later all of them can be played. Nothing more is recorded, and a call
// that ends meanwhile does no harm.
func TestStopRecordings(t *testing.T) {
	dir, r := t.TempDir(), relay(t)
	r.SetRecording(dir, 16000)
	const calls, hour = 200, 3600 * 16000
	key := func(i int) string { return "k" + itoa(i) }
	for i := range calls {
		anchor(t, r, key(i), "call"+itoa(i))
		if _, err := r.StartRecording(key(i)); err != nil {
			t.Fatal(err)
		}
		rec := firstStream(r, key(i)).rec.Load()
		say(rec, 0, 1, 1, 0x12)
		rec.start = rec.start.Add(-time.Hour)
		say(rec, 1, 1, 1, 0x12)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range calls / 4 {
			_, _ = r.Delete(t.Context(), key(i))
		}
	})
	began := time.Now()
	left := r.StopRecordings(20 * time.Second)
	t.Logf("%d recordings of an hour completed in %v", calls, time.Since(began))
	wg.Wait()
	files := filesIn(t, dir)
	if left != 0 || len(files) != calls || slices.ContainsFunc(files, func(f string) bool { return !strings.HasSuffix(f, ".wav") }) {
		t.Errorf("%d recordings not completed, files: %d", left, len(files))
	}
	st, err := os.Stat(filepath.Join(dir, time.Now().UTC().Format("2006-01-02"), files[0]))
	// An hour, the packet at its end, and what has passed on the way.
	if err != nil || st.Size() < 44+4*(hour+300) || st.Size() > 44+4*(hour+60*16000) {
		t.Errorf("%s has %d bytes (%v)", files[0], st.Size(), err)
	}
	if path, err := r.StartRecording(key(calls - 1)); err == nil {
		t.Errorf("recorded in %s after the stop", path)
	}
}

// TestDiskThatDoesNotAnswer: the disk hangs in the middle of a recorded call.
// An address goes to another node all the same, and the service stops in time.
func TestDiskThatDoesNotAnswer(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	failover.SetFloating([]netip.Addr{ip})
	t.Cleanup(func() { failover.SetFloating(nil) })
	r := relay(t)
	dir := recordTo(t, r)
	anchor(t, r, "k", "call")
	if _, err := r.StartRecording("k"); err != nil {
		t.Fatal(err)
	}
	say(firstStream(r, "k").rec.Load(), 0, 1, 1, 0x12)
	answer := hang(r)
	defer answer()
	gone := make(chan []string, 1)
	go func() { gone <- r.Standby(ip) }()
	select {
	case keys := <-gone:
		if len(keys) != 1 {
			t.Errorf("sessions that went with the address: %v", keys)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the address waits for the disk")
	}
	began := time.Now()
	if left := r.StopRecordings(50 * time.Millisecond); left != 1 {
		t.Errorf("%d recordings left behind, want 1", left)
	}
	if d := time.Since(began); d > 5*time.Second {
		t.Errorf("the service waited %v for the disk", d)
	}
	answer()
	if left := r.StopRecordings(20 * time.Second); left != 0 {
		t.Errorf("%d recordings left behind by a disk that is back", left)
	}
	if got := filesIn(t, dir); len(got) != 1 || !strings.HasSuffix(got[0], ".wav") {
		t.Errorf("recorded in %v", got)
	}
}

// TestCallsDoNotWaitForTheDisk: it hangs. A call that is recorded already has its
// answer passed on, others begin, and the parties hear each other. When the disk
// is back, all that they have said is in the recordings.
func TestCallsDoNotWaitForTheDisk(t *testing.T) {
	r := relay(t)
	dir := recordTo(t, r)
	r.OnUnrecorded = func(key string, err error) { t.Errorf("%s: %v", key, err) }
	caller, callee := newParty(t, "127.0.0.1", 1), newParty(t, "127.0.0.1", 2)
	pass := func(key string) (offer, answer []byte) {
		t.Helper()
		offer, err := r.Offer(t.Context(), SDP{Key: key, CallID: "call " + key, FromCaller: true, Body: caller.sdp("sendrecv")})
		if err != nil {
			t.Fatal(err)
		}
		if answer, err = r.Answer(t.Context(), SDP{Key: key, CallID: "call " + key, Body: callee.sdp("sendrecv")}); err != nil {
			t.Fatal(err)
		}
		if err := r.Record(key, RecordRule); err != nil {
			t.Error(err)
		}
		return offer, answer
	}
	pass("up")
	answer := hang(r)
	defer answer()
	began := time.Now()
	for i := range 100 {
		pass("new " + itoa(i))
	}
	offer, answered := pass("up")
	exchange(t, caller, callee, target(t, answered), target(t, offer), 50)
	if d := time.Since(began); d > 3*time.Second {
		t.Errorf("the calls took %v", d)
	}
	answer()
	for i := range 100 {
		_, _ = r.Delete(t.Context(), "new "+itoa(i))
	}
	st, _ := r.Delete(t.Context(), "up")
	if left := r.StopRecordings(10 * time.Second); left != 0 {
		t.Errorf("%d recordings not completed", left)
	}
	if got := filesIn(t, dir); len(got) != 1 || filepath.Base(st.Recording) != got[0] {
		t.Fatalf("recorded in %v, and named %q", got, st.Recording)
	}
	_, sides := heard(t, st.Recording)
	for i, pcm := range sides {
		n := 0
		for _, v := range pcm {
			if v != 0 {
				n++
			}
		}
		if n != 50*160 {
			t.Errorf("%d samples of side %d, want %d", n, i, 50*160)
		}
	}
}

// TestDiskThatIsAwayForTooLong: more is said while the disk hangs than a recorder
// keeps. That is told once, and what is said later is recorded again.
func TestDiskThatIsAwayForTooLong(t *testing.T) {
	r := relay(t)
	recordTo(t, r)
	said := make(chan string, 16)
	r.OnUnrecorded = func(key string, err error) { said <- key + ": " + err.Error() }
	anchor(t, r, "k", "call")
	answer := hang(r)
	defer answer()
	if err := r.Record("k", RecordRule); err != nil {
		t.Fatal(err)
	}
	rec := firstStream(r, "k").rec.Load()
	for i := range uint16(recQueue + 100) {
		rec.write(0, rtpPacket(1, i, bytes.Repeat([]byte{0x12}, 160)), pcma)
	}
	if s := within(t, said, "word of the disk"); s != "k: "+errDiskSlow.Error() {
		t.Errorf("said %q", s)
	}
	answer()
	written(t, rec)
	rec.start = rec.start.Add(-(recQueue + 100) * 20 * time.Millisecond) // so long did they talk
	say(rec, 0, recQueue+100, 50, 0x13)
	st, _ := r.Delete(t.Context(), "k")
	r.StopRecordings(10 * time.Second)
	_, sides := heard(t, st.Recording)
	if got, want := runs(sides[0]), []run{{loud(t, 0x12), recQueue * 160}, {0, 100 * 160}, {loud(t, 0x13), 50 * 160}}; !slices.Equal(got, want) {
		t.Errorf("recorded %v, want %v", got, want)
	}
	if len(said) > 0 {
		t.Errorf("said again: %s", <-said)
	}
}

// TestNoFileForTwoSessions: two sessions of a call are to be recorded. The second
// one asks while the first one's recorder waits for the disk, which then refuses
// the file. Both go on being marked: whichever goes to another node, that one is to
// have its own try.
func TestNoFileForTwoSessions(t *testing.T) {
	r := relay(t)
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r.SetRecording(filepath.Join(file, "recordings"), 8000)
	answer := hang(r)
	defer answer()
	for _, key := range []string{"a", "b"} {
		anchor(t, r, key, "call")
		if err := r.Record(key, RecordRule); err != nil {
			t.Fatal(err)
		}
	}
	answer()
	for end := time.Now().Add(5 * time.Second); recordersOf(r) > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("a recorder without a file")
		}
	}
	for _, key := range []string{"a", "b"} {
		if on, _ := r.Recorded(key); !on {
			t.Errorf("session %s is not to be recorded any more", key)
		}
	}
}

// TestCopySaysWhatIsRecorded: the copy of a session says whether its call is being
// recorded, from the moment that this begins, and also when the file could not
// be made, until recording is switched off. When that is known from the start, the
// first copy says it. The file is named as soon as something is in it. A copy of
// an earlier version says nothing, and changes nothing of what was known.
func TestCopySaysWhatIsRecorded(t *testing.T) {
	ip, next := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")
	failover.SetFloating([]netip.Addr{ip, next})
	t.Cleanup(func() { failover.SetFloating(nil) })
	r, standby := relay(t), relay(t, Interface{Bind: next})
	copies := make(chan Snapshot, 64)
	r.OnChange = func(key string, deleted bool) {
		if snap, ok := r.Snapshot(key); ok && !deleted {
			copies <- snap
		}
	}
	// last is what the copies have said in the end, as the cluster carries it.
	last := func() (snap Snapshot, raw string) {
		t.Helper()
		snap = within(t, copies, "a copy")
		for {
			select {
			case snap = <-copies:
				continue
			case <-time.After(100 * time.Millisecond):
			}
			break
		}
		b, err := json.Marshal(snap)
		if err != nil {
			t.Fatal(err)
		}
		snap = Snapshot{}
		if err := json.Unmarshal(b, &snap); err != nil {
			t.Fatal(err)
		}
		return snap, string(b)
	}
	take := func(snap Snapshot) (on, known bool) {
		t.Helper()
		if err := standby.Restore(snap); err != nil {
			t.Fatal(err)
		}
		return standby.Recorded(snap.Key)
	}
	recordTo(t, r)
	if _, err := r.Offer(t.Context(), SDP{Key: "at once", CallID: "call", FromCaller: true, Body: newParty(t, "127.0.0.1", 1).sdp("sendrecv"), Record: true, Why: RecordRule}); err != nil {
		t.Fatal(err)
	}
	if snap := within(t, copies, "the first copy"); snap.Recording == nil || !snap.Recording.On || snap.Recording.Why != RecordRule {
		t.Errorf("the first copy of a call that is to be recorded says %+v", snap.Recording)
	}
	last()
	_, _ = r.Delete(t.Context(), "at once")
	for _, key := range []string{"made", "not made"} {
		anchor(t, r, key, "call "+key)
		snap, raw := last()
		if on, known := take(snap); on || !known || !strings.Contains(raw, `"recording":{}`) {
			t.Errorf("before the recording: on %v, known %v, %s", on, known, raw)
		}
		dir := recordTo(t, r)
		if key == "not made" {
			dir = filepath.Join(dir, "file")
			if err := os.WriteFile(dir, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		r.SetRecording(dir, 8000)
		path, err := r.StartRecording(key)
		if (err == nil) != (key == "made") {
			t.Fatal(err)
		}
		r.changed(key, false) // as when a party puts the other on hold
		snap, raw = last()
		if on, known := take(snap); !on || !known || !strings.Contains(raw, `"recording":{"on":true,"why":"console"}`) {
			t.Errorf("%s: on %v, known %v, %s", key, on, known, raw)
		}
		if key == "made" {
			say(firstStream(r, key).rec.Load(), 0, 1, 1, 0x12)
			if snap, raw = last(); len(snap.Recording.Parts) != 1 || snap.Recording.Parts[0].File != path {
				t.Errorf("somebody has been heard, and the copy does not name %s: %s", path, raw)
			}
		}
		snap.Recording = nil
		if on, known := take(snap); !on || !known {
			t.Errorf("%s, a copy of an earlier version later: on %v, known %v", key, on, known)
		}
		if !standby.DropStandby(key) {
			t.Fatal("no copy")
		}
		if on, known := take(snap); on || known {
			t.Errorf("%s, only a copy of an earlier version: on %v, known %v", key, on, known)
		}
		if snap.Recording = new(RecordingMark); true {
			if on, known := take(snap); on || !known {
				t.Errorf("%s, not recorded any more: on %v, known %v", key, on, known)
			}
		}
		if n := r.SetRecording("", 8000); n != map[string]int{"made": 1}[key] {
			t.Errorf("%s: %d recordings ended when recording was switched off", key, n)
		}
		snap, raw = last()
		if on, known := take(snap); on || !known {
			t.Errorf("%s, after recording was switched off: on %v, known %v, %s", key, on, known, raw)
		}
	}
}

// TestWhyACallIsRecorded: every call is recorded, until that is switched off. The
// recordings end that have no other reason, and are not begun again. Whichever
// session of a call has a better one, it holds for the call.
func TestWhyACallIsRecorded(t *testing.T) {
	r := relay(t)
	r.OnUnrecorded = func(key string, err error) { t.Errorf("%s: %v", key, err) }
	r.SetRecording(t.TempDir(), 8000)
	r.SetRecordAll(true)
	calls := []struct{ key, call, why string }{
		{"edge", "with a rule", RecordAll}, {"trunk", "with a rule", RecordRule},
		{"plain", "plain", RecordAll}, {"phone", "of an account", RecordAccount}, {"watched", "watched", RecordAll},
	}
	recorded := func() (keys []string) {
		for _, c := range calls {
			if firstStream(r, c.key).rec.Load() != nil {
				keys = append(keys, c.key)
			}
		}
		return keys
	}
	for _, c := range calls {
		anchor(t, r, c.key, c.call)
		if err := r.Record(c.key, c.why); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.StartRecording("watched"); err != nil {
		t.Fatal(err)
	}
	if got := recorded(); !slices.Equal(got, []string{"edge", "plain", "phone", "watched"}) {
		t.Errorf("recorded while every call is: %v", got)
	}
	if n := r.SetRecordAll(false); n != 1 {
		t.Errorf("%d recordings ended, want 1", n)
	}
	for _, why := range []string{RecordAll, ""} { // its next answer, here or where it came from another node
		if err := r.Record("plain", why); err != ErrNoRecording {
			t.Errorf("asked again for the reason %q: %v", why, err)
		}
	}
	if got := recorded(); !slices.Equal(got, []string{"edge", "phone", "watched"}) {
		t.Errorf("recorded when not every call is: %v", got)
	}
	if _, err := r.StartRecording("plain"); err != nil {
		t.Errorf("an operator cannot have it recorded: %v", err)
	}
	if n := r.SetRecording("", 8000); n != 4 {
		t.Errorf("%d recordings ended with recording itself, want 4", n)
	}
	if left := r.StopRecordings(10 * time.Second); left != 0 {
		t.Errorf("%d recordings left", left)
	}
}

// TestCallThatIsNotRecorded: a call is to be recorded and is not, because its
// file cannot be made, because the disk refuses what comes later, because nothing
// here decodes what a party sends, or because it lasts for too long. That is said
// once, whichever of its sessions find it and however often.
func TestCallThatIsNotRecorded(t *testing.T) {
	r := relay(t)
	said := make(chan string, 16)
	r.OnUnrecorded = func(key string, err error) { said <- key + ": " + err.Error() }
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	nothing := func(what string) {
		t.Helper()
		select {
		case s := <-said:
			t.Errorf("%s: %s", what, s)
		case <-time.After(100 * time.Millisecond):
		}
	}
	for _, key := range []string{"a", "b"} {
		anchor(t, r, key, "call")
		if _, err := r.StartRecording(key); err == nil {
			t.Fatal("recorded without a directory")
		}
	}
	nothing("recording is off, as it always was")
	r.SetRecording(filepath.Join(file, "recordings"), 8000)
	for range 3 {
		for _, key := range []string{"a", "b"} {
			if _, err := r.StartRecording(key); err == nil {
				t.Fatal("recorded in a file as a directory")
			}
		}
	}
	if s := within(t, said, "word of the call"); !strings.HasSuffix(s, "not a directory") {
		t.Errorf("said %q", s)
	}
	nothing("said again")

	recordTo(t, r)
	if _, err := r.StartRecording("b"); err != nil {
		t.Errorf("there is a directory now, and the call has asked again: %v", err)
	}
	anchor(t, r, "later", "another call")
	if _, err := r.StartRecording("later"); err != nil {
		t.Fatal(err)
	}
	rec := firstStream(r, "later").rec.Load()
	say(rec, 0, 1, 5, 0x12)
	nothing("it is recorded")
	rec.f.Close() // the disk takes nothing more
	say(rec, 0, 6, 5, 0x12)
	if s := within(t, said, "word of the disk"); !strings.HasPrefix(s, "later: ") {
		t.Errorf("said %q", s)
	}
	say(rec, 1, 6, 5, 0x12)
	nothing("said again of the disk")

	anchor(t, r, "codec", "a third call")
	if _, err := r.StartRecording("codec"); err != nil {
		t.Fatal(err)
	}
	rec = firstStream(r, "codec").rec.Load()
	say(rec, 0, 1, 5, 0x12)
	for seq := range uint16(5) {
		rec.write(1, rtpPacket(2, seq, make([]byte, 20)), func(uint8) (sdp.Codec, bool) { return sdp.Codec{PT: "8", Name: "GSM-HR-08", Rate: 8000}, true })
	}
	if s := within(t, said, "word of the codec"); s != "codec: the callee is not heard: codec: not supported: GSM-HR-08" {
		t.Errorf("said %q", s)
	}
	nothing("said again of the codec")

	anchor(t, r, "long", "a fourth call")
	if _, err := r.StartRecording("long"); err != nil {
		t.Fatal(err)
	}
	rec = firstStream(r, "long").rec.Load()
	rec.start = rec.start.Add(-maxRecording)
	say(rec, 0, 1, 5, 0x12)
	if s := within(t, said, "word of the hours"); s != "long: the rest of it is missing: a recording can last for 8 hours" {
		t.Errorf("said %q", s)
	}
	say(rec, 1, 1, 5, 0x12)
	nothing("said again of the hours")
	for _, s := range r.Sessions() {
		_, _ = r.Delete(t.Context(), s.Key)
	}
	if n := len(r.recs.told); n != 0 {
		t.Errorf("%d calls are remembered after their end", n)
	}
}

// TestManyCallsAreNotRecorded: the disk is full, and thousands of calls find so at
// once, each on two sessions. Everybody else who needs the relay waits as long as
// it takes to say so.
func TestManyCallsAreNotRecorded(t *testing.T) {
	const calls = 12000
	r := relay(t)
	var said atomic.Int64
	r.OnUnrecorded = func(string, error) { said.Add(1) }
	for i := range 2 * calls {
		key := "k" + itoa(i)
		r.sessions[key] = &session{relay: r, key: key, callID: "call" + itoa(i/2)} // without its sockets
	}
	began := time.Now()
	for _, sess := range r.sessionList() {
		r.unrecorded(sess, errRecordingOff)
	}
	for said.Load() < calls {
		if time.Since(began) > 5*time.Second {
			t.Fatalf("%d of %d calls after 5 s", said.Load(), calls)
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if n := said.Load(); n != calls {
		t.Errorf("%d calls said to be not recorded, of %d", n, calls)
	}
}

// TestPartsOfRecording: two nodes that have lost each other both carry a call
// and record it. The one that goes on learns of the other's part. Another session
// of the call names the parts too, when it ends, and has none of its own. A call
// that moves again and again takes only its latest parts along.
func TestPartsOfRecording(t *testing.T) {
	ip, next := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")
	failover.SetFloating([]netip.Addr{ip, next})
	t.Cleanup(func() { failover.SetFloating(nil) })
	a, b := relay(t), relay(t, Interface{Bind: next})
	a.Node, b.Node = "a", "b"
	record := func(r *Relay) RecordingPart {
		t.Helper()
		path, err := r.StartRecording("k")
		if err != nil {
			t.Fatal(err)
		}
		rec := firstStream(r, "k").rec.Load()
		say(rec, 0, 1, 1, 0x12)
		written(t, rec)
		return RecordingPart{Node: r.Node, File: path}
	}
	for _, r := range []*Relay{a, b} {
		recordTo(t, r)
	}
	anchor(t, a, "k", "call")
	first := record(a)
	snap, _ := a.Snapshot("k")
	if err := b.Restore(snap); err != nil {
		t.Fatal(err)
	}
	b.Activate(ip)
	second := record(b)
	snap, _ = b.Snapshot("k")
	if want := []RecordingPart{first, second}; !slices.Equal(snap.Recording.Parts, want) {
		t.Errorf("the copy names %v, want %v", snap.Recording.Parts, want)
	}
	anchor(t, b, "trunk", "call")
	anchor(t, b, "silent", "another call")
	if _, err := b.StartRecording("silent"); err != nil {
		t.Fatal(err)
	}
	if !b.HasParts("k") || b.HasParts("trunk") || b.HasParts("silent") || b.HasParts("gone") {
		t.Error("it is not the first session alone that has parts")
	}
	if st, _ := b.Delete(t.Context(), "trunk"); !slices.Equal(st.RecordingParts, []RecordingPart{first, second}) || st.Recording != "" {
		t.Errorf("the other session: recorded in %q, and in all %v", st.Recording, st.RecordingParts)
	}
	if !a.Learn(snap) {
		t.Fatal("not the same session")
	}
	if st, _ := a.Delete(t.Context(), "k"); !slices.Equal(st.RecordingParts, []RecordingPart{first, second}) || st.Recording != first.File {
		t.Errorf("recorded in %s, and in all %v", st.Recording, st.RecordingParts)
	}
	var last RecordingPart
	for range maxParts + 5 {
		b.Standby(ip)
		b.Activate(ip)
		last = record(b)
	}
	snap, _ = b.Snapshot("k")
	if snap.Key, snap.Streams = "other", slices.Repeat(snap.Streams, 2); a.Restore(snap) == nil {
		t.Error("a copy is kept with two lines on the same ports")
	}
	st, _ := b.Delete(t.Context(), "k")
	if len(a.recs.known)+len(b.recs.known) != 0 {
		t.Errorf("parts are remembered of calls that have ended: %v, %v", a.recs.known, b.recs.known)
	}
	if n := len(st.RecordingParts); n != maxParts || st.RecordingParts[n-1] != last || slices.Contains(st.RecordingParts, first) {
		t.Errorf("%d parts, the last one %v, want %d and %v", n, st.RecordingParts[n-1], maxParts, last)
	}
}

// TestPartOfTheLastMoment: the disk hangs while a call goes to another node, which
// does not hear of what was said last. The first node knows, whatever the copies
// say later, and names the file when the call ends.
func TestPartOfTheLastMoment(t *testing.T) {
	ip, next := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")
	failover.SetFloating([]netip.Addr{ip, next})
	t.Cleanup(func() { failover.SetFloating(nil) })
	a, b := relay(t), relay(t, Interface{Bind: next})
	recordTo(t, a)
	anchor(t, a, "k", "call")
	path, err := a.StartRecording("k")
	if err != nil {
		t.Fatal(err)
	}
	answer := hang(a)
	defer answer()
	say(firstStream(a, "k").rec.Load(), 0, 1, 50, 0x12)
	from, to := a, b
	for range 2 { // there, and what it is told of the call there
		snap, _ := from.Snapshot("k")
		if n := len(snap.Recording.Parts); n != 0 {
			t.Errorf("the copy names %d parts", n)
		}
		if err := to.Restore(snap); err != nil {
			t.Fatal(err)
		}
		a.Standby(ip)
		b.Activate(ip)
		from, to = b, a
	}
	answer()
	if st, ok := a.EndStandby("k"); !ok || !slices.Equal(st.RecordingParts, []RecordingPart{{File: path}}) {
		t.Errorf("recorded in %v, want %s", st.RecordingParts, path)
	}
	a.StopRecordings(10 * time.Second)
	if _, sides := heard(t, path); len(runs(sides[0])) != 1 {
		t.Errorf("recorded %v", runs(sides[0]))
	}
}

// TestRecordingOfKilledProcess: a process is killed in the middle of a call that
// it records. As long as it lives, its file is left alone, however old it looks.
// After that the recording is completed, with all that was said, and with the
// date of the call.
func TestRecordingOfKilledProcess(t *testing.T) {
	if dir := os.Getenv("RECORDING_DIR"); dir != "" {
		rec, err := newRecorder(dir, "killed", 48000)
		if err != nil {
			t.Fatal(err)
		}
		say(rec, 0, 0, 50, 0x12)
		for st, err := os.Stat(rec.file() + ".part"); err != nil || st.Size() < 4*48000; st, err = os.Stat(rec.file() + ".part") {
			time.Sleep(time.Millisecond)
		}
		_, _ = os.Stdout.WriteString("recording\n")
		time.Sleep(time.Minute)
		return
	}
	dir := t.TempDir()
	child := exec.Command(os.Args[0], "-test.run=^TestRecordingOfKilledProcess$")
	child.Env = append(os.Environ(), "RECORDING_DIR="+dir)
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill() }()
	if line, err := bufio.NewReader(out).ReadString('\n'); line != "recording\n" {
		t.Fatalf("the other process says %q, %v", line, err)
	}
	files := filesIn(t, dir)
	if len(files) != 1 || !strings.HasSuffix(files[0], "-killed.wav.part") {
		t.Fatalf("recorded in %v", files)
	}
	part := filepath.Join(dir, time.Now().UTC().Format("2006-01-02"), files[0])
	old := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(part, old, old); err != nil {
		t.Fatal(err)
	}
	if n, err := RecoverRecordings(dir, 8000, "a"); n != 0 || err != nil {
		t.Errorf("%d recordings completed that go on (%v)", n, err)
	}
	if n := ExpireRecordings(dir, 1); n != 0 {
		t.Errorf("%d recordings removed that go on", n)
	}
	_ = child.Process.Kill()
	_ = child.Wait()
	if n, err := RecoverRecordings(dir, 8000, "a"); n != 1 || err != nil {
		t.Fatalf("%d recordings completed, %v", n, err)
	}
	path := strings.TrimSuffix(part, ".part")
	rate, sides := heard(t, path)
	if got := runs(sides[0]); rate != 48000 || len(got) == 0 || len(sides[0]) < 48000 {
		t.Errorf("%d samples at %d Hz of a second: %v", len(sides[0]), rate, got[:min(len(got), 5)])
	}
	if st, err := os.Stat(path); err != nil || !st.ModTime().Equal(old) {
		t.Errorf("the recording is of %v, want %v (%v)", st.ModTime(), old, err)
	}
	if n, err := RecoverRecordings(dir, 8000, "a"); n != 0 || err != nil {
		t.Errorf("%d more recordings completed, %v", n, err)
	}
	if n := ExpireRecordings(dir, 1); n != 1 || len(filesIn(t, dir)) != 0 {
		t.Errorf("the retention removed %d files, left: %v", n, filesIn(t, dir))
	}
}

// TestRecoverRecordings: what recorders have left, those of earlier versions
// included, with a file for each party.
func TestRecoverRecordings(t *testing.T) {
	samples := func(level int16, n int) []byte {
		return bytes.Repeat(binary.LittleEndian.AppendUint16(nil, uint16(level)), n)
	}
	wav := func(rate, frames int) []byte {
		return append(wavHeader(rate, int64(frames)), samples(7, 2*frames)...)
	}
	part := func(node string, frames int) []byte { return append(partHeader(48000, node), samples(7, 2*frames)...) }
	day := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	name := func(suffix string) string { return day.Format("150405") + "-call" + suffix }
	const a, b = ".wav.caller.raw", ".wav.callee.raw"
	for _, tc := range []struct {
		what   string
		files  map[string][]byte // by suffix
		after  time.Duration     // from the time in the name to the last change
		shared bool
		ready  int
		want   []string // the files left, by suffix
		rate   int      // of the recording
		sides  [2][]run
	}{
		{what: "both parties", files: map[string][]byte{a: samples(5, 100), b: samples(6, 300)},
			ready: 1, want: []string{".wav"}, rate: 8000, sides: [2][]run{{{5, 100}, {0, 200}}, {{6, 300}}}},
		{what: "more than is read at once", files: map[string][]byte{a: samples(5, 70000), b: samples(6, 1)},
			ready: 1, want: []string{".wav"}, rate: 8000, sides: [2][]run{{{5, 70000}}, {{6, 1}, {0, 69999}}}},
		{what: "only the caller's file", files: map[string][]byte{a: samples(5, 100)},
			ready: 1, want: []string{".wav"}, rate: 8000, sides: [2][]run{{{5, 100}}, nil}},
		{what: "only the callee's file", files: map[string][]byte{b: samples(6, 100)},
			ready: 1, want: []string{".wav"}, rate: 8000, sides: [2][]run{nil, {{6, 100}}}},
		{what: "nobody was heard", files: map[string][]byte{a: nil, b: nil}},
		{what: "half made into a WAV", files: map[string][]byte{a: samples(5, 100), b: samples(6, 100), ".wav.tmp": wav(8000, 60)},
			ready: 1, want: []string{".wav"}, rate: 8000, sides: [2][]run{{{5, 100}}, {{6, 100}}}},
		{what: "the WAV is there, one of its parts still too", files: map[string][]byte{b: samples(6, 100), ".wav": wav(16000, 100)},
			want: []string{".wav"}, rate: 16000, sides: [2][]run{{{7, 100}}, {{7, 100}}}},
		{what: "a WAV of that name with less in it", files: map[string][]byte{a: samples(5, 100), b: samples(6, 100), ".wav": wav(16000, 60)},
			ready: 1, want: []string{"-2.wav", ".wav"}, rate: 16000, sides: [2][]run{{{7, 60}}, {{7, 60}}}},
		{what: "recorded at another rate than now", files: map[string][]byte{a: samples(5, 20*16000), b: samples(6, 100)}, after: 20 * time.Second,
			ready: 1, want: []string{".wav"}, rate: 16000, sides: [2][]run{{{5, 20 * 16000}}, {{6, 100}, {0, 20*16000 - 100}}}},
		{what: "a file that has lost its time", files: map[string][]byte{a: samples(5, 100)}, after: 24 * time.Hour,
			ready: 1, want: []string{".wav"}, rate: 8000, sides: [2][]run{{{5, 100}}, nil}},
		{what: "an earlier version may be at it, elsewhere", files: map[string][]byte{a: samples(5, 100), b: samples(6, 100)}, shared: true,
			want: []string{b, a}},
		{what: "no call lasts so long", files: map[string][]byte{a: samples(5, 100), b: samples(6, 100)}, after: -13 * time.Hour, shared: true,
			ready: 1, want: []string{".wav"}, rate: 8000, sides: [2][]run{{{5, 100}}, {{6, 100}}}},
		{what: "this version's file", files: map[string][]byte{".wav.part": part("a", 100)}, shared: true,
			ready: 1, want: []string{".wav"}, rate: 48000, sides: [2][]run{{{7, 100}}, {{7, 100}}}},
		{what: "another node may be at it", files: map[string][]byte{".wav.part": part("b", 100)}, shared: true, want: []string{".wav.part"}},
		{what: "another node may have just begun", files: map[string][]byte{".wav.part": nil}, shared: true, want: []string{".wav.part"}},
		{what: "no call of another node lasts so long", files: map[string][]byte{".wav.part": part("b", 100)}, after: -13 * time.Hour, shared: true,
			ready: 1, want: []string{".wav"}, rate: 48000, sides: [2][]run{{{7, 100}}, {{7, 100}}}},
		{what: "nobody was heard at another node", files: map[string][]byte{".wav.part": part("b", 0)}, after: -13 * time.Hour, shared: true},
		{what: "the node had another name", files: map[string][]byte{".wav.part": part("b", 100)},
			ready: 1, want: []string{".wav"}, rate: 48000, sides: [2][]run{{{7, 100}}, {{7, 100}}}},
		{what: "a header that was lost, and half a sample", files: map[string][]byte{".wav.part": append(make([]byte, 44), samples(7, 201)...)},
			ready: 1, want: []string{".wav"}, rate: 8000, sides: [2][]run{{{7, 100}}, {{7, 100}}}},
		{what: "nothing but the header", files: map[string][]byte{".wav.part": part("a", 0)}},
		{what: "not even that", files: map[string][]byte{".wav.part": nil}},
		{what: "files of others", files: map[string][]byte{".raw": samples(1, 9), ".caller.raw": samples(1, 9), ".part": samples(1, 9)},
			want: []string{".caller.raw", ".part", ".raw"}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			dir := t.TempDir()
			sub := filepath.Join(dir, day.Format("2006-01-02"))
			if err := os.Mkdir(sub, 0o750); err != nil {
				t.Fatal(err)
			}
			last := day.Add(tc.after)
			for suffix, data := range tc.files {
				p := filepath.Join(sub, name(suffix))
				if err := os.WriteFile(p, data, 0o640); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(p, last, last); err != nil {
					t.Fatal(err)
				}
			}
			node := ""
			if tc.shared {
				node = "a"
			}
			n, err := RecoverRecordings(dir, 8000, node)
			if n != tc.ready || err != nil {
				t.Errorf("%d recordings completed, want %d (%v)", n, tc.ready, err)
			}
			want := []string{}
			for _, suffix := range tc.want {
				want = append(want, name(suffix))
			}
			if got := filesIn(t, dir); !slices.Equal(got, want) {
				t.Fatalf("left: %v, want %v", got, want)
			}
			if tc.rate == 0 {
				return
			}
			path := filepath.Join(sub, name(".wav"))
			rate, sides := heard(t, path)
			for i := range sides {
				if got := runs(sides[i]); !slices.Equal(got, tc.sides[i]) {
					t.Errorf("side %d has %v, want %v", i, got, tc.sides[i])
				}
			}
			if rate != tc.rate {
				t.Errorf("recorded at %d Hz, want %d", rate, tc.rate)
			}
			if st, err := os.Stat(path); err != nil || !st.ModTime().Equal(last) {
				t.Errorf("the recording is of %v, want %v (%v)", st.ModTime(), last, err)
			}
			if n, err := RecoverRecordings(dir, 8000, node); n != 0 || err != nil {
				t.Errorf("%d more recordings completed, %v", n, err)
			}
		})
	}
}

// TestRecoverRecordingsBesideAnother: another service has the same directory and
// is at work on what was left, or somebody has made it impossible. Nothing is
// lost, and the next attempt has it.
func TestRecoverRecordingsBesideAnother(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "2026-12-26")
	raw := filepath.Join(sub, "150405-call.wav.callee.raw")
	if err := os.Mkdir(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{raw, filepath.Join(sub, "150405-call.wav.caller.raw")} {
		if err := os.WriteFile(p, []byte{1, 0, 1, 0}, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	f, _, err := openLeft(raw)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := RecoverRecordings(dir, 8000, ""); n != 0 || err != nil || len(filesIn(t, dir)) != 2 {
		t.Errorf("%d recordings completed beside the other service (%v): %v", n, err, filesIn(t, dir))
	}
	f.Close()
	// A directory in the way of the WAV.
	if err := os.Mkdir(filepath.Join(sub, "150405-call.wav.tmp"), 0o750); err != nil {
		t.Fatal(err)
	}
	if n, err := RecoverRecordings(dir, 8000, ""); n != 0 || err == nil || !strings.HasPrefix(err.Error(), "1 recordings not completed") || len(filesIn(t, dir)) != 2 {
		t.Errorf("%d recordings completed, %v: %v", n, err, filesIn(t, dir))
	}
	if err := os.Remove(filepath.Join(sub, "150405-call.wav.tmp")); err != nil {
		t.Fatal(err)
	}
	if n, err := RecoverRecordings(dir, 8000, ""); n != 1 || err != nil || len(filesIn(t, dir)) != 1 {
		t.Errorf("%d recordings completed, %v: %v", n, err, filesIn(t, dir))
	}
}

// TestRecordingOnAShare: another host has the same directory, on a share that does
// not take locks from one host to another. It comes by while a call is ringing,
// and once more when somebody has spoken. The recording is the call's until its
// end. What a crash of its own has left, a service completes at once.
func TestRecordingOnAShare(t *testing.T) {
	dir := t.TempDir()
	unlocked := func(name string) *recorder { // as the other host sees it, or a crash leaves it
		t.Helper()
		rec, err := newRecorder(dir, name, 8000)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Flock(int(rec.f.Fd()), unix.LOCK_UN); err != nil {
			t.Fatal(err)
		}
		return rec
	}
	rec := unlocked("call")
	for i := range 2 {
		if n, err := RecoverRecordings(dir, 8000, "b"); n != 0 || err != nil {
			t.Errorf("%d recordings completed at the other host (%v)", n, err)
		}
		if got := filesIn(t, dir); len(got) != 1 || got[0] != filepath.Base(rec.file())+".part" {
			t.Fatalf("the other host leaves %v", got)
		}
		say(rec, 0, uint16(50*i), 50, 0x12)
		written(t, rec)
	}
	path, err := rec.finish()
	if err != nil || path != rec.file() {
		t.Fatalf("finished as %q, %v", path, err)
	}
	if _, sides := heard(t, path); !slices.Equal(runs(sides[0]), []run{{loud(t, 0x12), 100 * 160}}) {
		t.Errorf("recorded %v", runs(sides[0]))
	}
	left := unlocked("left")
	defer left.finish()
	say(left, 0, 0, 50, 0x12)
	written(t, left)
	if n, err := RecoverRecordings(dir, 8000, "a"); n != 1 || err != nil || !exists(left.file()) {
		t.Errorf("%d recordings completed at their own host, %v: %v", n, err, filesIn(t, dir))
	}
}

// TestExpireRecordings: the retention covers everything with recorded speech in
// it, made whole or not, and nothing else.
func TestExpireRecordings(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	put := func(day, name string, age time.Duration) string {
		p := filepath.Join(dir, day, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
		return p
	}
	const year, hour = 365 * 24 * time.Hour, time.Hour
	speech := []string{"1-c.wav", "2-c.wav.part", "3-c.wav.caller.raw", "3-c.wav.callee.raw", "4-c.wav.tmp"}
	for _, name := range speech {
		put("2025-12-26", name, year)
		put("2026-12-26", "new"+name, hour)
	}
	put("2025-12-27", "notes.txt", year)
	rec, err := newRecorder(dir, "going-on", 8000)
	if err != nil {
		t.Fatal(err)
	}
	defer rec.finish()
	if err := os.Chtimes(rec.file()+".part", now.Add(-year), now.Add(-year)); err != nil {
		t.Fatal(err)
	}
	if n := ExpireRecordings(dir, 0); n != 0 {
		t.Errorf("%d files removed without a retention", n)
	}
	if n := ExpireRecordings(dir, 30); n != len(speech) {
		t.Errorf("%d files removed, want %d", n, len(speech))
	}
	if exists(filepath.Join(dir, "2025-12-26")) {
		t.Error("the empty directory is still there")
	}
	if got := filesIn(t, dir); len(got) != len(speech)+2 || !slices.Contains(got, "notes.txt") || !slices.Contains(got, filepath.Base(rec.file())+".part") {
		t.Errorf("left: %v", got)
	}
}

// BenchmarkRecorder is what a recorded packet costs, with both parties talking.
func BenchmarkRecorder(b *testing.B) {
	rec, err := newRecorder(b.TempDir(), "call", 16000)
	if err != nil {
		b.Fatal(err)
	}
	pkts := [2][]byte{rtpPacket(1, 0, bytes.Repeat([]byte{0x12}, 160)), rtpPacket(2, 0, bytes.Repeat([]byte{0x91}, 160))}
	for i := 0; b.Loop(); i++ {
		p := pkts[i%2]
		binary.BigEndian.PutUint32(p[4:], uint32(i/2%100000)*160)
		for len(rec.queue) == cap(rec.queue) {
			runtime.Gosched()
		}
		rec.write(i%2, p, pcma)
	}
	_, _ = rec.finish()
}
