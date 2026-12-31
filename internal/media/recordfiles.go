package media

// The files of recordings, in a directory for each day:
//
//	150405-<Call-ID>.wav       a recording, by the time it began (UTC)
//	150405-<Call-ID>-2.wav     another one of the same second and Call-ID
//	150405-<Call-ID>.wav.part  one that goes on, or whose recorder has died
//
// Earlier versions kept what each party said in a file of its own until the
// call ended (rawSuffixes), and made the WAV under a name ending in .tmp.
//
// Several services may use one directory, on a network share for example. A
// recorder holds a lock on its file, so that no other service, and no later
// part of this one, takes the file for one that was left. Not every share takes
// the locks of one host to the others. So the header says whose file it is, and a
// service leaves what is not its own alone for as long as a call can last. The
// name does not say it: with a name of its own for each service, nothing would
// keep two of them from giving their recordings of one call the same name.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// partSuffix marks a recording that has not come to its end.
const partSuffix = ".part"

// rawSuffixes are the files of an earlier version's recorder: 16-bit samples
// of the caller, and of the callee.
var rawSuffixes = [2]string{".caller.raw", ".callee.raw"}

const rawTemp = ".tmp"

// recordingSuffixes are all that a file with recorded speech can end in.
var recordingSuffixes = []string{".wav", ".wav" + partSuffix, ".wav" + rawSuffixes[0], ".wav" + rawSuffixes[1], ".wav" + rawTemp}

// longestCall is how long a call can last: legs that never ended are removed
// after that time (calls.Table.Sweep). Where nothing else tells whether a
// recorder is still at work on a file, one that has not been written to for so
// long is taken for left.
const longestCall = 12 * time.Hour

// openRecording makes the file of a new recording, under a name that no other
// recorder has, here or in another service, and locks it for as long as it is
// open. path is the name it gets when the recording ends.
func openRecording(dir string, start time.Time, name string) (f *os.File, path string, err error) {
	for n := 1; ; n++ {
		path = recordingPath(dir, start, name, n)
		f, err = claimRecording(path)
		// Another one has the name, or the day has just ended and its directory,
		// still empty, been removed (ExpireRecordings).
		if err == nil || n == 100 || !errors.Is(err, fs.ErrExist) && !errors.Is(err, fs.ErrNotExist) {
			return f, path, err
		}
	}
}

// recordingPath is the n-th name for a recording.
func recordingPath(dir string, start time.Time, name string, n int) string {
	start = start.UTC()
	if name = start.Format("150405") + "-" + name; n > 1 {
		name += "-" + strconv.Itoa(n)
	}
	return filepath.Join(dir, start.Format("2006-01-02"), name+".wav")
}

func claimRecording(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path+partSuffix, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o640)
	if err != nil {
		return nil, err
	}
	// A service that looks for what was left may have come across the file before
	// it was locked, and have it locked for a moment.
	mine, err := lockRecording(f)
	for until := time.Now().Add(time.Second); !mine && err == nil && time.Now().Before(until); mine, err = lockRecording(f) {
		time.Sleep(time.Millisecond)
	}
	switch {
	case !mine && err == nil || !isAt(f, f.Name()):
		// It has removed the file, as nothing was in it.
	case exists(path) || exists(path+rawSuffixes[0]):
		// Another recording had the name and has ended, or is of a service of an
		// earlier version. As long as this file has it, no other can end under it.
		_ = os.Remove(f.Name())
	default:
		return f, nil // locked, or on a file system that has no locks: recorded all the same
	}
	f.Close()
	return nil, fs.ErrExist
}

// lockRecording locks a file for as long as it is open. It reports false when
// somebody else has it locked, and an error when the file system has no locks.
func lockRecording(f *os.File) (bool, error) {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}

// partHeader is the header of a recording that goes on. Its lengths are not known
// yet, and in their place it says whose it is.
func partHeader(rate int, node string) []byte {
	hdr, owner := wavHeader(rate, 0), ownerOf(node)
	copy(hdr[4:], owner[:4])
	copy(hdr[40:], owner[4:])
	return hdr
}

// isOf reports whether a header is one that partHeader has made for a node.
func isOf(hdr []byte, node string) bool {
	return string(hdr[4:8])+string(hdr[40:44]) == string(ownerOf(node))
}

func ownerOf(node string) []byte {
	h := fnv.New64a()
	_, _ = io.WriteString(h, node)
	return h.Sum(nil)
}

func exists(name string) bool {
	_, err := os.Lstat(name)
	return err == nil
}

// isAt reports whether an open file still has this name.
func isAt(f *os.File, name string) bool {
	a, err := f.Stat()
	if err != nil {
		return false
	}
	b, err := os.Stat(name)
	return err == nil && os.SameFile(a, b)
}

// completeRecording gives a recording that has ended its length and its name.
// It returns the name, or "" when nothing was heard: the file goes then.
func completeRecording(f *os.File, path string, rate int, frames int64) (string, error) {
	part := path + partSuffix
	if frames <= 0 {
		return "", os.Remove(part)
	}
	if err := f.Truncate(wavHeaderLen + 4*frames); err != nil {
		return "", err
	}
	if _, err := f.WriteAt(wavHeader(rate, frames), 0); err != nil {
		return "", err
	}
	// Where locks do not reach from one host to another, another service may
	// have given it its name before. It is the same file all the same.
	if err := os.Rename(part, path); err != nil && !isAt(f, path) {
		return "", err
	}
	return path, nil
}

// errInUse is returned for a file that somebody is at work on.
var errInUse = errors.New("media: the recording is in use")

// openLeft opens and locks a file that a recorder has left.
func openLeft(name string) (*os.File, fs.FileInfo, error) {
	f, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	mine, lockErr := lockRecording(f)
	st, err := f.Stat()
	switch {
	case err != nil:
	case !mine && lockErr == nil,
		lockErr != nil && time.Since(st.ModTime()) < longestCall: // no locks here: only time can tell
		err = errInUse
	case !isAt(f, name):
		err = fs.ErrNotExist // somebody has completed or removed it a moment ago
	default:
		return f, st, nil
	}
	f.Close()
	return nil, nil, err
}

// RecoverRecordings completes the recordings that have been left in dir: their
// process has died, or the disk did not answer when they ended. What a recorder
// is still at work on is left alone, whoever's it is. rate is for files that do
// not say theirs. Where other services may use dir as well, node is the name of
// this one (else it is empty). The files that are not its own then wait for
// longestCall, and so do those of an earlier version, which does not lock them. It
// returns how many recordings are ready to play now, and the first of the errors
// that kept others from it. Those are tried again the next time, or go with the
// retention (ExpireRecordings).
func RecoverRecordings(dir string, rate int, node string) (ready int, err error) {
	rate = recordingRate(rate)
	failed := 0
	var first error
	days, _ := os.ReadDir(dir)
	for _, d := range days {
		if !d.IsDir() {
			continue
		}
		files, _ := os.ReadDir(filepath.Join(dir, d.Name()))
		for _, f := range files {
			ok, err := recoverRecording(filepath.Join(dir, d.Name(), f.Name()), rate, node)
			switch {
			case ok:
				ready++
			case err != nil && !errors.Is(err, errInUse) && !errors.Is(err, fs.ErrNotExist):
				if failed++; first == nil {
					first = err
				}
			}
		}
	}
	if failed > 0 {
		return ready, fmt.Errorf("%d recordings not completed: %w", failed, first)
	}
	return ready, nil
}

func recoverRecording(name string, rate int, node string) (bool, error) {
	if path, ok := strings.CutSuffix(name, partSuffix); ok && strings.HasSuffix(path, ".wav") {
		return recoverPart(path, rate, node)
	}
	for i, suffix := range rawSuffixes {
		path, ok := strings.CutSuffix(name, suffix)
		if !ok || !strings.HasSuffix(path, ".wav") || i == 1 && exists(path+rawSuffixes[0]) {
			continue // not one of them, or dealt with beside the caller's
		}
		return recoverRaw(path, rate, node != "")
	}
	return false, nil
}

func recoverPart(path string, rate int, node string) (bool, error) {
	f, st, err := openLeft(path + partSuffix)
	if err != nil {
		return false, err
	}
	defer f.Close()
	hdr := make([]byte, wavHeaderLen)
	_, _ = f.ReadAt(hdr, 0) // what is not there says nothing
	if node != "" && !isOf(hdr, node) && time.Since(st.ModTime()) < longestCall {
		return false, errInUse // for all that is known here
	}
	if r := int(binary.LittleEndian.Uint32(hdr[24:])); slices.Contains(recordingRates, r) {
		rate = r
	}
	done, err := completeRecording(f, path, rate, (st.Size()-wavHeaderLen)/4)
	if err != nil || done == "" {
		return false, err
	}
	_ = os.Chtimes(done, st.ModTime(), st.ModTime()) // the retention counts from the call
	return true, nil
}

// recoverRaw makes a recording of the two files of an earlier version's
// recorder. When one of them is missing, that party is silent.
func recoverRaw(path string, rate int, shared bool) (bool, error) {
	var sides [2]*os.File
	var frames int64
	var last time.Time
	for i, suffix := range rawSuffixes {
		f, st, err := openLeft(path + suffix)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		defer f.Close()
		sides[i], frames = f, max(frames, st.Size()/2)
		if st.ModTime().After(last) {
			last = st.ModTime()
		}
	}
	if shared && time.Since(last) < longestCall {
		return false, errInUse // for all that is known here
	}
	// The recorder may have died between making the WAV and removing these.
	if st, err := os.Stat(path); err == nil && st.Size() >= wavHeaderLen+4*frames {
		frames = 0
	}
	if frames > 0 {
		to := path
		for n := 2; exists(to); n++ {
			to = strings.TrimSuffix(path, ".wav") + "-" + strconv.Itoa(n) + ".wav"
		}
		if err := joinSides(sides, to, rawRate(path, frames, last, rate), frames, last); err != nil {
			return false, err
		}
	}
	for _, suffix := range []string{rawSuffixes[0], rawSuffixes[1], rawTemp} {
		if err := os.Remove(path + suffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	}
	return frames > 0, nil
}

// rawRate is the sample rate of a file that does not say it: the one that goes
// with the time from its name to its last packet, for the configuration may
// have changed since. It is the configured one when that says nothing.
func rawRate(path string, frames int64, last time.Time, rate int) int {
	name := filepath.Base(path)
	start, err := time.Parse("2006-01-02 150405", filepath.Base(filepath.Dir(path))+" "+name[:min(6, len(name))])
	took := last.Sub(start).Seconds()
	if err != nil || took < 10 {
		return rate
	}
	for _, r := range recordingRates {
		if x := float64(frames) / took / float64(r); x > 0.8 && x < 1.25 {
			return r
		}
	}
	return rate
}

// joinSides makes a WAV of two files with the samples of one party each.
func joinSides(sides [2]*os.File, path string, rate int, frames int64, last time.Time) (err error) {
	tmp := path + rawTemp
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer func() {
		out.Close()
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	// Call records and other services' files are on the disk as well.
	var disk unix.Statfs_t
	if unix.Fstatfs(int(out.Fd()), &disk) == nil && int64(disk.Bavail)*int64(disk.Bsize)/2 < wavHeaderLen+4*frames {
		return errors.New("not enough room on the disk")
	}
	if _, err := out.Write(wavHeader(rate, frames)); err != nil {
		return err
	}
	const chunk = 32 << 10 // frames per pass
	var in [2][]byte
	in[0], in[1] = make([]byte, 2*chunk), make([]byte, 2*chunk)
	both := make([]byte, 4*chunk)
	for pos := int64(0); pos < frames; pos += chunk {
		n := min(chunk, frames-pos)
		for i, f := range sides {
			if err := readAt(f, in[i][:2*n], 2*pos); err != nil {
				return err
			}
		}
		for i := range n {
			copy(both[4*i:], in[0][2*i:2*i+2])
			copy(both[4*i+2:], in[1][2*i:2*i+2])
		}
		if _, err := out.Write(both[:4*n]); err != nil {
			return err
		}
		// There may be gigabytes of it, and calls are being recorded meanwhile.
		time.Sleep(5 * time.Millisecond)
	}
	// On the disk before the files that it is made of go.
	if err := out.Sync(); err != nil {
		return err
	}
	_ = os.Chtimes(tmp, last, last)
	return os.Rename(tmp, path)
}

// readAt fills b from f at off. Past the end, and without a file, is silence.
func readAt(f *os.File, b []byte, off int64) error {
	n := 0
	if f != nil {
		var err error
		if n, err = f.ReadAt(b, off); err != nil && !errors.Is(err, io.EOF) {
			return err
		}
	}
	clear(b[n:])
	return nil
}

func safeName(s string) string {
	out := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.':
			return r
		}
		return '_'
	}, s)
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

// ExpireRecordings removes recordings older than days, whole or not, and empty
// day directories; it returns how many files went.
func ExpireRecordings(dir string, days int) int {
	if dir == "" || days <= 0 {
		return 0
	}
	now := time.Now()
	cut, today := now.AddDate(0, 0, -days), now.UTC().Format("2006-01-02")
	n := 0
	entries, _ := os.ReadDir(dir)
	for _, d := range entries {
		if !d.IsDir() {
			continue
		}
		sub := filepath.Join(dir, d.Name())
		files, _ := os.ReadDir(sub)
		left := 0
		for _, f := range files {
			info, err := f.Info()
			if err == nil && info.ModTime().Before(cut) && removeRecording(filepath.Join(sub, f.Name())) {
				n++
				continue
			}
			left++
		}
		if left == 0 && d.Name() != today { // a recorder may be about to use that one
			_ = os.Remove(sub)
		}
	}
	return n
}

// removeRecording removes a file with recorded speech, unless a recorder is at
// work on it: a clock that is put right can make a new file look old.
func removeRecording(name string) bool {
	if !slices.ContainsFunc(recordingSuffixes, func(s string) bool { return strings.HasSuffix(name, s) }) {
		return false
	}
	if strings.HasSuffix(name, partSuffix) {
		f, _, err := openLeft(name)
		if errors.Is(err, errInUse) {
			return false
		}
		if err == nil {
			defer f.Close()
		}
	}
	return os.Remove(name) == nil
}

// RecordingPath resolves a recording's name (as call records give it) under
// dir, refusing anything outside it.
func RecordingPath(dir, name string) (string, error) {
	clean := filepath.Clean("/" + name)
	p := filepath.Join(dir, clean)
	if dir == "" || !strings.HasPrefix(p, filepath.Clean(dir)+string(os.PathSeparator)) || !strings.HasSuffix(p, ".wav") {
		return "", fmt.Errorf("media: no such recording")
	}
	return p, nil
}
