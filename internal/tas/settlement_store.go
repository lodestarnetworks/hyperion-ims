package tas

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// A private, node-local directory holds one immutable, empty marker per
// completion. The filename is the full record so a crash can't leave a
// partial body. Its checksum binds both fields and the exact helper argv.
// No caller, destination, SIP identifiers or helper arguments are stored.
func (j *settlement) marker() string {
	key := "v1." + j.id + "." + strconv.Itoa(j.seconds)
	sum := sha256.Sum256([]byte(key + "\x00" + strings.Join(j.command, "\x00")))
	return fmt.Sprintf("%s.%x.done", key, sum)
}

func syncDirectory(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (q *ratingQueue) publish(j *settlement) error {
	f, err := os.OpenFile(filepath.Join(q.dir, j.marker()), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return syncDirectory(q.dir)
}

func (q *ratingQueue) acknowledge(j *settlement) error {
	if err := os.Remove(filepath.Join(q.dir, j.marker())); err != nil {
		return err
	}
	return syncDirectory(q.dir)
}

var completionID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func (q *ratingQueue) recover() error {
	if q.state.Durable {
		if err := os.Mkdir(q.dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		if err := syncDirectory(filepath.Dir(q.dir)); err != nil {
			return err
		}
	}
	st, err := os.Lstat(q.dir)
	if errors.Is(err, os.ErrNotExist) && !q.state.Durable {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return errors.New("private completion directory required")
	}
	d, err := os.Open(q.dir)
	if err != nil {
		return err
	}
	defer d.Close()
	// Validate the complete set before attempting any deliveries, including
	// detection of conflicting durations for one reservation.
	jobs := map[string]*settlement{}
	for {
		entries, err := d.ReadDir(256)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !q.state.Durable || len(q.command) == 0 {
				return errors.New("pending completions require the original idempotent helper")
			}
			if len(jobs) >= cap(q.jobs) {
				return errors.New("completion backlog exceeds max_outstanding; restore capacity")
			}
			f := strings.Split(entry.Name(), ".")
			if len(f) != 5 || !completionID.MatchString(f[1]) {
				return errors.New("invalid completion marker")
			}
			sec, e := strconv.Atoi(f[2])
			j := &settlement{id: f[1], seconds: sec, command: q.command}
			if e != nil || sec < 0 || j.marker() != entry.Name() || jobs[j.id] != nil {
				return errors.New("invalid or duplicate completion, or rating helper changed")
			}
			info, e := entry.Info()
			if e != nil || !info.Mode().IsRegular() || info.Size() != 0 || info.Mode().Perm()&0077 != 0 {
				return errors.New("unsafe completion marker")
			}
			jobs[j.id] = j
		}
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.state.Pending = len(jobs)
	q.state.Recovered = uint64(len(jobs))
	for _, j := range jobs {
		q.jobs <- j
	}
	return nil
}
