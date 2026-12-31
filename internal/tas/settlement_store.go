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

// An open intent identifies one authorisation whose outcome or final
// duration may be unknown. It cannot be sent to a completion worker.
func (q *ratingQueue) openMarker(id string) string {
	key := "v1." + id + ".grant"
	sum := sha256.Sum256([]byte(key + "\x00" + strings.Join(q.command, "\x00")))
	return fmt.Sprintf("%s.%x.open", key, sum)
}

func (q *ratingQueue) publish(j *settlement) error {
	if q.state.TrackGrants {
		// One writer owns the private spool. Rename within this directory
		// so a crash leaves the old intent or the known final duration.
		from, to := filepath.Join(q.dir, q.openMarker(j.id)), filepath.Join(q.dir, j.marker())
		if _, err := os.Lstat(to); !errors.Is(err, os.ErrNotExist) {
			return errors.New("completion target already present or inaccessible")
		}
		if err := os.Rename(from, to); err != nil {
			return err
		}
		return syncDirectory(q.dir)
	}
	return q.writeMarker(j.marker())
}

func (q *ratingQueue) writeMarker(name string) error {
	f, err := os.OpenFile(filepath.Join(q.dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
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
	return q.removeMarker(j.marker())
}

func (q *ratingQueue) removeMarker(name string) error {
	if err := os.Remove(filepath.Join(q.dir, name)); err != nil {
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
	// nil is a retained intent. Count it against the same bounded budget.
	jobs := map[string]*settlement{}
	unresolved := 0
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
			if _, seen := jobs[f[1]]; seen {
				return errors.New("conflicting reservation records")
			}
			info, e := entry.Info()
			if e != nil || !info.Mode().IsRegular() || info.Size() != 0 || info.Mode().Perm()&0077 != 0 {
				return errors.New("unsafe completion marker")
			}
			if f[2] == "grant" {
				if !q.state.TrackGrants || entry.Name() != q.openMarker(f[1]) {
					return errors.New("open grants require tracking with the original rating helper")
				}
				unresolved++
				jobs[f[1]] = nil
				continue
			}
			sec, e := strconv.Atoi(f[2])
			j := &settlement{id: f[1], seconds: sec, command: q.command}
			if e != nil || sec < 0 || j.marker() != entry.Name() {
				return errors.New("invalid completion or changed rating helper")
			}
			jobs[j.id] = j
		}
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.state.Unresolved = unresolved
	q.state.Pending = len(jobs) - unresolved
	q.state.Recovered = uint64(q.state.Pending)
	for _, j := range jobs {
		if j != nil {
			q.jobs <- j
		}
	}
	return nil
}
