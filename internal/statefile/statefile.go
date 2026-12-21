// Package statefile publishes a complete private registration snapshot.
package statefile

import (
	"io"
	"os"
	"path/filepath"
)

// Replace expects a stable local state directory. Callers serialize snapshot
// capture and publication for each store. A directory sync error is reported
// even after rename, since the new directory entry may still be volatile.
func Replace(path string, data []byte) error {
	return Publish(path, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// Publish streams a new snapshot to private storage, syncing and
// atomically replacing the old one only after a complete encoding.
func Publish(path string, write func(io.Writer) error) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".pending-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	published := false
	defer func() {
		if !published {
			_ = os.Remove(tmp)
		}
	}()
	err = write(f)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	published = true
	return d.Sync()
}
