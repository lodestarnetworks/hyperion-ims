package statefile

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestPublishAndCleanup(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "session")
	if err := os.Mkdir(dest, 0700); err != nil {
		t.Fatal(err)
	}
	if err := Replace(dest, []byte("invalid target")); err == nil {
		t.Fatal("ignored publication error")
	}
	if names, err := os.ReadDir(dir); err != nil || len(names) != 1 || !names[0].IsDir() {
		t.Fatal("stale temporary or changed target")
	}
	if err := os.Remove(dest); err != nil {
		t.Fatal(err)
	}
	if err := Replace(dest, []byte("good")); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(dest); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("snapshot permission mismatch")
	}
	if data, err := os.ReadFile(dest); err != nil || string(data) != "good" {
		t.Fatal("snapshot content mismatch")
	}
}
func TestReadersSeeWholeSnapshots(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "state")
	const size = 32768
	if err := Replace(dest, make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for writer := 1; writer <= 3; writer++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if err := Replace(dest, bytes.Repeat([]byte{byte(writer*10 + j)}, size)); err != nil {
					t.Error(err)
					return
				}
				data, err := os.ReadFile(dest)
				if err != nil || len(data) != size || !bytes.Equal(data, bytes.Repeat(data[:1], size)) {
					t.Error("torn snapshot")
					return
				}
			}
		}()
	}
	wg.Wait()
}
