package pcscf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestPeriodicSaveAndStop(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snap.json")
	// A left-over temporary from an interrupted earlier write is independent.
	if err := os.WriteFile(path+".tmp", []byte("prior"), 0600); err != nil {
		t.Fatal(err)
	}
	s := &PCSCF{ues: newTable()}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.SaveFile(path); err != nil {
				t.Error(err)
				return
			}
			b, err := os.ReadFile(path)
			if err != nil || !json.Valid(b) {
				t.Error("partial or missing JSON")
			}
		}()
	}
	wg.Wait()
	if b, err := os.ReadFile(path + ".tmp"); err != nil || string(b) != "prior" {
		t.Fatal("previous temporary was reused")
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("snapshot mode")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 2 {
		t.Fatal("orphaned pending file")
	}
}
