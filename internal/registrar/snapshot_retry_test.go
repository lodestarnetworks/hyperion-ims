package registrar

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSnapshotRetryAfterFailure(t *testing.T) {
	s := New()
	path := filepath.Join(t.TempDir(), "registrations.json")
	const id = "sip:retry@ims.invalid"
	save := func(seq uint32) {
		s.Save(Registration{IMPU: id, IMPI: "retry@ims.invalid", Contacts: []*Contact{{
			URI: "sip:retry@ue.invalid", CallID: "retry", CSeq: seq, Expires: time.Now().Add(time.Hour),
		}}})
	}
	save(1)
	if err := s.SaveFile(path, false); err != nil {
		t.Fatal(err)
	}
	save(2)
	// Block atomic replacement with a directory, even when running as root.
	if err := os.Rename(path, path+".last"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveFile(path, false); err == nil {
		t.Fatal("expected snapshot replacement to fail")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".last", path); err != nil {
		t.Fatal(err)
	}
	// The next periodic save must retry without another REGISTER.
	if err := s.SaveFile(path, false); err != nil {
		t.Fatal(err)
	}
	restored := New()
	if n, err := restored.LoadFile(path); err != nil || n != 1 {
		t.Fatalf("restored %d records: %v", n, err)
	}
	r, ok := restored.Get(id)
	if !ok || len(r.Contacts) != 1 || r.Contacts[0].CSeq != 2 {
		t.Fatal("periodic retry did not persist the pending refresh")
	}
}
