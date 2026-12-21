package calls

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUKCallNumbers(t *testing.T) {
	table := NewTable(10, "")
	for _, tc := range []struct{ in, want string }{
		{"447700900101", "+447700900101"},
		{"+447700900101", "+447700900101"},
		{"tel:442079460123", "tel:+442079460123"},
		{"sip:442079460123@ims.example", "sip:442079460123@ims.example"},
		{"999", "999"}, {"112", "112"}, {"1571", "1571"}, {"12025550123", "12025550123"},
	} {
		call := table.Start(&Call{Key: tc.in, CallID: tc.in, UE: tc.in, Caller: tc.in, Callee: tc.in})
		if call.Caller != tc.want || call.Callee != tc.want || call.UE != tc.in || call.CallID != tc.in || call.Key != tc.in {
			t.Errorf("call for %q = %+v", tc.in, call)
		}
		table.End(tc.in, 200, "OK", "caller")
		if recent := table.Recent(1, ""); len(recent) != 1 || recent[0].Caller != tc.want || recent[0].Callee != tc.want {
			t.Errorf("recent call for %q = %+v", tc.in, recent)
		}
	}
}

func TestUKLoadRecent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cdr-"+time.Now().UTC().Format("2006-01-02")+".jsonl")
	const record = `{"call_id":"old","caller":"447700900101","callee":"442079460123"}` + "\n"
	if err := os.WriteFile(path, []byte(record), 0600); err != nil {
		t.Fatal(err)
	}
	table := NewTable(5, dir)
	defer table.Close()
	table.LoadRecent()
	if recent := table.Recent(1, ""); len(recent) != 1 || recent[0].Caller != "+447700900101" || recent[0].Callee != "+442079460123" {
		t.Fatalf("loaded call = %+v", recent)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != record {
		t.Fatalf("stored record changed: %q, %v", b, err)
	}
}
