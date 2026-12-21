package accounts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/statefile"
)

func TestChunkedBindingsCompatibility(t *testing.T) {
	var rows []*Binding
	for i := 0; i < 3073; i++ {
		rows = append(rows, &Binding{User: fmt.Sprintf("user%d", i), Contact: "sip:desk@example.invalid;transport=udp", CSeq: uint32(i + 1), Expires: time.Now().Add(time.Hour)})
	}
	for _, n := range []int{0, 1, 1023, 1024, 1025, 2048, len(rows)} {
		old, err := json.Marshal(rows[:n])
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := writeBindingArray(&b, rows[:n]); err != nil || !bytes.Equal(b.Bytes(), old) {
			t.Fatalf("n=%d err=%v", n, err)
		}
	}
	a := loadBindings(t, nil)
	before, err := os.ReadFile(a.snapPath)
	if err != nil {
		t.Fatal(err)
	}
	rows[2048].Expires = time.Date(11111, time.January, 1, 0, 0, 0, 0, time.UTC)
	if err := statefile.Publish(a.snapPath, func(w io.Writer) error { return writeBindingArray(w, rows) }); err == nil {
		t.Fatal("incomplete snapshot published")
	}
	after, err := os.ReadFile(a.snapPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("last known good cache changed")
	}
}

func TestSnapshotMonitorInterleavings(t *testing.T) {
	a := loadBindings(t, nil)
	a.changed()
	before := a.SnapshotStatus()
	if before.DirtySince.IsZero() || a.snapshotDelay() != 500*time.Millisecond {
		t.Fatal("missing pending snapshot")
	}
	begin := a.checkpoint.start()
	a.changed()
	a.checkpoint.end(begin, 123, nil)
	after := a.SnapshotStatus()
	if after.DirtySince.Before(begin) || after.Publications != 1 || after.Bytes != 123 || after.LastSuccess.IsZero() {
		t.Fatal("lost change during snapshot")
	}
	a.checkpoint.end(a.checkpoint.start(), 999, io.ErrShortWrite)
	retry := a.SnapshotStatus()
	if retry.Failures != 1 || retry.DirtySince != after.DirtySince || retry.Bytes != 123 || retry.LastSuccess != after.LastSuccess {
		t.Fatal("failed attempt cleared pending state")
	}
	a.save()
	v := a.SnapshotStatus()
	if !v.DirtySince.IsZero() || v.Bytes != 125 || v.Publications != 2 || v.Failures != 1 {
		t.Fatalf("bad retry %+v", v)
	}
}
