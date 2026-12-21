package sqlite

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
)

// The databases in testdata were written by SQLite itself (make.py), with
// the rows it reads back as JSON.
func TestReadsWhatSQLiteWrote(t *testing.T) {
	for _, c := range []struct {
		file   string
		tables map[string]string // JSON key -> table name
	}{
		{"freeswitch.db", map[string]string{"voicemail_msgs": "voicemail_msgs", "voicemail_prefs": "voicemail_prefs"}},
		{"edge.db", map[string]string{"t": "t", `"odd ""name"""`: `odd "name"`}},
		{"utf16.db", map[string]string{"u": "u"}},
	} {
		t.Run(c.file, func(t *testing.T) {
			db, err := Open(filepath.Join("testdata", c.file))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join("testdata", c.file+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var want map[string]struct {
				Columns []string `json:"columns"`
				Rows    [][]any  `json:"rows"`
			}
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			if err := dec.Decode(&want); err != nil {
				t.Fatal(err)
			}
			for key, name := range c.tables {
				cols, rows, err := db.Rows(name)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				w := want[key]
				if !reflect.DeepEqual(cols, w.Columns) {
					t.Fatalf("%s columns %q, want %q", name, cols, w.Columns)
				}
				if len(rows) != len(w.Rows) {
					t.Fatalf("%s: %d rows, want %d", name, len(rows), len(w.Rows))
				}
				for i := range rows {
					for j := range rows[i] {
						if got, exp := norm(rows[i][j]), norm(w.Rows[i][j]); got != exp {
							t.Fatalf("%s row %d column %s: %s, want %s", name, i, cols[j], got, exp)
						}
					}
				}
			}
		})
	}
}

// norm writes a value the same way whether it came from the reader or the
// JSON.
func norm(v any) string {
	switch x := v.(type) {
	case nil:
		return "NULL"
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return "float:" + strconv.FormatFloat(x, 'g', -1, 64)
	case json.Number:
		return x.String()
	case string:
		return "'" + x + "'"
	case []byte:
		return "blob:" + base64.StdEncoding.EncodeToString(x)
	case map[string]any:
		if b, ok := x["blob"].(string); ok {
			return "blob:" + b
		}
		if f, ok := x["float"].(string); ok {
			v, _ := strconv.ParseFloat(f, 64)
			return "float:" + strconv.FormatFloat(v, 'g', -1, 64)
		}
	}
	return fmt.Sprintf("%T:%v", v, v)
}

func TestRealValuesKeepType(t *testing.T) {
	db, err := Open(filepath.Join("testdata", "edge.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, rows, _ := db.Rows("t")
	if f, ok := rows[1][2].(float64); !ok || f != 1.0/3.0 {
		t.Fatalf("REAL column: %#v", rows[1][2])
	}
	if id, ok := rows[len(rows)-3][0].(int64); !ok || id != 1000 {
		t.Fatalf("INTEGER PRIMARY KEY read from the rowid: %#v", rows[len(rows)-3][0])
	}
}

func TestRejectsOthers(t *testing.T) {
	if _, err := Parse([]byte("not a database at all, not even close, really not.......................................................")); err == nil {
		t.Fatal("parsed junk")
	}
	dir := t.TempDir()
	b, _ := os.ReadFile(filepath.Join("testdata", "edge.db"))
	p := filepath.Join(dir, "x.db")
	_ = os.WriteFile(p, b, 0o600)
	_ = os.WriteFile(p+"-wal", []byte("pending"), 0o600)
	if _, err := Open(p); err == nil {
		t.Fatal("opened a database with pending WAL changes")
	}
	// A truncated file fails cleanly.
	if db, err := Parse(b[:1536]); err == nil {
		if _, _, err := db.Rows("t"); err == nil {
			t.Fatal("read a truncated file")
		}
	}
}
