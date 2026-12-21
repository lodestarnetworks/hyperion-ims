// Package sqlite reads tables from SQLite database files (format 3), for
// importing data other software keeps there, such as FreeSWITCH's
// voicemail index. It only reads: it walks each table's B-tree from the
// schema, follows overflow pages, and decodes records. It needs no C
// library, so the binary stays static.
package sqlite

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"unicode/utf16"
)

// DB is a database file loaded into memory.
type DB struct {
	data     []byte
	pageSize int
	usable   int
	encoding uint32 // 1 UTF-8, 2 UTF-16le, 3 UTF-16be
	tables   map[string]table
}

type table struct {
	name     string
	root     int
	columns  []string
	real     []bool // columns with REAL affinity (whole numbers are stored as integers)
	rowidCol int    // the INTEGER PRIMARY KEY column (-1: none)
	noRowid  bool
}

// ErrFormat reports a file that is not a database this package can read.
var ErrFormat = errors.New("sqlite: not a readable SQLite 3 database")

// MaxSize is the largest file Open loads.
const MaxSize = 1 << 30

// Open loads a database file. A write-ahead log beside it ("-wal") holds
// changes not yet in the file: Open refuses those, as the data would be
// out of date (stop the program using it, or copy it with .backup).
func Open(path string) (*DB, error) {
	if st, err := os.Stat(path + "-wal"); err == nil && st.Size() > 0 {
		return nil, fmt.Errorf("sqlite: %s has a write-ahead log with changes not in the file yet; stop the program using it or copy the database with sqlite3 .backup", path)
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > MaxSize {
		return nil, fmt.Errorf("sqlite: %s is larger than %d bytes", path, MaxSize)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse reads a database from memory.
func Parse(b []byte) (*DB, error) {
	if len(b) < 100 || !bytes.HasPrefix(b, []byte("SQLite format 3\x00")) {
		return nil, ErrFormat
	}
	db := &DB{data: b, tables: map[string]table{}}
	db.pageSize = int(binary.BigEndian.Uint16(b[16:18]))
	if db.pageSize == 1 {
		db.pageSize = 65536
	}
	if db.pageSize < 512 || db.pageSize&(db.pageSize-1) != 0 {
		return nil, ErrFormat
	}
	db.usable = db.pageSize - int(b[20])
	db.encoding = binary.BigEndian.Uint32(b[56:60])
	if db.encoding == 0 {
		db.encoding = 1
	}
	if db.encoding > 3 || db.usable < 480 {
		return nil, ErrFormat
	}
	// The page count in the header is valid when the change counter
	// matches the version it was written with.
	if pages := binary.BigEndian.Uint32(b[28:32]); pages > 0 && binary.BigEndian.Uint32(b[24:28]) == binary.BigEndian.Uint32(b[92:96]) &&
		int64(pages)*int64(db.pageSize) > int64(len(b)) {
		return nil, errors.New("sqlite: the file is truncated")
	}
	// The schema table: type, name, tbl_name, rootpage, sql.
	err := db.walk(1, func(rowid int64, rec []any) error {
		if len(rec) < 5 {
			return nil
		}
		typ, _ := rec[0].(string)
		name, _ := rec[1].(string)
		root, _ := rec[3].(int64)
		sql, _ := rec[4].(string)
		if typ != "table" || root <= 0 {
			return nil
		}
		t := parseCreate(sql)
		t.name, t.root = name, int(root)
		db.tables[strings.ToLower(name)] = t
		return nil
	})
	if err != nil {
		return nil, err
	}
	return db, nil
}

// Tables lists the tables.
func (db *DB) Tables() []string {
	out := make([]string, 0, len(db.tables))
	for _, t := range db.tables {
		out = append(out, t.name)
	}
	return out
}

// Rows reads every row of a table. Values are nil, int64, float64, string
// or []byte.
func (db *DB) Rows(name string) (columns []string, rows [][]any, err error) {
	t, ok := db.tables[strings.ToLower(name)]
	if !ok {
		return nil, nil, fmt.Errorf("sqlite: no table %q", name)
	}
	if t.noRowid {
		return nil, nil, fmt.Errorf("sqlite: %s is a WITHOUT ROWID table, which this reader does not handle", name)
	}
	err = db.walk(t.root, func(rowid int64, rec []any) error {
		row := make([]any, len(t.columns))
		copy(row, rec) // columns added later (ALTER TABLE) read as NULL
		if t.rowidCol >= 0 && t.rowidCol < len(row) && row[t.rowidCol] == nil {
			row[t.rowidCol] = rowid
		}
		for i, isReal := range t.real {
			if n, ok := row[i].(int64); ok && isReal {
				row[i] = float64(n)
			}
		}
		rows = append(rows, row)
		return nil
	})
	return t.columns, rows, err
}

// ---------------------------------------------------------------- B-trees

func (db *DB) page(n int) ([]byte, int, error) {
	off := (n - 1) * db.pageSize
	if n < 1 || off+db.pageSize > len(db.data) {
		return nil, 0, fmt.Errorf("sqlite: page %d out of range", n)
	}
	hdr := 0
	if n == 1 {
		hdr = 100 // the file header
	}
	return db.data[off : off+db.pageSize], hdr, nil
}

// walk visits the rows of a table B-tree in rowid order.
func (db *DB) walk(root int, visit func(rowid int64, rec []any) error) error {
	seen := map[int]bool{}
	var rec func(n, depth int) error
	rec = func(n, depth int) error {
		if depth > 64 || seen[n] {
			return errors.New("sqlite: corrupt B-tree (loop)")
		}
		seen[n] = true
		p, h, err := db.page(n)
		if err != nil {
			return err
		}
		if h+8 > len(p) {
			return ErrFormat
		}
		kind := p[h]
		cells := int(binary.BigEndian.Uint16(p[h+3:]))
		switch kind {
		case 0x05: // interior table page
			ptrs := h + 12
			if ptrs+2*cells > len(p) {
				return ErrFormat
			}
			for i := 0; i < cells; i++ {
				off := int(binary.BigEndian.Uint16(p[ptrs+2*i:]))
				if off+4 > len(p) {
					return ErrFormat
				}
				if err := rec(int(binary.BigEndian.Uint32(p[off:])), depth+1); err != nil {
					return err
				}
			}
			return rec(int(binary.BigEndian.Uint32(p[h+8:])), depth+1)
		case 0x0D: // leaf table page
			ptrs := h + 8
			if ptrs+2*cells > len(p) {
				return ErrFormat
			}
			for i := 0; i < cells; i++ {
				off := int(binary.BigEndian.Uint16(p[ptrs+2*i:]))
				rowid, payload, err := db.leafCell(p, off)
				if err != nil {
					return err
				}
				values, err := db.record(payload)
				if err != nil {
					return err
				}
				if err := visit(rowid, values); err != nil {
					return err
				}
			}
			return nil
		}
		return fmt.Errorf("sqlite: page %d is not a table page (type %d)", n, kind)
	}
	return rec(root, 0)
}

// leafCell returns a table leaf cell's rowid and whole payload, following
// overflow pages.
func (db *DB) leafCell(p []byte, off int) (int64, []byte, error) {
	if off >= len(p) {
		return 0, nil, ErrFormat
	}
	size, n := varint(p[off:])
	if n == 0 {
		return 0, nil, ErrFormat
	}
	off += n
	rowid, n := varint(p[off:])
	if n == 0 {
		return 0, nil, ErrFormat
	}
	off += n
	total := int(size)
	if size > MaxSize {
		return 0, nil, ErrFormat
	}
	u := db.usable
	x := u - 35
	local := total
	if total > x {
		m := (u-12)*32/255 - 23
		k := m + (total-m)%(u-4)
		if k <= x {
			local = k
		} else {
			local = m
		}
	}
	if off+local > len(p) {
		return 0, nil, ErrFormat
	}
	payload := make([]byte, 0, total)
	payload = append(payload, p[off:off+local]...)
	if local == total {
		return int64(rowid), payload, nil
	}
	if off+local+4 > len(p) {
		return 0, nil, ErrFormat
	}
	next := int(binary.BigEndian.Uint32(p[off+local:]))
	for hops := 0; len(payload) < total; hops++ {
		if next == 0 || hops > len(db.data)/db.pageSize {
			return 0, nil, errors.New("sqlite: overflow chain ends early")
		}
		op, _, err := db.page(next)
		if err != nil {
			return 0, nil, err
		}
		want := min(total-len(payload), u-4)
		payload = append(payload, op[4:4+want]...)
		next = int(binary.BigEndian.Uint32(op))
	}
	return int64(rowid), payload, nil
}

// varint reads a SQLite variable-length integer (1 to 9 bytes); n is 0 when
// the bytes run out.
func varint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < 9; i++ {
		if i >= len(b) {
			return 0, 0
		}
		if i == 8 {
			return v<<8 | uint64(b[i]), 9
		}
		v = v<<7 | uint64(b[i]&0x7F)
		if b[i]&0x80 == 0 {
			return v, i + 1
		}
	}
	return v, 9
}

// record decodes a record's values.
func (db *DB) record(b []byte) ([]any, error) {
	hsize, n := varint(b)
	if n == 0 || int(hsize) > len(b) || int(hsize) < n {
		return nil, ErrFormat
	}
	var types []uint64
	for pos := n; pos < int(hsize); {
		t, m := varint(b[pos:int(hsize)])
		if m == 0 {
			return nil, ErrFormat
		}
		types = append(types, t)
		pos += m
	}
	body := b[hsize:]
	out := make([]any, len(types))
	for i, t := range types {
		var size int
		switch {
		case t == 0, t == 8, t == 9:
			size = 0
		case t >= 1 && t <= 4:
			size = int(t)
		case t == 5:
			size = 6
		case t == 6, t == 7:
			size = 8
		case t >= 12:
			size = int((t - 12) / 2)
		default:
			return nil, ErrFormat
		}
		if size > len(body) {
			return nil, ErrFormat
		}
		v := body[:size]
		body = body[size:]
		switch {
		case t == 0:
			out[i] = nil
		case t == 8:
			out[i] = int64(0)
		case t == 9:
			out[i] = int64(1)
		case t <= 6:
			var x int64
			for _, c := range v {
				x = x<<8 | int64(c)
			}
			shift := 64 - 8*uint(size) // sign-extend
			out[i] = x << shift >> shift
		case t == 7:
			out[i] = math.Float64frombits(binary.BigEndian.Uint64(v))
		case t%2 == 0:
			out[i] = append([]byte(nil), v...)
		default:
			out[i] = db.text(v)
		}
	}
	return out, nil
}

func (db *DB) text(v []byte) string {
	if db.encoding == 1 {
		return string(v)
	}
	u := make([]uint16, len(v)/2)
	for i := range u {
		if db.encoding == 2 {
			u[i] = binary.LittleEndian.Uint16(v[2*i:])
		} else {
			u[i] = binary.BigEndian.Uint16(v[2*i:])
		}
	}
	return string(utf16.Decode(u))
}

// ---------------------------------------------------------------- schema

// parseCreate reads the column names of a CREATE TABLE statement.
func parseCreate(sql string) table {
	t := table{rowidCol: -1}
	open := strings.IndexByte(sql, '(')
	end := strings.LastIndexByte(sql, ')')
	if open < 0 || end <= open {
		return t
	}
	if strings.Contains(strings.ToUpper(sql[end:]), "WITHOUT ROWID") {
		t.noRowid = true
	}
	var parts []string
	depth, start := 0, open+1
	quote := byte(0)
	for i := open + 1; i < end; i++ {
		c := sql[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == '[':
			quote = ']'
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == ',' && depth == 0:
			parts = append(parts, sql[start:i])
			start = i + 1
		}
	}
	parts = append(parts, sql[start:end])
	for _, p := range parts {
		p = strings.TrimSpace(p)
		f := strings.Fields(p)
		if len(f) == 0 {
			continue
		}
		switch strings.ToUpper(f[0]) {
		case "CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN":
			continue
		}
		name, rest := identifier(p)
		up := strings.ToUpper(strings.TrimSpace(rest))
		if strings.HasPrefix(up, "INTEGER") && strings.Contains(up, "PRIMARY KEY") && !strings.Contains(up, "DESC") {
			t.rowidCol = len(t.columns)
		}
		t.columns = append(t.columns, name)
		// Affinity (SQLite §3.1): INT wins, then text, blob, then REAL.
		decl := up
		if i := strings.IndexAny(decl, " ("); i >= 0 {
			decl = decl[:i]
		}
		isReal := !strings.Contains(decl, "INT") && !strings.Contains(decl, "CHAR") && !strings.Contains(decl, "CLOB") &&
			!strings.Contains(decl, "TEXT") && !strings.Contains(decl, "BLOB") &&
			(strings.Contains(decl, "REAL") || strings.Contains(decl, "FLOA") || strings.Contains(decl, "DOUB"))
		t.real = append(t.real, isReal)
	}
	return t
}

// identifier reads the identifier at the start of s ("quoted ""name""",
// [bracketed], `ticked` or bare) and returns it and the rest.
func identifier(s string) (string, string) {
	if s == "" {
		return "", ""
	}
	closeBy := map[byte]byte{'"': '"', '`': '`', '[': ']', '\'': '\''}
	if c, ok := closeBy[s[0]]; ok {
		var b strings.Builder
		for i := 1; i < len(s); i++ {
			if s[i] == c {
				if c != ']' && i+1 < len(s) && s[i+1] == c { // doubled quote
					b.WriteByte(c)
					i++
					continue
				}
				return b.String(), s[i+1:]
			}
			b.WriteByte(s[i])
		}
		return b.String(), ""
	}
	end := strings.IndexAny(s, " \t\r\n")
	if end < 0 {
		return s, ""
	}
	return s[:end], s[end:]
}
