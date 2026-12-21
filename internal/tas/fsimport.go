package tas

// Importing FreeSWITCH mod_voicemail mailboxes: the messages in its
// voicemail_msgs table (SQLite) with their recordings, the greetings and
// PINs in voicemail_prefs, and the vm-password of each directory user.
// Messages keep their caller, time and heard/new state. Running it again
// skips what is already imported.

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sqlite"
)

// FSImport says what to import.
type FSImport struct {
	// DB is mod_voicemail's SQLite database (db/voicemail_default.db).
	DB string `json:"db"`
	// Storage is the voicemail storage directory (storage/voicemail), for
	// recordings that moved since they were indexed.
	Storage string `json:"storage,omitempty"`
	// Directory holds the FreeSWITCH directory XML, for vm-password.
	Directory string `json:"directory,omitempty"`
	// Domain imports only that domain's mailboxes ("": all).
	Domain string `json:"domain,omitempty"`
	// Map renames FreeSWITCH users (extensions) to numbers.
	Map    map[string]string `json:"map,omitempty"`
	DryRun bool              `json:"dry_run,omitempty"`
}

// FSReport tells what an import did (or would do).
type FSReport struct {
	Mailboxes int      `json:"mailboxes"`
	Messages  int      `json:"messages"`
	Existing  int      `json:"existing"` // imported before
	Greetings int      `json:"greetings"`
	PINs      int      `json:"pins"`
	Skipped   int      `json:"skipped"`
	Problems  []string `json:"problems,omitempty"`
}

func (r *FSReport) problem(format string, args ...any) {
	r.Skipped++
	if len(r.Problems) < 50 {
		r.Problems = append(r.Problems, fmt.Sprintf(format, args...))
	}
}

// ImportFreeSWITCH copies FreeSWITCH mailboxes into boxes, and PINs into
// the services store. key turns a FreeSWITCH user into a subscriber key.
func ImportFreeSWITCH(boxes *Mailboxes, store *Store, defaults Services, key func(user string) string, o FSImport) (FSReport, error) {
	var rep FSReport
	db, err := sqlite.Open(o.DB)
	if err != nil {
		return rep, err
	}
	keyOf := func(user string) string {
		if n, ok := o.Map[user]; ok {
			user = n
		}
		return key(user)
	}
	wanted := func(domain string) bool { return o.Domain == "" || strings.EqualFold(domain, o.Domain) }
	touched := map[string]bool{}
	msgs, err := readTable(db, "voicemail_msgs")
	if err != nil {
		return rep, err
	}
	existing := map[string]map[string]bool{}
	for _, m := range msgs {
		user, domain := m.str("username"), m.str("domain")
		if !wanted(domain) || user == "" {
			continue
		}
		if strings.Contains(m.str("flags"), "delete") {
			continue // deleted in FreeSWITCH, not yet purged
		}
		k := keyOf(user)
		if k == "" {
			rep.problem("%s@%s: no subscriber for this user", user, domain)
			continue
		}
		id := fsMessageID(m.str("uuid"))
		if id == "" {
			rep.problem("%s@%s: a message without a uuid", user, domain)
			continue
		}
		if existing[k] == nil {
			existing[k] = map[string]bool{}
			for _, x := range boxes.List(k) {
				existing[k][x.ID] = true
			}
		}
		if existing[k][id] {
			rep.Existing++
			continue
		}
		path := locate(m.str("file_path"), o.Storage, domain, user)
		if path == "" {
			rep.problem("%s@%s message %s: recording %s not found", user, domain, m.str("uuid"), m.str("file_path"))
			continue
		}
		audio, err := mrf.LoadWAV(path)
		if err != nil {
			rep.problem("%s@%s message %s: %s: %v (convert MP3s to WAV first)", user, domain, m.str("uuid"), path, err)
			continue
		}
		from := strings.TrimSpace(m.str("cid_number"))
		withheld := from == "" || strings.EqualFold(from, "anonymous") || strings.EqualFold(from, "unknown")
		if withheld {
			from = ""
		}
		msg := Message{ID: id, From: from, Withheld: withheld, Received: time.Unix(m.int("created_epoch"), 0).UTC(),
			Seconds: audio.Duration().Seconds(), New: m.int("read_epoch") == 0, Reason: "imported"}
		existing[k][id] = true
		touched[k] = true
		rep.Messages++
		if o.DryRun {
			continue
		}
		if err := boxes.importMessage(k, msg, audio); err != nil {
			return rep, fmt.Errorf("%s: %w", k, err)
		}
	}
	// Greetings and PINs.
	pins := map[string]string{}
	if o.Directory != "" {
		if err := directoryPINs(o.Directory, o.Domain, pins); err != nil {
			return rep, err
		}
	}
	if prefs, err := readTable(db, "voicemail_prefs"); err == nil {
		for _, p := range prefs {
			user, domain := p.str("username"), p.str("domain")
			if !wanted(domain) || user == "" {
				continue
			}
			k := keyOf(user)
			if k == "" {
				continue
			}
			if g := p.str("greeting_path"); g != "" {
				if _, ok := boxes.Greeting(k); ok {
					// Keep a greeting recorded in Hyperion.
				} else if path := locate(g, o.Storage, domain, user); path == "" {
					rep.problem("%s@%s: greeting %s not found", user, domain, g)
				} else if a, err := mrf.LoadWAV(path); err != nil {
					rep.problem("%s@%s: greeting %s: %v", user, domain, path, err)
				} else {
					rep.Greetings++
					touched[k] = true
					if !o.DryRun {
						if err := boxes.SetGreeting(k, a); err != nil {
							return rep, err
						}
					}
				}
			}
			if pin := p.str("password"); pin != "" && pins[user] == "" {
				pins[user] = pin // the directory's vm-password wins (db-password-override false)
			}
		}
	}
	for user, pin := range pins {
		if !digitsOnly(pin) {
			rep.problem("%s: PIN is not digits; not imported", user)
			continue
		}
		k := keyOf(user)
		if k == "" {
			continue
		}
		svc, _ := store.Get(k, defaults)
		if svc.Voicemail.PIN == pin {
			continue
		}
		if svc.Voicemail.PIN != "" {
			rep.problem("%s: already has a Hyperion PIN; kept", user)
			continue
		}
		rep.PINs++
		if !o.DryRun {
			svc.Voicemail.PIN = pin
			if err := store.Set(k, svc); err != nil {
				return rep, err
			}
		}
	}
	rep.Mailboxes = len(touched)
	if !o.DryRun {
		for k := range touched {
			boxes.changed(k) // message waiting lights
		}
	}
	return rep, nil
}

// importMessage stores an imported message as it was (heard or not).
func (mb *Mailboxes) importMessage(key string, m Message, a mrf.Audio) error {
	mb.mu.Lock()
	defer mb.mu.Unlock()
	if err := os.MkdirAll(mb.path(key), 0o750); err != nil {
		return err
	}
	if err := a.SaveWAV(mb.path(key, m.ID+".wav")); err != nil {
		return err
	}
	return mb.saveLocked(key, append(mb.loadLocked(key), m))
}

// fsMessageID makes a message id from a FreeSWITCH uuid.
func fsMessageID(uuid string) string {
	var b strings.Builder
	b.WriteString("fs-")
	for _, r := range uuid {
		if r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 3 {
		return ""
	}
	s := b.String()
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

// locate finds a recording: where the index says, or under the storage
// directory at <domain>/<user>/<file>.
func locate(path, storage, domain, user string) string {
	if path == "" {
		return ""
	}
	if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() {
		return path
	}
	if storage == "" {
		return ""
	}
	base := filepath.Base(path)
	for _, p := range []string{filepath.Join(storage, domain, user, base), filepath.Join(storage, "default", domain, user, base)} {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

func digitsOnly(s string) bool {
	if s == "" || len(s) > 16 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// directoryPINs reads vm-password from the FreeSWITCH directory XML.
func directoryPINs(dir, domain string, pins map[string]string) error {
	type param struct {
		Name  string `xml:"name,attr"`
		Value string `xml:"value,attr"`
	}
	type user struct {
		ID     string  `xml:"id,attr"`
		Params []param `xml:"params>param"`
	}
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".xml") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		dec := xml.NewDecoder(strings.NewReader(string(b)))
		dec.Strict = false
		for {
			tok, err := dec.Token()
			if err != nil {
				break
			}
			se, ok := tok.(xml.StartElement)
			if !ok || se.Name.Local != "user" {
				continue
			}
			var u user
			if err := dec.DecodeElement(&u, &se); err != nil || u.ID == "" {
				continue
			}
			for _, pr := range u.Params {
				if pr.Name == "vm-password" && pr.Value != "" {
					pins[u.ID] = pr.Value
				}
			}
		}
		return nil
	})
}

// row is one table row by column name.
type row map[string]any

func (r row) str(name string) string {
	switch v := r[name].(type) {
	case string:
		return v
	case []byte:
		return string(v)
	case int64:
		return fmt.Sprint(v)
	}
	return ""
}

func (r row) int(name string) int64 {
	switch v := r[name].(type) {
	case int64:
		return v
	case float64:
		return int64(v)
	case string:
		var n int64
		fmt.Sscan(v, &n)
		return n
	}
	return 0
}

func readTable(db *sqlite.DB, name string) ([]row, error) {
	cols, rows, err := db.Rows(name)
	if err != nil {
		return nil, err
	}
	out := make([]row, 0, len(rows))
	for _, r := range rows {
		m := row{}
		for i, c := range cols {
			m[strings.ToLower(c)] = r[i]
		}
		out = append(out, m)
	}
	return out, nil
}

// ImportFreeSWITCH imports into this server's mailboxes and services.
func (t *TAS) ImportFreeSWITCH(o FSImport) (FSReport, error) {
	if o.DB == "" {
		return FSReport{}, errors.New("db: the path of FreeSWITCH's voicemail_default.db is needed")
	}
	return ImportFreeSWITCH(t.Boxes, t.Store, Defaults(t.Cfg()), t.Key, o)
}
