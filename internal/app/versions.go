package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/pcscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/scscf"
)

func runtimeNumCPU() int { return runtime.NumCPU() }

func reinstallSCSCF(s *scscf.SCSCF, n *d.Node) { s.ServeDiameter(n) }
func reinstallPCSCF(p *pcscf.PCSCF, n *d.Node) { p.ServeDiameter(n) }

// VersionInfo describes one saved configuration.
type VersionInfo struct {
	ID      int       `json:"id"`
	Time    time.Time `json:"time"`
	User    string    `json:"user"`
	Comment string    `json:"comment"`
	Hash    string    `json:"hash"`
	Size    int       `json:"size"`
}

// Versions keeps every applied configuration so changes can be reviewed
// and rolled back.
type Versions struct {
	dir      string
	mu       sync.Mutex
	index    []VersionInfo
	indexErr error
}

// NewVersions opens (or creates) the history directory.
func NewVersions(dir string) *Versions {
	v := &Versions{dir: dir}
	b, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err == nil {
		err = json.Unmarshal(b, &v.index)
	}
	if err != nil && !os.IsNotExist(err) {
		// An unreadable index must not turn the next reload into version 1.
		v.index = nil
		v.indexErr = fmt.Errorf("configuration history index: %w", err)
	}
	return v
}

// A redacted version is never a source of credentials. Bind each inline
// secret to its consumer so a restore cannot transfer it to another endpoint.
// Keep order significant and refuse ambiguous changes for manual review.
type versionSecret struct {
	owner [7]string
	value *string
}

func versionSecrets(c *config.Config) []versionSecret {
	var fields []versionSecret
	add := func(p *string, owner [7]string, file string) {
		if *p != "" || file != "" {
			fields = append(fields, versionSecret{owner, p})
		}
	}
	db, mail := &c.Accounts.Sync, &c.TAS.Fax.Email
	add(&db.Password, [7]string{"sync", db.DSN, db.PasswordFile}, db.PasswordFile)
	add(&mail.Password, [7]string{"fax", mail.SMTP, mail.Username, mail.PasswordFile}, mail.PasswordFile)
	add(&c.Routing.Hook.Secret, [7]string{"hook", c.Routing.Hook.URL}, "")
	add(&c.TURN.Secret, [7]string{"turn", c.TURN.Realm, c.TURN.SecretFile}, c.TURN.SecretFile)
	for i := range c.TURN.Users {
		u := &c.TURN.Users[i]
		add(&u.Password, [7]string{"turn-user", c.TURN.Realm, u.Username}, "")
	}
	for i := range c.Routing.Trunks {
		t := &c.Routing.Trunks[i]
		add(&t.Password, [7]string{"trunk", t.ID, t.Address, t.Transport, t.Username, t.AuthUser, t.Realm}, "")
	}
	return fields
}

// RedactedVersion is used for both history files and the operator's diff,
// including when displaying snapshots written by older versions.
func RedactedVersion(c *config.Config) *config.Config {
	out := c.Redacted()
	out.Security.APIKeys = nil
	for _, f := range versionSecrets(out) {
		if *f.value != "" {
			*f.value = "********"
		}
	}
	return out
}

// PrepareRestore checks a private copy of the selected version while the
// caller holds the configuration lock. Keep the active credentials even for
// old versions which stored literal passwords rather than placeholders.
func PrepareRestore(saved, live *config.Config) error {
	if live.PCSCF.Unprotected == "reject" && saved.PCSCF.Unprotected != "reject" {
		return errors.New("restore blocked: this version would weaken pcscf.unprotected from reject to allow")
	}
	if live.PCSCF.IPsec.Enabled && !saved.PCSCF.IPsec.Enabled {
		return errors.New("restore blocked: this version would disable P-CSCF IPsec")
	}
	dst, src := versionSecrets(saved), versionSecrets(live)
	conflict := errors.New("restore blocked: credential settings differ, review the configuration manually")
	if len(dst) != len(src) {
		return conflict
	}
	for i := range dst {
		if dst[i].owner != src[i].owner {
			return conflict
		}
	}
	for i := range dst {
		*dst[i].value = *src[i].value
	}
	saved.Security = live.Security
	return nil
}

// Save records a configuration.
func (v *Versions) Save(cfg *config.Config, user, comment string) (VersionInfo, error) {
	b, err := RedactedVersion(cfg).Marshal()
	if err != nil {
		return VersionInfo{}, err
	}
	sum := sha256.Sum256(b)
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.indexErr != nil {
		return VersionInfo{}, v.indexErr
	}
	if err := os.MkdirAll(v.dir, 0o750); err != nil {
		return VersionInfo{}, err
	}
	id := 1
	if n := len(v.index); n > 0 {
		id = v.index[n-1].ID + 1
		if v.index[n-1].Hash == hex.EncodeToString(sum[:8]) && comment == "" {
			return v.index[n-1], nil
		}
	}
	info := VersionInfo{ID: id, Time: time.Now().UTC(), User: user, Comment: comment, Hash: hex.EncodeToString(sum[:8]), Size: len(b)}
	if err := writeFileAtomic(filepath.Join(v.dir, fmt.Sprintf("%06d.yaml", id)), b, 0o640); err != nil {
		return VersionInfo{}, err
	}
	next := append(v.index, info)
	ib, err := json.MarshalIndent(next, "", " ")
	if err != nil {
		return VersionInfo{}, err
	}
	if err := writeFileAtomic(filepath.Join(v.dir, "index.json"), ib, 0o640); err != nil {
		return VersionInfo{}, err
	}
	v.index = next
	return info, nil
}

// List returns versions, newest first.
func (v *Versions) List() []VersionInfo {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := append([]VersionInfo(nil), v.index...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out
}

// Load returns a saved configuration and its YAML.
func (v *Versions) Load(id int) (*config.Config, []byte, error) {
	return v.load(id, os.ReadFile)
}

// MaxLookupVersionBytes limits each of the two files read for a number lookup.
const MaxLookupVersionBytes = 256 << 10

// LoadForLookup returns only redacted settings. Bound the read independently
// of the index in case the file was replaced or grew after the save.
func (v *Versions) LoadForLookup(id int) (*config.Config, error) {
	cfg, _, err := v.load(id, func(path string) ([]byte, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, MaxLookupVersionBytes+1))
		if len(b) > MaxLookupVersionBytes {
			return nil, errors.New("configuration exceeds lookup size limit")
		}
		return b, err
	})
	if err != nil {
		return nil, err
	}
	return RedactedVersion(cfg), nil
}

func (v *Versions) load(id int, readFile func(string) ([]byte, error)) (*config.Config, []byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	i := sort.Search(len(v.index), func(i int) bool { return v.index[i].ID >= id })
	if i >= len(v.index) || v.index[i].ID != id {
		return nil, nil, os.ErrNotExist
	}
	b, err := readFile(filepath.Join(v.dir, fmt.Sprintf("%06d.yaml", id)))
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(b)
	if v.index[i].Size != len(b) || v.index[i].Hash != hex.EncodeToString(sum[:8]) {
		return nil, nil, errors.New("configuration history checksum mismatch")
	}
	c, err := config.Parse(b)
	return c, b, err
}

func writeFileAtomic(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// WriteConfigFile saves the live configuration to the file the process was
// started with, so restarts keep console changes.
func WriteConfigFile(path string, cfg *config.Config) error {
	if path == "" {
		return nil
	}
	b, err := cfg.Marshal()
	if err != nil {
		return err
	}
	header := "# Hyperion IMS configuration. Managed by the console; manual edits are kept.\n"
	return writeFileAtomic(path, append([]byte(header), b...), 0o600)
}

// Diff returns a unified-style line diff of two YAML documents.
func Diff(a, b []byte) []string {
	al, bl := strings.Split(string(a), "\n"), strings.Split(string(b), "\n")
	// Longest common subsequence on lines (configs are small).
	n, m := len(al), len(bl)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if al[i] == bl[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	var out []string
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case al[i] == bl[j]:
			out = append(out, "  "+al[i])
			i++
			j++
		case lcs[i+1][j] >= lcs[i][j+1]:
			out = append(out, "- "+al[i])
			i++
		default:
			out = append(out, "+ "+bl[j])
			j++
		}
	}
	for ; i < n; i++ {
		out = append(out, "- "+al[i])
	}
	for ; j < m; j++ {
		out = append(out, "+ "+bl[j])
	}
	return out
}
