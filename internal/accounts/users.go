package accounts

import (
	"crypto/md5"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/statefile"
)

// User is one SIP account.
type User struct {
	Username string `json:"username"`
	// Number is the account's telephone number, E.164 without '+' (the
	// username when it is one). Calls to it reach the account's phones.
	Number string `json:"number"`
	Name   string `json:"name,omitempty"`
	// HA1 is MD5(username:realm:password), the form Kamailio's auth_db and
	// Asterisk keep, so existing accounts move without their passwords.
	HA1     string `json:"ha1"`
	Enabled bool   `json:"enabled"`
	// PSTN lets the account call numbers off the network.
	PSTN        bool `json:"pstn"`
	MaxContacts int  `json:"max_contacts,omitempty"`
	// Record records the account's calls (media.recording).
	Record bool `json:"record,omitempty"`
	// Rated sends the account's off-net calls through the rating program
	// when tas.rating.for is "flagged" (prepaid accounts among others).
	Rated bool `json:"rated,omitempty"`
	// Source is "sync" for accounts read from the accounts database (see
	// accounts.sync); empty for accounts made here.
	Source string `json:"source,omitempty"`
}

var (
	userRe           = regexp.MustCompile(`^[A-Za-z0-9._+@-]{1,64}$`)
	numberRe         = regexp.MustCompile(`^[1-9][0-9]{6,14}$`)
	ukRegisterNumber = regexp.MustCompile(`^\+?44[1-9][0-9]{8,9}$`)
	ha1Re            = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// HA1 hashes a password for a realm (MD5 digest).
func HA1(username, realm, password string) string {
	sum := md5.Sum([]byte(username + ":" + realm + ":" + password))
	return hex.EncodeToString(sum[:])
}

// Users keeps the accounts in a JSON file.
type Users struct {
	path     string
	writeMu  sync.Mutex   // serializes directory writers and disk publication
	mu       sync.RWMutex // protects the reader-visible pair of indexes
	byName   map[string]User
	byNumber map[string]string
	// OnChange runs after an account is added, changed or removed here
	// (not by the database sync, nor by replication from another node).
	OnChange func(username string)
}

// changed runs OnChange for an account on a goroutine of its own, which
// recovers from a panic in it.
func (u *Users) changed(name string) {
	if f := u.OnChange; f != nil {
		safe.Go(nil, "accounts change callback", func() { f(name) })
	}
}

// OpenUsers loads the accounts file (created on first save).
func OpenUsers(path string) (*Users, error) {
	u := &Users{path: path, byName: map[string]User{}, byNumber: map[string]string{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return u, nil
	}
	if err != nil {
		return nil, err
	}
	var list []User
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, x := range list {
		u.byName[x.Username] = x
		if x.Number != "" {
			u.byNumber[x.Number] = x.Username
		}
	}
	return u, nil
}

// Get finds an account by username.
func (u *Users) Get(username string) (User, bool) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	x, ok := u.byName[username]
	return x, ok
}

// ownsRegistrationIdentity accepts the exact SIP username, or either spelling
// of its UK number. A spelling assigned to another account cannot be an alias.
func (u *Users) ownsRegistrationIdentity(account User, id string) bool {
	if id == account.Username {
		return true
	}
	if !ukRegisterNumber.MatchString(id) {
		return false
	}
	number := strings.TrimPrefix(id, "+")
	if number != strings.TrimPrefix(account.Username, "+") && number != account.Number {
		return false
	}
	u.mu.RLock()
	defer u.mu.RUnlock()
	for _, alias := range []string{number, "+" + number} {
		if owner, ok := u.byName[alias]; ok && owner.Username != account.Username {
			return false
		}
	}
	owner, assigned := u.byNumber[number]
	return !assigned || owner == account.Username
}

// ByNumber finds an account by number.
func (u *Users) ByNumber(number string) (User, bool) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	name, ok := u.byNumber[strings.TrimPrefix(number, "+")]
	if !ok {
		return User{}, false
	}
	x, ok := u.byName[name]
	return x, ok
}

// Check validates an account.
func Check(x *User) error {
	if !userRe.MatchString(x.Username) {
		return errors.New("username: 1 to 64 letters, digits and . _ + @ -")
	}
	if x.Number == "" && numberRe.MatchString(x.Username) {
		x.Number = x.Username
	}
	x.Number = strings.TrimPrefix(x.Number, "+")
	if x.Number != "" && !numberRe.MatchString(x.Number) {
		return errors.New("number: E.164 digits, such as 442079460567")
	}
	x.HA1 = strings.ToLower(x.HA1)
	if !ha1Re.MatchString(x.HA1) {
		return errors.New("a password (or its 32 hex digit HA1) is required")
	}
	return nil
}

// stage is called with writeMu held. Readers keep using the last published
// indexes while the writer reconciles, sorts, encodes and syncs a new version.
func (u *Users) stage() *Users {
	return &Users{byName: maps.Clone(u.byName), byNumber: maps.Clone(u.byNumber)}
}

func (u *Users) publish(next *Users) error {
	b, err := json.Marshal(next.List())
	if err != nil {
		return err
	}
	if err := statefile.Replace(u.path, b); err != nil {
		return err
	}
	u.mu.Lock()
	u.byName, u.byNumber = next.byName, next.byNumber
	u.mu.Unlock()
	return nil
}

// put updates an unpublished directory.
func (u *Users) put(x User) error {
	if owner, ok := u.byNumber[x.Number]; ok && x.Number != "" && owner != x.Username {
		return fmt.Errorf("number %s belongs to account %s", x.Number, owner)
	}
	if old, ok := u.byName[x.Username]; ok && old.Number != x.Number && u.byNumber[old.Number] == x.Username {
		delete(u.byNumber, old.Number)
	}
	u.byName[x.Username] = x
	if x.Number != "" {
		u.byNumber[x.Number] = x.Username
	}
	return nil
}

// Put adds or replaces an account.
func (u *Users) Put(x User) error {
	if err := Check(&x); err != nil {
		return err
	}
	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	next := u.stage()
	if err := next.put(x); err != nil {
		return err
	}
	if err := u.publish(next); err != nil {
		return err
	}
	if x.Source != SourceSync {
		u.changed(x.Username)
	}
	return nil
}

// Delete removes an account.
func (u *Users) Delete(username string) error { return u.remove(username, false) }

// PutReplicated installs an account from another node of the cluster.
func (u *Users) PutReplicated(x User) error {
	if err := Check(&x); err != nil {
		return err
	}
	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	if old, ok := u.byName[x.Username]; ok && (old.Source == SourceSync || old == x) {
		return nil
	}
	next := u.stage()
	if err := next.putReplica(x); err != nil {
		return err
	}
	return u.publish(next)
}

// putReplica mutates only the unpublished directory. Validate conflicting
// owners before removing any previous route for this account.
func (u *Users) putReplica(x User) error {
	if owner, ok := u.byNumber[x.Number]; ok && x.Number != "" && owner != x.Username {
		prev := u.byName[owner]
		if prev.Source == SourceSync {
			return fmt.Errorf("number %s belongs to synced account %s", x.Number, owner)
		}
		prev.Number = ""
		u.byName[owner] = prev
		delete(u.byNumber, x.Number)
	}
	return u.put(x)
}

// ApplyReplicated replays an initial cluster snapshot in a single
// publication. Each key has one item or tombstone. Locally synced accounts
// are authoritative. Invalid or conflicting items are counted and skipped,
// and a storage failure leaves the published in-memory directory intact.
func (u *Users) ApplyReplicated(upserts []User, deleted []string) (skipped int, err error) {
	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	next := u
	for _, name := range deleted {
		x, ok := next.byName[name]
		if !ok || x.Source == SourceSync {
			continue
		}
		if next == u {
			next = u.stage()
		}
		delete(next.byName, name)
		if next.byNumber[x.Number] == name {
			delete(next.byNumber, x.Number)
		}
	}
	for _, x := range upserts {
		if x.Source == SourceSync || Check(&x) != nil {
			skipped++
			continue
		}
		if old, ok := next.byName[x.Username]; ok && (old.Source == SourceSync || old == x) {
			continue
		}
		if next == u {
			next = u.stage()
		}
		if err := next.putReplica(x); err != nil {
			skipped++
		}
	}
	if next == u {
		return skipped, nil
	}
	return skipped, u.publish(next)
}

// DeleteReplicated removes an account deleted on another node.
func (u *Users) DeleteReplicated(username string) error { return u.remove(username, true) }

func (u *Users) remove(username string, remote bool) error {
	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	x, ok := u.byName[username]
	if remote && (!ok || x.Source == SourceSync) {
		return nil
	}
	if !ok {
		return errors.New("no such account")
	}
	next := u.stage()
	delete(next.byName, username)
	if next.byNumber[x.Number] == username {
		delete(next.byNumber, x.Number)
	}
	if err := u.publish(next); err != nil {
		return err
	}
	if !remote && x.Source != SourceSync {
		u.changed(username)
	}
	return nil
}

// List returns the accounts by username.
func (u *Users) List() []User {
	u.mu.RLock()
	out := make([]User, 0, len(u.byName))
	for _, x := range u.byName {
		out = append(out, x)
	}
	u.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}

// Len is the number of accounts.
func (u *Users) Len() int {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return len(u.byName)
}

// ImportCSV adds accounts from CSV with a header row naming the columns:
// username, and password or ha1; optionally number, name, enabled, pstn
// (1/0, true/false). It is the shape of a Kamailio subscriber export.
func (u *Users) ImportCSV(r io.Reader, realm string) (int, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	head, err := cr.Read()
	if err != nil {
		return 0, err
	}
	col := map[string]int{}
	for i, h := range head {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	get := func(rec []string, name string) string {
		if i, ok := col[name]; ok && i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}
	truth := func(v string, def bool) bool {
		switch strings.ToLower(v) {
		case "1", "true", "yes", "t":
			return true
		case "0", "false", "no", "f":
			return false
		}
		return def
	}
	// Read before taking writeMu, so a stalled upload cannot stop provisioning.
	// Commit the valid prefix once, preserving the line number and count on
	// a malformed row without rewriting the entire directory per input line.
	var rows []User
	var parseErr error
	for line := 2; ; line++ {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			parseErr = err
			break
		}
		x := User{Username: get(rec, "username"), Number: get(rec, "number"), Name: get(rec, "name"), HA1: get(rec, "ha1"),
			Enabled: truth(get(rec, "enabled"), true), PSTN: truth(get(rec, "pstn"), false)}
		if p := get(rec, "password"); p != "" {
			x.HA1 = HA1(x.Username, realm, p)
		}
		if err := Check(&x); err != nil {
			parseErr = fmt.Errorf("line %d (%s): %w", line, x.Username, err)
			break
		}
		rows = append(rows, x)
	}
	if len(rows) == 0 {
		return 0, parseErr
	}
	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	next := u.stage()
	for i, x := range rows {
		if err := next.put(x); err != nil {
			rows = rows[:i]
			parseErr = fmt.Errorf("line %d (%s): %w", i+2, x.Username, err)
			break
		}
	}
	if len(rows) > 0 {
		if err := u.publish(next); err != nil {
			return 0, err
		}
		// One sender per batch instead of a goroutine per imported row. A
		// panic for one account is logged and counted, and the rest go on.
		if f := u.OnChange; f != nil {
			safe.Go(nil, "accounts change callback", func() {
				for _, x := range rows {
					safe.Run(nil, "accounts change callback", func() { f(x.Username) })
				}
			})
		}
	}
	return len(rows), parseErr
}
