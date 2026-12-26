package accounts

// Accounts kept in step with a PostgreSQL table: Home Voice's
// voice_subscriber, the table Kamailio's auth_db reads. The table stays the
// place accounts are provisioned; the node reads it every interval (and on
// demand) and adds, changes and removes the accounts that came from it.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/pg"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// SourceSync marks accounts that came from the synced table.
const SourceSync = "sync"

// SyncStatus reports the last sync.
type SyncStatus struct {
	At       time.Time `json:"at"`
	OK       bool      `json:"ok"`
	Error    string    `json:"error,omitempty"`
	Rows     int       `json:"rows"`
	Added    int       `json:"added"`
	Updated  int       `json:"updated"`
	Removed  int       `json:"removed"`
	Skipped  int       `json:"skipped"`
	Problems []string  `json:"problems,omitempty"` // the first rows skipped, and why
	Millis   int64     `json:"ms"`
}

func (s *SyncStatus) problem(format string, args ...any) {
	s.Skipped++
	if len(s.Problems) < 10 {
		s.Problems = append(s.Problems, fmt.Sprintf(format, args...))
	}
}

// RowsToUsers reads accounts from a table's rows, by column name:
// username, and ha1 or password (plain, hashed with the realm), are
// needed; number (msisdn, e164), name (display_name, caller_name),
// enabled (active), pstn, rated and max_contacts are taken when present.
func RowsToUsers(cols []string, rows [][]*string, realm string, st *SyncStatus) []User {
	idx := map[string]int{}
	for i, c := range cols {
		idx[strings.ToLower(c)] = i
	}
	get := func(row []*string, names ...string) (string, bool) {
		for _, n := range names {
			if i, ok := idx[n]; ok && i < len(row) && row[i] != nil {
				return strings.TrimSpace(*row[i]), true
			}
		}
		return "", false
	}
	truth := func(row []*string, def bool, names ...string) bool {
		v, ok := get(row, names...)
		if !ok {
			return def
		}
		switch strings.ToLower(v) {
		case "1", "t", "true", "yes", "y", "on":
			return true
		case "0", "f", "false", "no", "n", "off":
			return false
		}
		return def
	}
	var out []User
	for n, row := range rows {
		x := User{Source: SourceSync, Enabled: truth(row, true, "enabled", "active"), PSTN: truth(row, false, "pstn", "pstn_enabled", "allow_pstn"),
			Rated: truth(row, false, "rated", "prepaid")}
		x.Username, _ = get(row, "username", "user")
		x.Number, _ = get(row, "number", "msisdn", "e164")
		x.Name, _ = get(row, "name", "display_name", "caller_name")
		x.HA1, _ = get(row, "ha1")
		if x.HA1 == "" {
			if p, ok := get(row, "password"); ok && p != "" {
				x.HA1 = HA1(x.Username, realm, p)
			}
		}
		if v, ok := get(row, "max_contacts"); ok {
			fmt.Sscanf(v, "%d", &x.MaxContacts)
		}
		if err := Check(&x); err != nil {
			st.problem("row %d (%s): %v", n+1, x.Username, err)
			continue
		}
		out = append(out, x)
	}
	return out
}

// Sync makes the synced accounts match list: new ones are added, changed
// ones updated, and synced accounts no longer listed removed. Accounts
// made by hand stay, unless a listed account has the same username.
func (u *Users) Sync(list []User, st *SyncStatus) error {
	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	next := u
	seen := make(map[string]bool, len(list))
	changed := false
	for _, x := range list {
		if seen[x.Username] {
			st.problem("%s: listed twice", x.Username)
			continue
		}
		if owner, ok := next.byNumber[x.Number]; ok && x.Number != "" && owner != x.Username {
			if o := next.byName[owner]; o.Source != SourceSync || seen[owner] {
				st.problem("%s: number %s belongs to account %s", x.Username, x.Number, owner)
				continue
			}
		}
		seen[x.Username] = true
		old, exists := next.byName[x.Username]
		if exists && old == x {
			continue
		}
		if !changed {
			next = u.stage()
		}
		if exists {
			st.Updated++
			if old.Number != x.Number && next.byNumber[old.Number] == x.Username {
				delete(next.byNumber, old.Number)
			}
		} else {
			st.Added++
		}
		if x.Number != "" {
			if owner, ok := next.byNumber[x.Number]; ok && owner != x.Username {
				// A synced account gave the number up in this sync.
				prev := next.byName[owner]
				prev.Number = ""
				next.byName[owner] = prev
			}
			next.byNumber[x.Number] = x.Username
		}
		next.byName[x.Username] = x
		changed = true
	}
	for name, x := range next.byName {
		if x.Source == SourceSync && !seen[name] {
			if !changed {
				next = u.stage()
			}
			delete(next.byName, name)
			if next.byNumber[x.Number] == name {
				delete(next.byNumber, x.Number)
			}
			st.Removed++
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return u.publish(next)
}

// fetch reads the accounts table.
func fetch(ctx context.Context, s config.AccountSync) (*pg.Result, error) {
	return pg.ReadOnlyQuery(ctx, s.DSN, s.Password, s.PasswordFile, s.Query)
}

// SyncNow reads the table and applies it.
func (a *Accounts) SyncNow(ctx context.Context) (st SyncStatus) {
	// A manual refresh must not be overwritten by an older poll finishing later.
	a.syncMu.Lock()
	defer a.syncMu.Unlock()
	cfg := a.Cfg().Accounts
	st = SyncStatus{At: time.Now()}
	defer func() {
		st.Millis = time.Since(st.At).Milliseconds()
		a.syncStatus.Store(&st)
	}()
	if cfg.Sync.DSN == "" {
		st.Error = "accounts.sync.dsn is not set"
		return st
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := fetch(ctx, cfg.Sync)
	if err != nil {
		st.Error = err.Error()
		a.Log.Warn("account sync failed", "err", err)
		return st
	}
	st.Rows = len(res.Rows)
	list := RowsToUsers(res.Columns, res.Rows, cfg.Realm, &st)
	if len(list) == 0 && len(res.Rows) > 0 {
		st.Error = "no usable rows (is there a username and an ha1 or password column?)"
		return st
	}
	if len(list) == 0 && a.Users.countSource(SourceSync) > 5 {
		// An empty table would remove every account: more likely a
		// wrong query or database than a real change.
		st.Error = "the table is empty; the synced accounts are kept"
		return st
	}
	if err := a.Users.Sync(list, &st); err != nil {
		st.Error = err.Error()
		return st
	}
	st.OK = true
	if st.Added+st.Updated+st.Removed > 0 {
		a.Emit("accounts.sync", "accounts", "", fmt.Sprintf("Accounts synced: %d added, %d changed, %d removed", st.Added, st.Updated, st.Removed), nil)
	}
	return st
}

// LastSync is the last sync's status (nil before the first).
func (a *Accounts) LastSync() *SyncStatus { return a.syncStatus.Load() }

// syncLoop syncs at start and every interval while a database is set. A
// panic in one sync (the table's rows are input from the network) is
// logged and counted, and the next sync goes on.
func (a *Accounts) syncLoop() {
	for {
		s := a.Cfg().Accounts.Sync
		wait := s.Interval.Duration
		if wait <= 0 {
			wait = time.Minute
		}
		if s.DSN != "" {
			safe.Run(a.logger(), "accounts sync", func() { a.SyncNow(context.Background()) })
		}
		select {
		case <-a.stop:
			return
		case <-time.After(wait):
		}
	}
}

func (u *Users) countSource(src string) int {
	u.mu.RLock()
	defer u.mu.RUnlock()
	n := 0
	for _, x := range u.byName {
		if x.Source == src {
			n++
		}
	}
	return n
}
