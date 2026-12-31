package n5

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/statefile"
)

// The private store belongs to a single edge. Never put SIP, subscriber
// identities, request bodies or credentials in a recovery record.
type grant struct {
	Session    string
	Resource   string
	Signalling bool
}

type record struct {
	Version  int
	Grant    grant
	Checksum [32]byte
}

func encodeGrant(g grant) []byte {
	payload, _ := json.Marshal(g)
	b, _ := json.Marshal(record{1, g, sha256.Sum256(payload)})
	return b
}

const maxRecord = 2048

type journal struct {
	dir                     string
	identity                os.FileInfo
	limit                   int
	owners                  map[string]string // resource -> sid, under Client.smu
	loaded                  uint64
	claimed, failures, full atomic.Uint64
}

type RecoveryStats struct {
	Loaded, Claimed, Errors, Full uint64
}

func (c *Client) RecoveryStats() RecoveryStats {
	j := c.journal
	if j == nil {
		return RecoveryStats{}
	}
	return RecoveryStats{j.loaded, j.claimed.Load(), j.failures.Load(), j.full.Load()}
}

var errJournal = errors.New("n5: reservation recovery unavailable, check private store, capacity and pinned PCF")

// RecoveryError must be checked before accepting traffic. Never continue
// with a partial set of grants if the directory or one record is unsafe.
func (c *Client) RecoveryError() error { return c.recoveryErr }

func (c *Client) openJournal(cfg Config) error {
	if !config.ValidRecoveryPCF(cfg.PCF) || cfg.BSF != "" || cfg.RecoveryLimit < 0 || cfg.RecoveryLimit > maxPendingDeletes {
		return errJournal
	}
	limit := cfg.RecoveryLimit
	if limit == 0 {
		limit = maxPendingDeletes
	}
	j := &journal{dir: cfg.RecoveryDir, limit: limit, owners: make(map[string]string)}
	if os.MkdirAll(j.dir, 0700) != nil {
		return errJournal
	}
	info, err := os.Lstat(j.dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return errJournal
	}
	j.identity = info
	// Make the store's directory entry durable before accepting a grant.
	if syncDir(filepath.Dir(j.dir)) != nil {
		return errJournal
	}
	dir, err := os.Open(j.dir)
	if err != nil {
		return errJournal
	}
	defer dir.Close()
	entries, err := dir.ReadDir(2*limit + 1) // one in-flight replacement per grant
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > 2*limit {
		return errJournal
	}
	loaded := make(map[string]grant)
	for _, e := range entries {
		path := filepath.Join(j.dir, e.Name())
		stat, err := os.Lstat(path)
		if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm() != 0600 || stat.Size() > maxRecord {
			return errJournal
		}
		// statefile.Replace publishes only by rename. A crash can leave an
		// unpublished temporary file, never a second authoritative grant.
		if temporaryRecord(e.Name()) {
			if os.Remove(path) != nil {
				return errJournal
			}
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			return errJournal
		}
		b, err := io.ReadAll(io.LimitReader(f, maxRecord+1))
		f.Close()
		var rec record
		if err != nil || json.Unmarshal(b, &rec) != nil || string(encodeGrant(rec.Grant)) != string(b) {
			return errJournal
		}
		g := rec.Grant
		if !trustedResource(cfg.PCF, g.Session, g.Resource) || e.Name() != g.Session+".json" || j.owners[g.Resource] != "" || len(loaded) >= limit {
			return errJournal
		}
		j.owners[g.Resource] = g.Session
		loaded[g.Session] = g
	}
	if dir.Sync() != nil {
		return errJournal
	}
	// Only an exact, non-expired UE checkpoint can reclaim signalling during
	// P-CSCF restore. No recovered media reservation resumes as a live call.
	for sid, g := range loaded {
		c.sessions[sid] = g.Resource
		c.deletes[sid] = &deletion{claimable: g.Signalling, recorded: !g.Signalling}
	}
	j.loaded = uint64(len(loaded))
	c.journal = j
	return nil
}

func temporaryRecord(name string) bool {
	name, dot := strings.CutPrefix(name, ".")
	sid, suffix, ok := strings.Cut(name, ".json.pending-")
	return dot && ok && validSessionID(sid) && len(suffix) > 0 && len(suffix) <= 10 && strings.Trim(suffix, "0123456789") == ""
}

func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (j *journal) current() bool {
	i, err := os.Lstat(j.dir)
	return err == nil && i.IsDir() && i.Mode().Perm() == 0700 && os.SameFile(i, j.identity)
}

func (j *journal) save(g grant) error {
	b := encodeGrant(g)
	if !j.current() || len(b) > maxRecord || statefile.Replace(filepath.Join(j.dir, g.Session+".json"), b) != nil {
		j.failures.Add(1)
		return errJournal
	}
	return nil
}

func (j *journal) remove(sid string) error {
	if !j.current() {
		j.failures.Add(1)
		return errJournal
	}
	err := os.Remove(filepath.Join(j.dir, sid+".json"))
	if err != nil && !errors.Is(err, os.ErrNotExist) || syncDir(j.dir) != nil {
		j.failures.Add(1)
		return errJournal
	}
	return nil
}

func (c *Client) recordGrant(sid, resource string, signalling bool) error {
	j := c.journal
	if !trustedResource(c.conf().PCF, sid, resource) {
		j.failures.Add(1)
		return errJournal
	}
	c.smu.Lock()
	if j.owners[resource] != "" {
		c.smu.Unlock()
		j.failures.Add(1)
		return errJournal // never delete another session's grant
	}
	j.owners[resource] = sid
	c.smu.Unlock()
	if err := j.save(grant{sid, resource, signalling}); err != nil {
		// No local user received the grant. Attempt compensation even if
		// the store is still unavailable, and retain any failure in memory.
		c.smu.Lock()
		c.sessions[sid] = resource
		c.deletes[sid] = &deletion{unpublished: true}
		c.smu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), c.conf().Timeout)
		defer cancel()
		_ = c.deleteSession(ctx, sid, nil)
		return err
	}
	return nil
}

// A termination racing a release cancels the HTTP operation. The same
// single owner remains responsible for unlinking and syncing the record.
func (c *Client) retireTerminated(ctx context.Context, sid string) error {
	ctx, cancel := context.WithTimeout(ctx, c.conf().Timeout)
	defer cancel()
	c.smu.Lock()
	if c.sessions[sid] == "" {
		c.smu.Unlock()
		return nil
	}
	d := c.deletes[sid]
	if d == nil {
		d = &deletion{}
		c.deletes[sid] = d
	}
	d.terminated.Store(true)
	if d.cancel != nil {
		d.cancel()
	}
	c.smu.Unlock()
	// A second caller can take over the attempt between unlocking and
	// deleteSession. Join its result. A skipped scheduled retry is not
	// proof that this termination is durable. Recovery IDs are single-use.
	return c.deleteSession(ctx, sid, nil)
}

func (c *Client) release(ctx context.Context, d *deletion, sid, resource string) error {
	j := c.journal
	if j == nil {
		return c.sendDelete(ctx, resource)
	}
	if !d.recorded {
		err := j.save(grant{sid, resource, false})
		if err != nil && !d.unpublished && !d.terminated.Load() {
			return err
		}
		d.recorded = err == nil
	}
	if !d.terminated.Load() {
		if err := c.sendDelete(ctx, resource); err != nil && !d.terminated.Load() {
			return err
		}
		d.terminated.Store(true)
	}
	return j.remove(sid)
}
