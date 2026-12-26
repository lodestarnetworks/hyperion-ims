package tas

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Message is one voicemail message.
type Message struct {
	ID       string    `json:"id"`
	From     string    `json:"from"` // caller's number or URI ("" when withheld)
	Withheld bool      `json:"withheld,omitempty"`
	Received time.Time `json:"received"`
	Seconds  float64   `json:"seconds"`
	New      bool      `json:"new"`
	Reason   string    `json:"reason,omitempty"` // busy, no-answer, not-reachable, direct
}

// Mailboxes stores voicemail on disk: <dir>/<subscriber>/index.json, one
// WAV file per message, and greeting.wav.
type Mailboxes struct {
	dir string
	mu  sync.Mutex
	// OnChange runs after a mailbox's messages change (for MWI).
	OnChange func(key string)
	// OnLocal runs after a change made here (kind "message", "deleted" or
	// "greeting"), for replication to the rest of a cluster.
	OnLocal func(kind, key, id string)
}

func (mb *Mailboxes) local(kind, key, id string) {
	if f := mb.OnLocal; f != nil {
		safe.Go(nil, "tas voicemail replication", func() { f(kind, key, id) })
	}
}

// OpenMailboxes uses dir for mailboxes.
func OpenMailboxes(dir string) (*Mailboxes, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	return &Mailboxes{dir: dir}, nil
}

var errMailbox = errors.New("tas: no such message")

// safeKey keeps a subscriber key usable as a directory name.
func safeKey(key string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '.', r == '-', r == '_', r == '+', r == '@':
			return r
		}
		return '_'
	}, key)
}

func (mb *Mailboxes) path(key string, parts ...string) string {
	return filepath.Join(append([]string{mb.dir, safeKey(key)}, parts...)...)
}

func (mb *Mailboxes) loadLocked(key string) []Message {
	var msgs []Message
	b, err := os.ReadFile(mb.path(key, "index.json"))
	if err == nil {
		_ = json.Unmarshal(b, &msgs)
	}
	return msgs
}

func (mb *Mailboxes) saveLocked(key string, msgs []Message) error {
	if err := os.MkdirAll(mb.path(key), 0o750); err != nil {
		return err
	}
	sort.SliceStable(msgs, func(i, j int) bool { return msgs[i].Received.Before(msgs[j].Received) })
	b, _ := json.MarshalIndent(msgs, "", "  ")
	tmp := mb.path(key, "index.json.tmp")
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, mb.path(key, "index.json"))
}

func (mb *Mailboxes) changed(key string) {
	if f := mb.OnChange; f != nil {
		safe.Go(nil, "tas voicemail change", func() { f(key) })
	}
}

// List returns a mailbox's messages, oldest first.
func (mb *Mailboxes) List(key string) []Message {
	mb.mu.Lock()
	defer mb.mu.Unlock()
	return mb.loadLocked(key)
}

// Counts returns the numbers of new and heard messages.
func (mb *Mailboxes) Counts(key string) (newMsgs, old int) {
	for _, m := range mb.List(key) {
		if m.New {
			newMsgs++
		} else {
			old++
		}
	}
	return newMsgs, old
}

// Add stores a new message, refusing it when the mailbox is full.
func (mb *Mailboxes) Add(key string, m Message, a mrf.Audio, max int) error {
	mb.mu.Lock()
	msgs := mb.loadLocked(key)
	if max > 0 && len(msgs) >= max {
		mb.mu.Unlock()
		return errors.New("tas: mailbox full")
	}
	if m.ID == "" {
		m.ID = time.Now().UTC().Format("20060102T150405") + "-" + sip.NewTag()[:6]
	}
	m.New = true
	m.Seconds = a.Duration().Seconds()
	if err := os.MkdirAll(mb.path(key), 0o750); err != nil {
		mb.mu.Unlock()
		return err
	}
	if err := a.SaveWAV(mb.path(key, m.ID+".wav")); err != nil {
		mb.mu.Unlock()
		return err
	}
	err := mb.saveLocked(key, append(msgs, m))
	mb.mu.Unlock()
	if err == nil {
		mb.changed(key)
		mb.local("message", key, m.ID)
	}
	return err
}

// Audio returns a message's recording.
func (mb *Mailboxes) Audio(key, id string) (mrf.Audio, error) {
	if !validID(id) {
		return mrf.Audio{}, errMailbox
	}
	return mrf.LoadWAV(mb.path(key, id+".wav"))
}

// File returns the path of a message's WAV file.
func (mb *Mailboxes) File(key, id string) (string, error) {
	if !validID(id) {
		return "", errMailbox
	}
	p := mb.path(key, id+".wav")
	if _, err := os.Stat(p); err != nil {
		return "", errMailbox
	}
	return p, nil
}

func validID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !(r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r == '-') {
			return false
		}
	}
	return true
}

// MarkHeard marks a message as heard.
func (mb *Mailboxes) MarkHeard(key, id string) {
	mb.mu.Lock()
	msgs := mb.loadLocked(key)
	changed := false
	for i := range msgs {
		if msgs[i].ID == id && msgs[i].New {
			msgs[i].New, changed = false, true
		}
	}
	if changed {
		_ = mb.saveLocked(key, msgs)
	}
	mb.mu.Unlock()
	if changed {
		mb.changed(key)
		mb.local("message", key, id)
	}
}

// Delete removes a message.
func (mb *Mailboxes) Delete(key, id string) error {
	if !validID(id) {
		return errMailbox
	}
	mb.mu.Lock()
	msgs := mb.loadLocked(key)
	out := msgs[:0]
	found := false
	for _, m := range msgs {
		if m.ID == id {
			found = true
			continue
		}
		out = append(out, m)
	}
	if !found {
		mb.mu.Unlock()
		return errMailbox
	}
	_ = os.Remove(mb.path(key, id+".wav"))
	err := mb.saveLocked(key, out)
	mb.mu.Unlock()
	mb.changed(key)
	mb.local("deleted", key, id)
	return err
}

// Greeting returns the subscriber's recorded greeting.
func (mb *Mailboxes) Greeting(key string) (mrf.Audio, bool) {
	a, err := mrf.LoadWAV(mb.path(key, "greeting.wav"))
	return a, err == nil && len(a.PCM) > 0
}

// SetGreeting stores a greeting (an empty clip removes it).
func (mb *Mailboxes) SetGreeting(key string, a mrf.Audio) error {
	defer mb.local("greeting", key, "")
	if len(a.PCM) == 0 {
		err := os.Remove(mb.path(key, "greeting.wav"))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := os.MkdirAll(mb.path(key), 0o750); err != nil {
		return err
	}
	return a.SaveWAV(mb.path(key, "greeting.wav"))
}

// Boxes lists subscribers with a mailbox directory and their counts.
func (mb *Mailboxes) Boxes() map[string][2]int {
	out := map[string][2]int{}
	entries, _ := os.ReadDir(mb.dir)
	for _, e := range entries {
		if e.IsDir() {
			n, o := mb.Counts(e.Name())
			out[e.Name()] = [2]int{n, o}
		}
	}
	return out
}

// Expire removes heard messages older than days.
func (mb *Mailboxes) Expire(days int) int {
	if days <= 0 {
		return 0
	}
	cut := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	removed := 0
	for key := range mb.Boxes() {
		for _, m := range mb.List(key) {
			if !m.New && m.Received.Before(cut) {
				if mb.Delete(key, m.ID) == nil {
					removed++
				}
			}
		}
	}
	return removed
}
