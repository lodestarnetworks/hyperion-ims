package tas

import (
	"errors"
	"os"
)

// Replication of voicemail across a cluster: each message's details and
// its recording travel separately (the recording once), and greetings as
// whole files. These methods install what another node changed without
// announcing it again.

// Message returns one message's details.
func (mb *Mailboxes) Message(key, id string) (Message, bool) {
	for _, m := range mb.List(key) {
		if m.ID == id {
			return m, true
		}
	}
	return Message{}, false
}

// RawFile returns a stored file's bytes: a message's recording (id) or
// the greeting (id "").
func (mb *Mailboxes) RawFile(key, id string) ([]byte, error) {
	name := "greeting.wav"
	if id != "" {
		if !validID(id) {
			return nil, errMailbox
		}
		name = id + ".wav"
	}
	return os.ReadFile(mb.path(key, name))
}

// PutRawFile stores a recording (id) or greeting (id "") from another
// node; nil data removes it.
func (mb *Mailboxes) PutRawFile(key, id string, data []byte) error {
	name := "greeting.wav"
	if id != "" {
		if !validID(id) {
			return errMailbox
		}
		name = id + ".wav"
	}
	p := mb.path(key, name)
	if data == nil {
		err := os.Remove(p)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := os.MkdirAll(mb.path(key), 0o750); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// PutReplicated adds or updates a message from another node.
func (mb *Mailboxes) PutReplicated(key string, m Message) error {
	if !validID(m.ID) {
		return errMailbox
	}
	mb.mu.Lock()
	msgs := mb.loadLocked(key)
	found := false
	for i := range msgs {
		if msgs[i].ID == m.ID {
			msgs[i], found = m, true
		}
	}
	if !found {
		msgs = append(msgs, m)
	}
	err := mb.saveLocked(key, msgs)
	mb.mu.Unlock()
	if err == nil {
		mb.changed(key)
	}
	return err
}

// DeleteReplicated removes a message deleted on another node.
func (mb *Mailboxes) DeleteReplicated(key, id string) error {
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
	_ = os.Remove(mb.path(key, id+".wav"))
	var err error
	if found {
		err = mb.saveLocked(key, out)
	}
	mb.mu.Unlock()
	if found {
		mb.changed(key)
	}
	return err
}
