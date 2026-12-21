package accounts

import (
	"slices"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

func (b *Binding) live(now time.Time) bool {
	return b.Expires.After(now) && (b.flow == nil || !b.flow.Closed())
}

// One watcher per registered connection, shared by all refreshes and accounts.
// The exact connection distinguishes reconnects that reuse the same Contact.
func (a *Accounts) trackFlowLocked(flow *transport.Conn, user string) {
	if a.flowUsers == nil {
		a.flowUsers = make(map[*transport.Conn]map[string]bool)
	}
	if users, ok := a.flowUsers[flow]; ok {
		users[user] = true
		return
	}
	a.flowUsers[flow] = map[string]bool{user: true}
	go func() {
		select {
		case <-flow.Done():
			a.flowClosed(flow)
		case <-a.stop:
		}
	}()
}

func (a *Accounts) flowClosed(flow *transport.Conn) {
	var changed []string
	a.mu.Lock()
	for user := range a.flowUsers[flow] {
		bs := a.binds[user]
		keep := slices.DeleteFunc(bs, func(b *Binding) bool {
			if b.flow != flow {
				return false
			}
			a.unindexBindingLocked(b)
			return true
		})
		if len(keep) == len(bs) {
			continue
		}
		if len(keep) == 0 {
			delete(a.binds, user)
		} else {
			a.binds[user] = keep
		}
		changed = append(changed, user)
	}
	delete(a.flowUsers, flow)
	a.mu.Unlock()
	if len(changed) != 0 {
		a.changed()
		for _, user := range changed {
			if f := a.OnBindings; f != nil {
				f(user)
			}
		}
	}
}
