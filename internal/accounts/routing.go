package accounts

import (
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
)

// A UDP phone retrying against another registrar can keep its socket,
// Contact and registration Call-ID. CSeq orders only that exact identity.
// TCP, TLS and other connection-oriented contacts use their original flow.
type udpIdentity struct {
	user, contact, received, callID, listener string
}

func (b *Binding) udpIdentity(user string) (udpIdentity, bool) {
	if b.User != user || user == "" || b.flow != nil || !strings.EqualFold(b.Proto, "UDP") ||
		b.CallID == "" || b.Contact == "" || b.Listener == "" || b.CSeq == 0 || b.CSeq >= 1<<31 {
		return udpIdentity{}, false
	}
	src, err := netip.ParseAddrPort(b.Received)
	if err != nil || src.Port() == 0 || src.Addr().IsUnspecified() {
		return udpIdentity{}, false
	}
	return udpIdentity{user, b.Contact, b.Received, b.CallID, b.Listener}, true
}

// CallTargets returns this account's local phones and the SIP URIs of
// peers whose phones should ring. A rebooted registrar can legitimately
// restore the older copy of a UDP registration that migrated in its absence.
// Keep that copy for recovery, but don't ring it twice while the newer
// registration is reachable. Never compare unrelated registration dialogs.
func (a *Accounts) CallTargets(user string) ([]Binding, []string) {
	if user == "" {
		return nil, nil
	}
	resolve := a.PeerURI
	if resolve == nil {
		return a.Bindings(user), nil
	}
	type peer struct {
		node, uri string
		rows      []Binding
	}
	// The registrar's lock is let go by a deferred call, as in Bindings: a
	// panic while the bindings are walked must not leave it held.
	now, local, peers := func() (now time.Time, local []Binding, peers []peer) {
		a.mu.RLock()
		defer a.mu.RUnlock()
		now = time.Now()
		for _, b := range a.binds[user] {
			if b.live(now) {
				local = append(local, *b)
			}
		}
		for node, rows := range a.remote[user] {
			// SetRemote replaces rather than editing slices. The old snapshot
			// remains immutable after the lock is released.
			peers = append(peers, peer{node: node, rows: rows})
		}
		return now, local, peers
	}()
	// The cluster can call the registrar while applying an update. Resolve
	// membership only after releasing the registrar lock.
	if len(peers) > 1 {
		sort.Slice(peers, func(i, j int) bool { return peers[i].node < peers[j].node })
	}
	if len(local) > 1 {
		sort.Slice(local, func(i, j int) bool { return local[i].Contact < local[j].Contact })
	}
	if len(peers) == 0 {
		return local, nil
	}
	peers = slices.DeleteFunc(peers, func(p peer) bool {
		return !slices.ContainsFunc(p.rows, func(b Binding) bool { return b.User == user && b.live(now) })
	})
	for i := range peers {
		peers[i].uri = resolve(peers[i].node)
	}
	peers = slices.DeleteFunc(peers, func(p peer) bool { return p.uri == "" })
	if len(peers) == 0 {
		return local, nil
	}
	if len(local) == 0 && len(peers) == 1 {
		return nil, []string{peers[0].uri}
	}
	newest := make(map[udpIdentity]uint32)
	observe := func(rows []Binding) {
		for i := range rows {
			b := &rows[i]
			if id, ok := b.udpIdentity(user); ok && b.live(now) && b.CSeq > newest[id] {
				newest[id] = b.CSeq
			}
		}
	}
	observe(local)
	for _, p := range peers {
		observe(p.rows)
	}
	stale := func(b Binding) bool {
		id, ok := b.udpIdentity(user)
		return ok && b.CSeq < newest[id]
	}
	local = slices.DeleteFunc(local, stale)
	var remote []string
	for _, p := range peers {
		if slices.ContainsFunc(p.rows, func(b Binding) bool { return b.User == user && b.live(now) && !stale(b) }) {
			remote = append(remote, p.uri)
		}
	}
	return local, remote
}
