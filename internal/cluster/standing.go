package cluster

import (
	"errors"
	"net"
	"os"
	"slices"
	"syscall"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

// Whether a member that this node has lost has really stopped.
//
// A link that closes says at once that the peer's process has ended, which
// lets a standby take over within milliseconds. But a link can also close
// between two nodes that both go on: a connection reset on the way, a
// broken path between two sites that both reach a third. Taking an address
// over from a node that goes on leaves two holders, and the calls of both
// suffer. So the nodes tell each other whom they hear. A node that has lost
// a member learns from the others' next heartbeats, sent at once when they
// lose it too, whether it is gone. When nobody hears it, all its connections
// may have been reset on the way, so its host is asked as well: one whose
// process has ended refuses the connection.
//
// All of it keeps to one rule. A node that has answered a member's heartbeat
// does not take that member for gone, and lets no other node do so by its word,
// before dead_after has passed since it heard it, unless the member's host says
// that its process has ended. The member, which may hold an address by such
// answers, relies on that for a little less (leaseTime, Member.Leased).

// Heard is what a node says of another member that it takes for alive.
type Heard struct {
	// Ms is how long ago it last heard it.
	Ms int64 `json:"ms"`
	// Floating are its claims on floating addresses. A node that has lost the
	// member knows no newer ones: whether it still holds an address, or could
	// take one.
	Floating []failover.Claim `json:"floating,omitempty"`
	// Said is when the member claimed that, by its own clock (Member.Said).
	Said int64 `json:"said,omitempty"`
	// Unsure: the node has lost its link to the member, and does not know yet
	// whether the member has stopped (openLocked).
	Unsure bool `json:"unsure,omitempty"`
}

// HearsNode reports whether the member takes node for alive, as far as it
// has said. One of an earlier version is taken to, as it does not say.
func (m *Member) HearsNode(node string) bool {
	if m.Hears == nil {
		return true
	}
	h, ok := m.Hears[node]
	return ok && !h.Unsure
}

// leaseTime is how long a member's answer to a heartbeat counts. The member
// has heard this node when the heartbeat went out or later, so it does not
// take it for dead before dead_after has passed since. A node that holds an
// address by a majority of such answers, and looks LeaseCheck later at the
// latest, has let it go by then, whichever way the links between them fail.
func (c *Cluster) leaseTime() time.Duration { return c.opt.DeadAfter - c.opt.Heartbeat/2 }

// pingEvery is how often heartbeats go out. An answer has to be back before
// the one before it stops counting, also where dead_after is short.
func (c *Cluster) pingEvery() time.Duration { return min(c.opt.Heartbeat, c.leaseTime()/3) }

// LeaseCheck is how often a node must look at its majority to let go in
// time, for a given heartbeat.
func LeaseCheck(heartbeat time.Duration) time.Duration {
	return max(heartbeat/4, time.Millisecond)
}

// stamp turns a time into what a heartbeat carries and its answer brings
// back. It follows the steady clock: one set forward or back while the
// heartbeat is on its way changes nothing.
func (c *Cluster) stamp(t time.Time) int64 {
	if c.epoch.IsZero() {
		return t.UnixNano()
	}
	return c.epoch.UnixNano() + int64(t.Sub(c.epoch))
}

// ClaimsStand reports whether this node's claims on floating addresses have not
// lapsed (FloatingUntil): no other node can have taken over what it holds.
func (c *Cluster) ClaimsStand() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.claimed.IsZero() || !time.Now().After(c.claimed)
}

// hurry has a heartbeat go out at once.
func (c *Cluster) hurry() {
	select {
	case c.beat <- struct{}{}:
	default:
	}
}

func (c *Cluster) changed() {
	if f := c.OnChange; f != nil {
		f()
	}
}

// selfNow is this node as it tells the others, with whom it hears.
func (c *Cluster) selfNow() Member {
	m, w := c.selfCopy(), c.word()
	m.Floating, m.Hears, m.Said = w.Floating, w.Hears, w.Said
	return m
}

// word is the part of selfNow that the others go by at once: what this node
// claims, and whom it hears. The answers to heartbeats bring it as well. A holder
// counts on them, so the node that would take over from it has to know no less,
// also while this node's own heartbeats are held up.
func (c *Cluster) word() Member {
	now := time.Now()
	c.mu.RLock()
	defer c.mu.RUnlock()
	m := Member{Name: c.self.Name, Said: c.stamp(now)}
	if c.claimed.IsZero() || !now.After(c.claimed) {
		m.Floating = c.self.Floating
	}
	m.Hears = make(map[string]Heard, len(c.links))
	for name, o := range c.members {
		unsure := c.openLocked(o, now)
		if o.State != "alive" && !unsure {
			continue
		}
		m.Hears[name] = Heard{Ms: max(0, now.Sub(c.lastHeardLocked(o)).Milliseconds()), Floating: o.Floating, Said: o.Said, Unsure: unsure}
	}
	return m
}

// openLocked reports whether it is open if a member that this node has lost has
// stopped: its host has not said so, and dead_after has not passed since this
// node heard it, or since the loss if its host has taken a connection after
// that. A node that was paused heard it long ago, and finds the link closed
// when it goes on: the member's host is asked first, for a heartbeat. c.mu is
// held.
func (c *Cluster) openLocked(m *Member, now time.Time) bool {
	if m.State != "dead" || m.ended {
		return false
	}
	wait := c.opt.Heartbeat
	if m.answered {
		wait = c.opt.DeadAfter
	}
	return now.Sub(m.Seen) < c.opt.DeadAfter || !m.lostAt.IsZero() && now.Sub(m.lostAt) < wait
}

// lastHeardLocked is when anything last came from a member, a heartbeat or
// part of a large frame. c.mu is held.
func (c *Cluster) lastHeardLocked(m *Member) time.Time {
	if l := c.links[m.Name]; l != nil {
		if h := l.heard.Load(); h > 0 && time.Unix(0, h).After(m.Seen) {
			return time.Unix(0, h)
		}
	}
	return m.Seen
}

// sameStanding reports whether two heartbeats of a node claim the same and
// hear the same members, claiming the same.
func sameStanding(a, b *Member) bool {
	if !slices.Equal(a.Floating, b.Floating) || len(a.Hears) != len(b.Hears) {
		return false
	}
	for name, h := range a.Hears {
		o, ok := b.Hears[name]
		if !ok || h.Unsure != o.Unsure || !slices.Equal(h.Floating, o.Floating) {
			return false
		}
	}
	return true
}

// standingLocked fills in what is known of a dead member. c.mu is held.
//
// Its link closed, or nothing came from it for dead_after. Any live member that
// has heard it within dead_after counts, whether that one still hears it or
// does not know what has become of it. When a host vanishes, the nodes heard it
// last at about the same time, and none has to wait for the others.
func (c *Cluster) standingLocked(m *Member, now time.Time) {
	m.Leased = !m.ended && !m.lostAt.IsZero() && now.Sub(m.Confirmed) <= c.leaseTime()
	var last time.Time
	var claims []failover.Claim
	var said int64
	for _, o := range c.members {
		if o.State != "alive" || o.Hears == nil {
			continue
		}
		h, ok := o.Hears[m.Name]
		if !ok {
			continue
		}
		at := o.told.Add(-time.Duration(h.Ms) * time.Millisecond)
		if now.Sub(at) >= c.opt.DeadAfter {
			continue // it takes it for dead by now as well
		}
		if m.ended && (h.Unsure || !o.told.After(m.gone) && now.Sub(m.gone) > c.opt.Heartbeat*3/2) {
			continue // this node knows more, or the other has not spoken since: it may have stopped as well
		}
		m.HeardBy = append(m.HeardBy, o.Name)
		if at.After(last) {
			last, claims, said = at, h.Floating, h.Said
		}
	}
	if len(m.HeardBy) > 0 {
		slices.Sort(m.HeardBy)
		if last.After(m.Seen) && said >= m.Said {
			// What it claims by now is for those who hear it to say. This
			// node may never have heard it, if it has just started.
			m.Floating, m.Said = slices.Clone(claims), said
		}
		return
	}
	m.Unsure = c.openLocked(m, now)
}

// latestLocked gives a member the claims that it has made last, whoever has heard
// them. A path that breaks, or a message held up on its way, can leave this node
// with what the member claimed before it took an address, or gave it up. c.mu is
// held.
func (c *Cluster) latestLocked(m *Member) {
	for _, o := range c.members {
		if o.State != "alive" || o.Name == m.Name {
			continue
		}
		if h, ok := o.Hears[m.Name]; ok && h.Said > m.Said {
			m.Said, m.Floating = h.Said, slices.Clone(h.Floating)
		}
	}
}

// noteClaimsLocked keeps proof separate from membership liveness. A
// member can be alive on a replacement connection, or its last answer
// can predate a change to its address claim. Neither confirms a restart.
// The local ping and its echo use this node's own monotonic stamps.
func (c *Cluster) noteClaimsLocked(l *link, f *Frame, old, next *Member) {
	if !slices.ContainsFunc(next.Floating, func(x failover.Claim) bool { return x.Restart != "" }) {
		l.claimReply = 0
		return
	}
	h, ok := next.Hears[c.self.Name]
	now := c.stamp(next.Seen)
	if next.Said <= 0 || !ok || h.Unsure || h.Ms < 0 || h.Ms > (c.opt.DeadAfter/2).Milliseconds() ||
		h.Said <= 0 || h.Said > now || len(h.Floating) == 0 || !slices.Equal(h.Floating, c.self.Floating) {
		l.claimReply = 0
		return
	}
	if !slices.Equal(old.Floating, next.Floating) || !old.Started.Equal(next.Started) || h.Said < l.claimReply {
		l.claimReply = 0
	}
	if f.T == "pong" && f.Sent > 0 && h.Said >= f.Sent && l.claimPing.CompareAndSwap(f.Sent, 0) {
		l.claimReply = f.Sent
	}
}

// directClaimsLocked is called only for a snapshot whose claims have
// not been replaced by latestLocked. c.mu is held.
func (c *Cluster) directClaimsLocked(m *Member, now time.Time) bool {
	if m.State != "alive" || m.Late || m.Quiet || (!c.claimed.IsZero() && now.After(c.claimed)) {
		return false
	}
	l := c.links[m.Name]
	if l == nil || l.claimReply <= 0 || l.claimReply < c.claimsSince {
		return false
	}
	select {
	case <-l.quit:
		return false
	default:
	}
	age := time.Duration(c.stamp(now) - l.claimReply)
	return age >= 0 && age <= c.opt.DeadAfter/2
}

// probe asks the host of a member whose link closed whether the member is
// still there. One whose process has ended refuses the connection. One that
// takes it still runs, and has dead_after to link up again. No answer says
// nothing: it is asked again.
//
// A process that is ending takes connections until its last socket has closed,
// which with thousands of them is some time after its links. The connection
// that it took then closes as well, and its host is asked again, soon: calls
// have no audio until the address moves.
func (c *Cluster) probe(m Member) {
	if m.Addr == "" || c.stopped.Load() {
		return
	}
	until := m.lostAt.Add(c.opt.DeadAfter)
	for pause := 10 * time.Millisecond; ; pause = min(2*pause, 25*time.Millisecond) {
		nc, err := net.DialTimeout("tcp", m.Addr, c.opt.Heartbeat)
		refused := errors.Is(err, syscall.ECONNREFUSED)
		open := c.settleLoss(m, refused, err == nil)
		if nc != nil {
			// It waits for this node to begin, and closes when it ends. This
			// connection counts at the member as one that has not proved itself.
			// Each loss of a link that comes and goes would keep one there, until
			// the member takes no more, the next link included: it closes soon
			// after the member is back.
			for open && time.Now().Before(until) {
				_ = nc.SetReadDeadline(time.Now().Add(probeLook))
				if _, err := nc.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
					break
				}
				open = c.settleLoss(m, false, true)
			}
			nc.Close()
		}
		if !open {
			return
		}
		if refused || !time.Now().Before(until) {
			c.hurry() // the others go by this node's word
			c.changed()
			return
		}
		if !c.sleep(pause) {
			return
		}
	}
}

// probeLook is how often a probe looks whether the member is back.
const probeLook = 100 * time.Millisecond

// settleLoss records what a probe found of a loss, unless the member has
// been back since.
func (c *Cluster) settleLoss(m Member, stopped, answered bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	cur := c.members[m.Name]
	if cur == nil || cur.State != "dead" || !cur.lostAt.Equal(m.lostAt) {
		return false
	}
	cur.answered, cur.ended = cur.answered || answered, stopped
	return true
}
