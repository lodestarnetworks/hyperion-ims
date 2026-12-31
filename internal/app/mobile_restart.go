package app

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/statefile"
)

// A clean, coordinated stop of a fixed pair can leave two complementary
// receipts for ONE ownership turn. The standby remembers who it saw. The
// owner authenticates its final snapshot, including an empty one. No phone,
// key, address, clock or count goes in either receipt.
type restartReceipt struct {
	Kind string
	Turn string
	Seal string
}

const restartFile = "pcscf-restart.json"
const restartIdentity = "pcscf-restart.turn"

type mobileRestart struct {
	edge                       *edgePhones
	self, peer, path, identity string
	key                        [32]byte
	prior                      restartReceipt

	// Set before the first ballot. During elections these are guarded by
	// floating.mu. The final checkpoint follows the end of the election loop.
	offer, yielding, running string
	witness, stopped         string
	attempted, unsafe        bool
	resume                   time.Time
}

func (a *App) beginMobileRestart(cfg *config.Config) error {
	path := filepath.Join(cfg.Data.Dir, restartFile)
	identity := filepath.Join(cfg.ClusterDir(), restartIdentity)
	if cfg.Cluster.MobileRestartPeer == "" {
		return retireRestart(path, identity)
	}
	r := a.edge.restart
	a.float.restart = r
	r.identity = identity
	return r.consume(path)
}

// Never send a snapshot from an opt-in lifetime through the legacy loader
// without a check. Let the operator retain the old file for diagnosis.
func retireRestart(path, identity string) error {
	var existing []string
	for _, p := range []string{path, identity} {
		if _, err := os.Lstat(p); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return err
		}
		existing = append(existing, p)
	}
	if len(existing) == 0 {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(path), "pcscf-ues.json"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil && !emptySnapshot(b) {
		return errors.New("before disabling mobile restart, stop both edges and move pcscf-ues.json aside for fresh registrations")
	}
	for _, p := range existing {
		if err := os.Remove(p); err != nil {
			return err
		}
		dir, err := os.Open(filepath.Dir(p))
		if err != nil {
			return err
		}
		err = dir.Sync()
		dir.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func emptySnapshot(b []byte) bool {
	return bytes.Equal(b, []byte("null")) || bytes.Equal(b, []byte("[]"))
}

func (r *mobileRestart) consume(path string) error {
	r.path = path
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	// A crash at any point after this, including before the first claim,
	// cannot replay the previous lifetime's evidence.
	if err := statefile.Replace(path, nil); err != nil {
		return err
	}
	// Keep a second copy alongside the cluster identity. Changing just
	// one directory cannot re-enable a previous pair of receipts.
	if r.identity != "" {
		other, err := os.ReadFile(r.identity)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := statefile.Replace(r.identity, nil); err != nil {
			return err
		}
		if !bytes.Equal(other, b) {
			r.edge.a.Log.Warn("mobile restart directories disagree, discarded saved registrations")
			return nil
		}
	}
	if len(b) == 0 {
		return nil
	}
	var p restartReceipt
	if json.Unmarshal(b, &p) == nil && validTurn(p.Turn) {
		switch p.Kind {
		case "witness":
			if r.receipt("witness", p.Turn, nil) == p {
				r.yielding = p.Turn
				return nil
			}
		case "owner":
			r.prior = p // exact saved bytes checked in accept, before decoding
			return nil
		}
	}
	r.edge.a.Log.Warn("mobile restart receipt rejected")
	return nil
}

func validTurn(s string) bool {
	if len(s) != 32 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (r *mobileRestart) receipt(kind, turn string, snapshot []byte) restartReceipt {
	h := hmac.New(sha256.New, r.key[:])
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%s\x00", r.self, r.peer, r.edge.label(), kind, turn)
	h.Write(snapshot)
	return restartReceipt{kind, turn, hex.EncodeToString(h.Sum(nil))}
}

func (r *mobileRestart) accept(b []byte) bool {
	if p := r.prior; p.Kind == "owner" && r.receipt("owner", p.Turn, b) == p {
		r.offer = p.Turn
		return true
	}
	// No disk registrations are accepted without a verified local receipt.
	return emptySnapshot(b)
}

func (r *mobileRestart) finish(b []byte) {
	if r.unsafe {
		return
	}
	var p restartReceipt
	switch {
	case r.stopped != "":
		p = r.receipt("owner", r.stopped, b)
	case !r.attempted && r.witness != "":
		p = r.receipt("witness", r.witness, nil)
	default:
		return
	}
	data, _ := json.Marshal(p)
	if r.identity != "" {
		if err := statefile.Replace(r.identity, data); err != nil {
			r.edge.a.Log.Warn("mobile restart identity not saved", "err", err)
			return
		}
	}
	if err := statefile.Replace(r.path, data); err != nil {
		r.edge.a.Log.Warn("mobile restart receipt not saved", "err", err)
	}
}

func (r *mobileRestart) signal() string {
	switch {
	case r.unsafe:
		return ""
	case r.running != "":
		return "run." + r.peer + "." + r.running
	case r.offer != "":
		return "offer." + r.peer + "." + r.offer
	case r.yielding != "":
		return "wait." + r.peer + "." + r.yielding
	}
	return ""
}

func (r *mobileRestart) claim(ip netip.Addr, c *failover.Claim) {
	if r == nil || ip != r.edge.at {
		return
	}
	c.Restart = r.signal()
	if r.yielding != "" {
		c.Priority, c.Preempt = failover.LastRank, false
	}
}

// Return the sole matching claim, requiring both halves for a paired edge.
func (r *mobileRestart) single(claims []failover.Claim) (found failover.Claim, overlaps bool) {
	for _, c := range claims {
		if c.Address == r.edge.at.String() {
			if found.Address != "" {
				return failover.Claim{}, true
			}
			found = c
			overlaps = true
		}
	}
	if r.edge.other.IsValid() {
		if overlap, ok := pairedClaims(cluster.Member{Floating: claims}, r.edge.at, r.edge.other); !ok {
			return failover.Claim{}, overlap
		}
	} else if found.Together != "" {
		return failover.Claim{}, true
	}
	return found, overlaps
}

// readyPeer is shared by the console and the election. A one-way link
// (including a member too old to report whom it hears) cannot confirm a stop.
func (r *mobileRestart) readyPeer(m cluster.Member) bool {
	return m.Name == r.peer && m.DirectClaims && m.State == "alive" && !m.Late && !m.Quiet && !m.Confirmed.IsZero() && m.Hears != nil && m.HearsNode(r.self)
}

// vote never authorises taking an address. All normal election, health,
// lease and quorum checks still apply. It can only delay a candidate, or
// discard its own saved phones. In particular no remote file is imported.
func (r *mobileRestart) vote(members []cluster.Member, held bool, ready, now time.Time, lifetime time.Duration) (wait, discard, changed bool) {
	wasUnsafe := r.unsafe
	var peer cluster.Member
	var c failover.Claim
	otherHeld := false
	for _, m := range members {
		if m.Self {
			continue
		}
		x, overlap := r.single(m.Floating)
		if !overlap {
			continue
		}
		if m.Name != r.peer || x.Address == "" || c.Address != "" {
			r.unsafe = true
			continue
		}
		peer, c = m, x
		otherHeld = standing(m) && x.Held
	}
	if held && otherHeld {
		r.unsafe = true
	}
	fresh := r.readyPeer(peer)
	// Only an observer that never campaigned successfully or attempted
	// acquisition in this lifetime can vouch for a departing owner.
	if !r.attempted {
		r.witness = ""
		if otherHeld && fresh && c.Since > 0 {
			if turn, ok := strings.CutPrefix(c.Restart, "run."+r.self+"."); ok && validTurn(turn) {
				r.witness = turn
			}
		}
	}
	if otherHeld {
		r.resume = time.Time{}
	}
	if r.offer == "" && r.yielding == "" {
		return now.Before(r.resume), false, wasUnsafe != r.unsafe
	}
	expired := now.Sub(ready) >= lifetime
	if !r.unsafe && !otherHeld && c.Since == 0 && !expired {
		if r.yielding != "" {
			return true, false, false
		}
		// The observer has to hear THIS offer on a fresh two-way link.
		// A cached, gossiped or one-way promise alone cannot revive a phone.
		seen, _ := r.single(peer.Hears[r.self].Floating)
		ok := fresh && !c.Waiting && c.Priority == failover.LastRank && !c.Preempt &&
			c.Restart == "wait."+r.self+"."+r.offer && seen.Restart == r.signal() && !seen.Held
		return !ok, false, false
	}
	if r.yielding != "" && !otherHeld {
		// Withdraw the promise before competing. Let any last answer sent
		// with it expire, even if this process resumes late or lost the link.
		r.resume = now.Add(lifetime)
	}
	discard = r.offer != ""
	r.offer, r.yielding = "", ""
	return now.Before(r.resume), discard, true
}

func (r *mobileRestart) take() {
	r.attempted = true
	r.offer, r.witness = "", ""
	var id [16]byte
	rand.Read(id[:])
	r.running = hex.EncodeToString(id[:])
}

func (r *mobileRestart) leave(stopping bool) {
	if stopping && !r.unsafe {
		r.stopped = r.running
	}
	r.running = ""
}
