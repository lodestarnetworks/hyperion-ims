package proxy

import (
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// The ACK of a 2xx has no answer and no transaction: nothing here sends it
// again. One that goes to a node of the cluster as that node stops is lost for
// good. The answerer repeats its 2xx, but through the node that has gone, so the
// caller never hears of it, and after 32 s the answerer gives the call up (RFC
// 3261 §13.3.1.4). The last ACK of each call that has just gone to another node is
// therefore remembered as it came. When that node turns out to have stopped, the
// ACK is dealt with once more, by what is known then: the way may lead past other
// functions of that node as well.

// maxAcks is how many ACKs are remembered at most: the oldest go first.
const maxAcks = 10000

// ackMemory holds the last ACK to another node of each dialog.
type ackMemory struct {
	keep atomic.Int64 // for how long, 0: not at all

	mu sync.Mutex
	// By Call-ID. From time to time fresh becomes older, and what was older is
	// forgotten.
	fresh, older map[string][]sentAck
	since        time.Time // when fresh began
	count        int       // in fresh
}

type sentAck struct {
	node *Node
	in   *sip.Message // as it came
	// out is the ACK as it went on, if this node changed its body (nil: it did
	// not).
	out *sip.Message
	dst netip.AddrPort // zero while a retry is in flight
	at  time.Time
}

type ackAttempt uint8

const (
	firstAck    ackAttempt = iota
	replayedAck            // AcksAgain
	lastAck                // the last choice of next hop went away
)

// KeepAcks has ACKs to other nodes of the core remembered for d (0: not at all).
func (e *Engine) KeepAcks(d time.Duration) { e.acks.keep.Store(int64(d)) }

// AcksAgain deals once more with those of the remembered ACKs that are lost, as
// the caller sees it from where each went and when. in is the ACK as it came. It
// returns how many there were.
func (e *Engine) AcksAgain(lost func(dst netip.AddrPort, at time.Time, in *sip.Message) bool) int {
	return e.acks.replay(lost)
}

// retryLast registers the final attempt before a hang-up can forget it.
// Dispatch only queues work, as in replay.
func (k *ackMemory) retryLast(a *Ack) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.keep.Load() > 0 {
		x := sentAck{node: a.Node, in: a.In, at: time.Now()}
		if a.Node.E.TL.ACKRetired(a.In) {
			return
		}
		if a.attempt == firstAck {
			k.remember(x)
		} else if !k.pending(x) {
			return
		}
	}
	a.Node.E.TL.DispatchAck(a.In, func() { a.Node.handleAck(a.In, a.before, lastAck) })
}

// A retry may only replace its own pending entry. A BYE or a newer
// answer may already have removed it.
func (k *ackMemory) pending(x sentAck) bool {
	id := x.in.CallID()
	match := func(y sentAck) bool {
		return !y.dst.IsValid() && y.node == x.node && y.in == x.in
	}
	return slices.ContainsFunc(k.fresh[id], match) || slices.ContainsFunc(k.older[id], match)
}

func (k *ackMemory) add(x sentAck, attempt ackAttempt) {
	k.mu.Lock()
	defer k.mu.Unlock()
	// An initial forward can outlive the bounded wait just like a retry.
	if x.node.E.TL.ACKRetired(x.in) || attempt != firstAck && !k.pending(x) {
		return
	}
	k.remember(x)
}

func (k *ackMemory) remember(x sentAck) {
	id := x.in.CallID()
	if x.at.Sub(k.since) > time.Duration(k.keep.Load()) || k.count >= maxAcks/2 {
		k.older, k.fresh, k.since, k.count = k.fresh, map[string][]sentAck{}, x.at, 0
	}
	k.drop(id, func(y sentAck) bool { return y.node == x.node && y.in.ToTag() == x.in.ToTag() })
	k.fresh[id] = append(k.fresh[id], x)
	k.count++
}

// hungUp forgets the ACKs of a dialog that a BYE ends. The BYE settles its answer
// too, and a core that no longer has the call would pass an ACK on with a wrong
// number.
func (k *ackMemory) hungUp(st *txn.ServerTx) {
	if k.keep.Load() == 0 {
		return
	}
	bye := st.Req
	from, to := bye.FromTag(), bye.ToTag()
	drop := func() {
		st.RetireACKs()
		k.drop(bye.CallID(), func(x sentAck) bool {
			f, t := x.in.FromTag(), x.in.ToTag()
			return f == from && t == to || f == to && t == from
		})
	}
	// Either the BYE wins this lock and there is nothing to replay, or a
	// replay has been registered. It may have started after the BYE entered
	// the transaction layer. Never wait under the lock needed by add.
	wait := func() func() {
		k.mu.Lock()
		defer k.mu.Unlock()
		drop()
		return st.PendingAcks()
	}()
	if wait != nil {
		wait()
		k.mu.Lock()
		defer k.mu.Unlock()
		drop() // the replay may have remembered its new destination
	}
}

// drop forgets those ACKs of a call that f picks. The caller holds the lock.
func (k *ackMemory) drop(id string, f func(sentAck) bool) {
	for _, m := range []map[string][]sentAck{k.fresh, k.older} {
		if left := slices.DeleteFunc(m[id], f); len(left) > 0 {
			m[id] = left
		} else {
			delete(m, id)
		}
	}
}

// replay registers each lost ACK before a racing hang-up can forget it.
// Dispatch only queues the work. The handler runs on a separate worker.
func (k *ackMemory) replay(f func(dst netip.AddrPort, at time.Time, in *sip.Message) bool) (count int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	since := time.Now().Add(-time.Duration(k.keep.Load()))
	for _, m := range []map[string][]sentAck{k.older, k.fresh} {
		for id, list := range m {
			list = slices.DeleteFunc(list, func(x sentAck) bool { return x.at.Before(since) })
			if len(list) == 0 {
				delete(m, id)
				continue
			}
			m[id] = list
			for i, x := range list {
				if !x.dst.IsValid() || !f(x.dst, x.at, x.in) {
					continue
				}
				list[i].dst = netip.AddrPort{}
				x.node.E.TL.DispatchAck(x.in, func() { x.node.handleAck(x.in, x.out, replayedAck) })
				count++
			}
		}
	}
	return count
}
