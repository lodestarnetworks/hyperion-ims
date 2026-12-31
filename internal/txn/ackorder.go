package txn

import (
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/gopool"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// ackOrder keeps the ACK of a 2xx ahead of what its sender sends after it. Every
// message is dealt with on a goroutine of its own, and a BYE right behind an ACK, as
// that of a caller who has given up when the answer comes, would overtake it now and
// then: the functions on the way let the call go with the BYE, and the ACK would find
// nothing to go by. The answerer never gets it then, and goes on repeating its answer.
//
// An ACK has no answer that says when it has been dealt with, so it is noted here
// for as long as that takes, in any function of this process.
type ackOrder struct {
	busy   atomic.Int64 // how many there are
	mu     sync.Mutex
	queued int                // still waiting for a worker, under mu
	m      map[string]*acksOf // by call and sender
}

// acksOf are the ACKs of one sender in a call that are being dealt with.
type acksOf struct {
	over chan struct{} // closed when there is none left
	// Workers can finish in any order. Keep each admitted job until it
	// finishes, so a BYE can retire it even before the worker starts.
	first, pending, last *ackJob // guarded by ackOrder.mu
}

type ackJob struct {
	run        func()
	in         *sip.Message
	to         string
	retired    *atomic.Bool
	prev, next *ackJob
}

// ackWait is how long a request waits for the ACK before it: an ACK can be held up
// by the resolution of its next hop.
const ackWait = 500 * time.Millisecond

// localACKBurst is a scheduling hint, never a limit on admission. In
// simultaneous local call bursts larger backlogs let the sender run
// hundreds of handlers ahead of its first waiting acknowledgement.
const localACKBurst = 48

func senderOf(m *sip.Message) string { return m.CallID() + "\x00" + m.FromTag() }

// enqueue publishes each ACK and its callback together before admitting
// another message from the same sender. The queue belongs to this group.
func (o *ackOrder) enqueue(m *sip.Message, handle func()) *acksOf {
	key, to := senderOf(m), m.ToTag()
	o.busy.Add(1)
	o.mu.Lock()
	defer o.mu.Unlock()
	a := o.m[key]
	if a == nil {
		if o.m == nil {
			o.m = map[string]*acksOf{}
		}
		a = &acksOf{over: make(chan struct{})}
		o.m[key] = a
	}
	o.queued++
	task := &ackJob{prev: a.last, in: m, to: to, retired: m.ACKRetired}
	task.run = func() {
		defer o.finish(key, a, task)
		handle()
	}
	if a.pending == nil {
		a.pending = task
	}
	if a.last == nil {
		a.first = task
	} else {
		a.last.next = task
	}
	a.last = task
	return a
}

// take transfers one unstarted handler to a worker. A worker scheduled
// before the transfer can still run but cannot repeat the handler.
func (o *ackOrder) take(a *acksOf) func() {
	o.mu.Lock()
	defer o.mu.Unlock()
	j := a.pending
	if j == nil {
		return nil
	}
	o.queued--
	a.pending = j.next
	run := j.run
	j.run = nil
	return run
}

func (o *ackOrder) finish(key string, a *acksOf, j *ackJob) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.busy.Add(-1)
	if j.prev == nil {
		a.first = j.next
	} else {
		j.prev.next = j.next
	}
	if j.next == nil {
		a.last = j.prev
	} else {
		j.next.prev = j.prev
	}
	if a.first == nil {
		delete(o.m, key)
		close(a.over)
	}
}

// RetireACKs prevents an ACK still being handled for this dialog from
// becoming eligible for replay after hang-up. Only outstanding callbacks
// are marked, with no history retained when they finish. A different
// answer to the same call stays eligible.
func (st *ServerTx) RetireACKs() {
	o := &st.l.acks
	if o.busy.Load() == 0 {
		return
	}
	id, from, to := st.Req.CallID(), st.Req.FromTag(), st.Req.ToTag()
	o.mu.Lock()
	defer o.mu.Unlock()
	retire := func(sender, recipient string) {
		if a := o.m[id+"\x00"+sender]; a != nil {
			for j := a.first; j != nil; j = j.next {
				if j.to == recipient {
					j.retirement().Store(true)
				}
			}
		}
	}
	retire(from, to)
	retire(to, from)
}

// Allocate a shared flag only for a local handoff or hang-up. A clone
// must not keep the rest of this job or its neighbours alive.
func (j *ackJob) retirement() *atomic.Bool {
	if j.retired == nil {
		j.retired = new(atomic.Bool)
	}
	return j.retired
}

// find requires o.mu. A new ACK may carry the same tags as an old one.
func (o *ackOrder) find(m *sip.Message) *ackJob {
	if a := o.m[senderOf(m)]; a != nil {
		for j := a.first; j != nil; j = j.next {
			if j.in == m {
				return j
			}
		}
	}
	return nil
}

// LinkACK lets a local copy inherit the hang-up decision even when
// delivery crosses the end of the original handler.
func (l *Layer) LinkACK(in, out *sip.Message) {
	o := &l.acks
	o.mu.Lock()
	defer o.mu.Unlock()
	if j := o.find(in); j != nil {
		out.ACKRetired = j.retirement()
	}
}

// ACKRetired reports whether a BYE overtook this exact ACK. The proxy
// serialises this check and RetireACKs with insertion into its replay cache.
func (l *Layer) ACKRetired(m *sip.Message) bool {
	o := &l.acks
	if o.busy.Load() == 0 {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	j := o.find(m)
	return j != nil && j.retired != nil && j.retired.Load()
}

// before returns what a request has to wait for: the ACKs of its sender in the same
// call that came before it. It is nil for none.
func (o *ackOrder) before(m *sip.Message) *acksOf {
	if o.busy.Load() == 0 || m.ToTag() == "" {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.m[senderOf(m)]
}

// A slow downstream hop alone must not cause local senders to yield.
// Look for another runnable ACK besides the one just submitted.
func (o *ackOrder) congested() bool {
	if o.busy.Load() < localACKBurst {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.queued > 1
}

// DispatchAck registers an end-to-end ACK before queuing its handler. A
// retry must join the same group before its previous attempt can leave it.
func (l *Layer) DispatchAck(m *sip.Message, handle func()) {
	a := l.acks.enqueue(m, handle)
	gopool.Default.Go(func() {
		if run := l.acks.take(a); run != nil {
			run()
		}
	})
}

// PendingAcks snapshots the ACKs still in flight for this request's sender.
// A proxy can take this snapshot while forgetting a dialog, then wait outside
// its lock for a replay selected since admission. Never grant a second wait.
func (st *ServerTx) PendingAcks() func() {
	acks := st.l.acks.before(st.Req)
	if acks == nil {
		return nil
	}
	return func() {
		if left := time.Until(st.created.Add(ackWait)); left > 0 {
			st.l.awaitACKs(acks.over, left)
		}
	}
}

// PendingACKs includes queued and running handlers across the layer.
func (l *Layer) PendingACKs() int64 { return l.acks.busy.Load() }

// awaitACKs records an expiry only if the clock won and the group is
// still open. No second budget is granted to a late replay.
func (l *Layer) awaitACKs(acks <-chan struct{}, budget time.Duration) {
	if budget > 0 {
		t := time.NewTimer(budget)
		defer t.Stop()
		select {
		case <-acks:
			return
		case <-t.C:
		}
	}
	select {
	case <-acks:
	default:
		l.Stats.ACKWaitExpired.Add(1)
	}
}
