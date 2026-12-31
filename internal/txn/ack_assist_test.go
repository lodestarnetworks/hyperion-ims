package txn

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

type ackAssistHandler struct {
	ack func()
	bye func()
}

func (h ackAssistHandler) HandleAck(*sip.Message)     { h.ack() }
func (h ackAssistHandler) HandleRequest(st *ServerTx) { st.Terminate(); h.bye() }

func assistedRequest(method, id string) *sip.Message {
	m := request(method, "sip:callee@example.invalid", id)
	m.Set(sip.HdrTo, "<sip:callee@example.invalid>;tag=2")
	return m
}

// Deliberately leave the original worker unscheduled. The following BYE
// must be able to run the ACK and still keep its own deadline if it blocks.
func TestACKAssist(t *testing.T) {
	for _, tc := range []string{"ready", "stalled", "retry", "panic"} {
		t.Run(tc, func(t *testing.T) {
			l := NewLayer(transport.NewManager(nil), nil)
			defer l.TM.Close()
			m := assistedRequest(sip.MethodAck, "test")
			started, bye, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()
			var calls atomic.Int32
			a := l.acks.enqueue(m, func() {
				calls.Add(1)
				close(started)
				switch tc {
				case "stalled":
					<-release
				case "retry":
					l.DispatchAck(m, func() { calls.Add(1); <-release })
				case "panic":
					panic("simulated handler failure")
				}
			})
			began := time.Now()
			l.Receive(ackAssistHandler{bye: func() { close(bye) }}, assistedRequest(sip.MethodBye, "test"))
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("queued ACK never started")
			}
			if tc == "retry" {
				select {
				case <-bye:
					t.Fatal("BYE overtook retry")
				case <-time.After(40 * time.Millisecond):
				}
				unblock()
			}
			select {
			case <-bye:
			case <-time.After(2 * time.Second):
				t.Fatal("ACK stalled the BYE")
			}
			if tc == "stalled" {
				if elapsed := time.Since(began); elapsed < ackWait || elapsed > 900*time.Millisecond {
					t.Fatalf("unexpected wait %s", elapsed)
				}
				if l.Stats.ACKWaitExpired.Load() != 1 || l.PendingACKs() != 1 {
					t.Fatal("stalled handler missing from counts")
				}
				unblock()
			} else if l.Stats.ACKWaitExpired.Load() != 0 {
				t.Fatal("spurious timeout")
			}
			select {
			case <-a.over:
			case <-time.After(time.Second):
				t.Fatal("handler group leaked")
			}
			want := int32(1)
			if tc == "retry" {
				want = 2
			}
			for until := time.Now().Add(time.Second); l.Handling(); time.Sleep(time.Millisecond) {
				if time.Now().After(until) {
					t.Fatal("request handler slot leaked")
				}
			}
			if l.acks.take(a) != nil || calls.Load() != want || l.PendingACKs() != 0 || l.acks.before(m) != nil {
				t.Fatal("late worker repeated an ACK or retained work")
			}
		})
	}
}

// Many workers can arrive for one sender. Each callback is run once,
// including when another call reuses that sender key after completion.
func TestACKAssistConcurrent(t *testing.T) {
	l := NewLayer(transport.NewManager(nil), nil)
	defer l.TM.Close()
	m := assistedRequest(sip.MethodAck, "same-call")
	var prev *acksOf
	for range 3 {
		var jobs [64]atomic.Int32
		var a *acksOf
		for i := range jobs {
			a = l.acks.enqueue(m, func() { jobs[i].Add(1) })
		}
		if prev != nil && l.acks.take(prev) != nil {
			t.Fatal("old worker took an ACK from a later group")
		}
		if l.acks.before(m) != a || l.PendingACKs() != int64(len(jobs)) {
			t.Fatal("wrong group")
		}
		var wg sync.WaitGroup
		for range 3 * len(jobs) {
			wg.Go(func() {
				if run := l.acks.take(a); run != nil {
					run()
				}
			})
		}
		wg.Wait()
		for i := range jobs {
			if n := jobs[i].Load(); n != 1 {
				t.Fatalf("callback %d ran %d times", i, n)
			}
		}
		select {
		case <-a.over:
		default:
			t.Fatal("completion missing")
		}
		if l.PendingACKs() != 0 {
			t.Fatal("busy after all workers stopped")
		}
		prev = a
	}
}

func TestACKAssistLocalBurst(t *testing.T) {
	l := NewLayer(transport.NewManager(nil), nil)
	defer l.TM.Close()
	var parked []*acksOf
	for i := range localACKBurst {
		parked = append(parked, l.acks.enqueue(assistedRequest(sip.MethodAck, fmt.Sprint(i)), func() {}))
	}
	for _, local := range []bool{false, true} {
		ack := assistedRequest(sip.MethodAck, fmt.Sprint("local-", local))
		ack.Recv.Loopback = local
		done := make(chan struct{})
		l.Receive(ackAssistHandler{ack: func() { close(done) }}, ack)
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("other call blocked")
		}
		if (l.Stats.ACKYields.Load() == 1) != local {
			t.Fatal("yield should only happen on local delivery")
		}
	}
	var blocked []func()
	for _, g := range parked {
		blocked = append(blocked, l.acks.take(g))
	}
	if l.acks.congested() {
		t.Fatal("already started ACKs caused a scheduling yield")
	}
	for _, run := range blocked {
		run()
	}
}

// The recipient may hang up while one ACK is running and the next is
// still queued. Retire both without affecting a fork or a subsequent ACK.
func TestACKAssistRetirement(t *testing.T) {
	l := NewLayer(transport.NewManager(nil), nil)
	defer l.TM.Close()
	ack := func(id string) *sip.Message { return assistedRequest(sip.MethodAck, id) }
	running, queued, fork, unrelated := ack("a"), ack("a"), ack("a"), ack("b")
	fork.Set(sip.HdrTo, "<sip:fork@example.invalid>;tag=3")
	a := l.acks.enqueue(running, func() {})
	finish := l.acks.take(a)
	l.acks.enqueue(queued, func() {})
	l.acks.enqueue(fork, func() {})
	b := l.acks.enqueue(unrelated, func() {})
	bye := assistedRequest(sip.MethodBye, "a")
	bye.Set(sip.HdrFrom, "<sip:callee@example.invalid>;tag=2")
	bye.Set(sip.HdrTo, "<sip:sender@example.invalid>;tag=1")
	st := &ServerTx{l: l, Req: bye}
	st.RetireACKs()
	if !l.ACKRetired(running) || !l.ACKRetired(queued) || l.ACKRetired(fork) || l.ACKRetired(unrelated) {
		t.Fatal("reverse hang-up did not retire exactly the ending dialog")
	}
	next := ack("a")
	l.acks.enqueue(next, func() {})
	if l.ACKRetired(next) {
		t.Fatal("a new ACK inherited the retirement of an earlier one")
	}
	l.acks.take(a)()
	if l.ACKRetired(queued) || !l.ACKRetired(running) {
		t.Fatal("out-of-order completion removed the wrong entry")
	}
	finish()
	l.acks.take(a)()
	l.acks.take(a)()
	l.acks.take(b)()
	if l.ACKRetired(running) || l.PendingACKs() != 0 || len(l.acks.m) != 0 || l.acks.queued != 0 {
		t.Fatal("outstanding ACK state retained after completion")
	}
}
