package app

import (
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// A handler admitted before the sockets close can be finishing a BYE
// after the transport has stopped. Its CDR must still reach the writer.
type delayedBye struct {
	txn.RequestHandler
	started, release, finished chan struct{}
	end                        func()
}

func (h delayedBye) HandleRequest(*txn.ServerTx) {
	close(h.started)
	<-h.release
	h.end()
	close(h.finished)
}
func TestCDRAdmittedByeAtShutdown(t *testing.T) {
	a, dst := compatProbeNode(t, time.Second)
	c := compatSocket(t)
	id := sip.NewCallID("")
	b, _ := compatOptions(c, dst, id)
	m, err := sip.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	m.Method = sip.MethodBye
	m.Set(sip.HdrCSeq, "2 BYE")
	m.Set(sip.HdrTo, m.Get(sip.HdrTo)+";tag="+sip.NewTag())
	m.Recv = &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort(c.LocalAddr().String()), Local: dst, Socket: a.TM.Listeners()[0]}
	key := "test:" + id
	owner := a.Calls.Start(&calls.Call{Key: key, CallID: id, Function: "scscf"})
	a.Calls.Answer(key, m.ToTag())
	h := delayedBye{started: make(chan struct{}), release: make(chan struct{}), finished: make(chan struct{}),
		end: func() { a.Calls.EndOwned(key, owner, 200, "OK", "caller") }}
	a.TL.Receive(h, m)
	select {
	case <-h.started:
	case <-time.After(2 * time.Second):
		close(h.release)
		t.Fatal("request not admitted")
	}
	closed := make(chan struct{})
	go func() { a.Close(); close(closed) }()
	eventuallyApp(t, "signalling sockets closed", func() bool { return len(a.TM.Listeners()) == 0 })
	select {
	case <-closed:
	case <-time.After(20 * time.Millisecond):
	}
	close(h.release)
	for _, ch := range []chan struct{}{h.finished, closed} {
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatal("shutdown stalled")
		}
	}
	stats := a.Calls.Stats()
	if stats.Written != 1 || stats.Pending != 0 || stats.Dropped != 0 || stats.Errors != 0 {
		t.Fatalf("expected one written call record, got %+v", stats)
	}
}
