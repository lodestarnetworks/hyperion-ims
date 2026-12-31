package app

import (
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// partingRig is a holder of an address (n2) from which a call rings at a
// carrier, while a node that is preferred for the address (n1) is there. The
// elections are held by hand.
type partingRig struct {
	*App
	vip     netip.Addr
	sock    *transport.Listener
	carrier *ua.Transport
	mu      sync.Mutex
	invite  *sip.Message // the last one the carrier got
	invites int
	cancels int
	silent  bool          // the carrier does not react to a CANCEL
	busy    chan struct{} // requests that come are dealt with when it is closed
}

func (r *partingRig) HandleRequest(*txn.ServerTx) { <-r.busy }
func (r *partingRig) HandleAck(*sip.Message)      {}

func newPartingRig(t *testing.T, wait time.Duration) *partingRig {
	t.Helper()
	saved := setupWait
	setupWait = wait
	t.Cleanup(func() { setupWait = saved })
	(&fakeInterface{}).install(t)
	cfg := floatConfig("n2", 100)
	cfg.Cluster.Floating[0].Address = "127.0.0.2/8"
	r := &partingRig{App: floatApp(t, cfg), vip: netip.MustParseAddr("127.0.0.2"), busy: make(chan struct{})}
	r.TM = transport.NewManager(r.Log)
	t.Cleanup(r.TM.Close)
	r.TL = txn.NewLayer(r.TM, r.Log)
	var err error
	r.sock, err = r.TM.Listen(transport.ListenerConfig{Name: "trunk", Proto: "UDP", Addr: netip.AddrPortFrom(r.vip, 0)}, func(m *sip.Message) { r.TL.Receive(r, m) })
	if err != nil {
		t.Skipf("cannot bind %v: %v", r.vip, err)
	}
	r.carrier, err = ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.carrier.Close)
	r.carrier.SetHandler(func(m *sip.Message) {
		r.mu.Lock()
		defer r.mu.Unlock()
		switch m.Method {
		case sip.MethodInvite:
			r.invite = m
			r.invites++
			r.carrier.Respond(m, 180, "Ringing", "c")
		case sip.MethodCancel:
			if r.cancels++; !r.silent {
				r.carrier.Respond(m, 200, "OK", "c")
				r.carrier.Respond(r.invite, 487, "Request Terminated", "c")
			}
		}
	})
	r.elect("dead", false)
	if !r.float.holds(r.vip) {
		t.Fatal("the address was not taken")
	}
	return r
}

// elect holds an election while the preferred node is alive or dead, and has the
// address as well or not.
func (r *partingRig) elect(state string, held bool) (keeps bool) {
	claim := func(name string, self, held bool, state string, prio int) cluster.Member {
		return cluster.Member{Name: name, Self: self, State: state, Confirmed: time.Now(),
			Floating: []failover.Claim{{Address: r.vip.String(), Priority: prio, Preempt: prio == 200, Held: held}}}
	}
	r.electAmong("n2", []cluster.Member{claim("n2", true, r.float.holds(r.vip), "alive", 100), claim("n1", false, held, state, 200)})
	return r.float.holds(r.vip)
}

// placed is a call from the address: whether it rings, and what becomes of it.
type placed struct {
	rings chan struct{}
	ended chan string
}

func (r *partingRig) place(t *testing.T, number string) *placed {
	t.Helper()
	branch, c := sip.NewBranch(), &placed{rings: make(chan struct{}, 1), ended: make(chan string, 1)}
	m := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:" + number + "@" + r.carrier.Local().String(), Headers: []sip.Header{
		{Name: sip.HdrVia, Value: sip.FormatVia("UDP", r.vip.String(), r.sock.Port(), branch, false)}, {Name: sip.HdrFrom, Value: "<sip:a@x>;tag=1"},
		{Name: sip.HdrTo, Value: "<sip:b@x>"}, {Name: sip.HdrCallID, Value: branch}, {Name: sip.HdrCSeq, Value: "1 INVITE"}}}
	if _, err := r.TL.Send(m, branch, r.sock, transport.Target{Proto: "UDP", Addr: r.carrier.Local()}, txn.ClientEvents{
		Response: func(_ *txn.ClientTx, resp *sip.Message) {
			if resp.StatusCode >= 200 {
				c.ended <- strconv.Itoa(resp.StatusCode)
			} else {
				c.rings <- struct{}{}
			}
		},
		Failure: func(*txn.ClientTx, error) { c.ended <- "given up" },
	}); err != nil {
		t.Fatal(err)
	}
	return c
}

// ring places a call and waits until it rings.
func (r *partingRig) ring(t *testing.T, number string) *placed {
	t.Helper()
	c := r.place(t, number)
	select {
	case <-c.rings:
	case <-time.After(3 * time.Second):
		t.Fatal("it does not ring")
	}
	return c
}

func (c *placed) outcome(t *testing.T) string {
	t.Helper()
	select {
	case s := <-c.ended:
		return s
	case <-time.After(3 * time.Second):
		t.Fatal("nothing became of the call")
		return ""
	}
}

// TestPreferredNodeWaitsForCallsInSetup: nothing has failed when an address goes
// back to the node that is preferred for it, and a call that rings there need not
// be lost. The holder keeps the address until the call is answered, and for the
// moment in which it deals with the answer.
func TestPreferredNodeWaitsForCallsInSetup(t *testing.T) {
	r := newPartingRig(t, time.Minute)
	call := r.ring(t, "442079460000")
	for range 3 {
		if !r.elect("alive", false) {
			t.Fatal("the address was given up while a call rang there")
		}
	}
	r.mu.Lock()
	r.carrier.Respond(r.invite, 200, "OK", "c")
	r.mu.Unlock()
	got := call.outcome(t)
	r.mu.Lock()
	if got != "200" || r.cancels != 0 {
		t.Errorf("the call got %s, and %d CANCELs went out", got, r.cancels)
	}
	r.mu.Unlock()
	if !r.elect("alive", false) {
		t.Error("the address was given up in the moment of the answer")
	}
	for begun := time.Now(); r.elect("alive", false); time.Sleep(10 * time.Millisecond) {
		if time.Since(begun) > 2*time.Second {
			t.Fatal("the address was kept with no call left to wait for")
		}
	}
}

// TestCallsInSetupEndBeforeTheAddressMoves: the holder does not wait for ever. It
// ends what still rings, while it can tell the carrier from the address, and then
// gives the address up. One that is silent is not waited for. Where calls come all
// the time, none begins in that moment: it would be lost. When this node has the
// address again, calls go on.
func TestCallsInSetupEndBeforeTheAddressMoves(t *testing.T) {
	for _, silent := range []bool{false, true} {
		r := newPartingRig(t, 100*time.Millisecond)
		r.mu.Lock()
		r.silent = silent
		r.mu.Unlock()
		call := r.ring(t, "442079460000")
		var late *placed
		begun := time.Now()
		for r.elect("alive", false) {
			if time.Since(begun) > 3*time.Second {
				t.Fatal("the address is never given up")
			}
			if late == nil && !r.float.parting[r.vip].ended.IsZero() {
				late = r.place(t, "442079460000")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if took := time.Since(begun); took < setupWait || took > setupWait+setupsEnd+time.Second {
			t.Errorf("silent %v: given up after %v", silent, took)
		}
		want := map[bool]string{false: "487", true: "given up"}[silent]
		if got := call.outcome(t); got != want {
			t.Errorf("silent %v: the call was %s, want %s", silent, got, want)
		}
		if late == nil {
			t.Errorf("silent %v: the address went before the calls had ended", silent)
		} else if got := late.outcome(t); got != "given up" {
			t.Errorf("silent %v: a call that came in the last moment was %s", silent, got)
		}
		r.mu.Lock()
		if r.cancels == 0 || r.invites != 1 {
			t.Errorf("silent %v: the carrier got %d calls and %d CANCELs", silent, r.invites, r.cancels)
		}
		r.mu.Unlock()
		for begun := time.Now(); !r.elect("dead", false); time.Sleep(10 * time.Millisecond) {
			if time.Since(begun) > 3*time.Second {
				t.Fatal("the address is not taken again")
			}
		}
		r.ring(t, "442079460000")
	}
}

// TestAddressStaysForTheLegsToEnd: the last call that was being set up is over, and
// what it had here is let go of in this moment. The address stays for that, or the
// next holder would go on with the call's audio, but not for long. An emergency call
// that comes in just that moment is waited for like any other, and so are the calls
// after it. Where nobody has called for a while the address goes at once.
func TestAddressStaysForTheLegsToEnd(t *testing.T) {
	r := newPartingRig(t, time.Minute)
	phone, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(phone.Close)
	work := func() {
		m := &sip.Message{Method: sip.MethodOptions, RequestURI: "sip:x@127.0.0.2", Headers: []sip.Header{{Name: sip.HdrFrom, Value: "<sip:a@x>;tag=1"},
			{Name: sip.HdrTo, Value: "<sip:b@x>"}, {Name: sip.HdrCallID, Value: sip.NewCallID("")}, {Name: sip.HdrCSeq, Value: "1 OPTIONS"}}}
		at := r.sock.LocalAddr()
		go func() { _, _ = phone.Do(t.Context(), m, at, nil) }()
		eventuallyApp(t, "the work begun", r.TL.Handling)
	}
	stays := func() (d time.Duration) {
		for begun := time.Now(); r.elect("alive", false); time.Sleep(time.Millisecond) {
			if d = time.Since(begun); d > 2*time.Second {
				t.Fatal("the address is never given up")
			}
		}
		return d
	}
	work()
	if !r.elect("alive", false) {
		t.Fatal("the address was given up with work under way")
	}
	if got := r.place(t, "442079460000").outcome(t); got != "given up" {
		t.Errorf("a new call was %s in that moment", got)
	}
	sos := r.ring(t, "999")
	time.Sleep(2 * legsLetGo)
	if !r.elect("alive", false) {
		t.Fatal("the address was given up while an emergency call rang")
	}
	call := r.ring(t, "442079460000")
	r.mu.Lock()
	invite := r.invite
	r.mu.Unlock()
	r.carrier.Respond(invite, 486, "Busy Here", "c")
	call.outcome(t)
	if len(sos.ended) > 0 || !r.elect("alive", false) {
		t.Fatal("the emergency call is no longer waited for")
	}
	r = newPartingRig(t, time.Minute)
	work()
	if d := stays(); d < legsLetGo/2 || d > legsLetGo+time.Second {
		t.Errorf("work that takes long held the address for %v", d)
	}
	back := func() {
		for !r.elect("dead", false) {
			time.Sleep(time.Millisecond)
		}
	}
	back()
	close(r.busy)
	eventuallyApp(t, "the work done", func() bool { return !r.TL.Handling() })
	if r.elect("alive", false) {
		t.Error("the address stayed where nobody had called")
	}
	back()
	call = r.ring(t, "442079460000")
	r.mu.Lock()
	invite = r.invite
	r.mu.Unlock()
	r.carrier.Respond(invite, 486, "Busy Here", "c")
	call.outcome(t)
	if d := stays(); d < mediaTold/2 || d > mediaTold+time.Second {
		t.Errorf("after a call the address stayed for %v", d)
	}
}

// TestEndOfMediaIsKnownBeforeTheAddressIsFree: a call ends just before its address
// goes to another node, for the preferred one's sake or as the holder stops. That node
// knows by then that the audio has ended. It would go on with it otherwise.
func TestEndOfMediaIsKnownBeforeTheAddressIsFree(t *testing.T) {
	r := newPartingRig(t, time.Minute)
	first := loneCluster(t, r.App)
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(first.Stop)
	second := joinCluster(t, first, "lf-2")
	const rounds = 10
	for what, goes := range map[string]func(){
		"for the preferred node": func() {
			for r.partsLater(r.vip, time.Now()) {
				time.Sleep(time.Millisecond)
			}
			delete(r.float.parting, r.vip)
			r.TL.TakeCalls(r.vip)
		},
		"at a stop": func() {
			r.endSetups()
			r.TL.TakeCalls(netip.Addr{})
		},
	} {
		late := 0
		for i := range rounds {
			key := what + strconv.Itoa(i)
			there := func() bool { it, ok := second.Get(NSMedia, key); return ok && !it.Del }
			if _, err := first.Put(NSMedia, key, i, time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			eventuallyApp(t, "the call's audio known", there)
			call := r.ring(t, "442079460000")
			r.mu.Lock()
			invite := r.invite
			r.mu.Unlock()
			go func() {
				time.Sleep(5 * time.Millisecond)
				r.carrier.Respond(invite, 486, "Busy Here", "c")
				call.outcome(t)
				first.Delete(NSMedia, key)
			}()
			if goes(); there() {
				late++
			}
			eventuallyApp(t, "the end of the audio known", func() bool { return !there() })
		}
		if late > rounds/3 { // a busy host may take longer now and then
			t.Errorf("%s: in %d of %d rounds the address was free before the end of the audio was known", what, late, rounds)
		}
	}
}

// TestLastWordOfMediaGoesFirst: where calls come and go all the time, one ends in the
// very moment the address is given up. The next holder is told of that before it is
// told that it can have the address. What is shared is applied beside the claims, and
// a busy host can take a moment longer over it. So this compares with what happens when
// the last word is not sent at once.
func TestLastWordOfMediaGoesFirst(t *testing.T) {
	(&fakeInterface{}).install(t)
	a := floatApp(t, floatConfig("lf-1", 100))
	first := loneCluster(t, a)
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(first.Stop)
	second := joinCluster(t, first, "lf-2")
	relay, err := media.NewRelay([]media.Interface{{Bind: netip.MustParseAddr("127.0.0.1")}}, 43400, 43499, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	a.relay.Store(relay)
	claim := func(held bool) []failover.Claim {
		return []failover.Claim{{Address: "192.0.2.10", Priority: 100, Held: held}}
	}
	sees := func(held bool) bool {
		m, _ := second.Member("lf-1")
		return slices.Equal(m.Floating, claim(held))
	}
	const rounds = 20
	var after [2][]time.Duration // the address was free, without and with the last word first
	for i := range 2 * rounds {
		key := "call-" + strconv.Itoa(i)
		there := func() bool { it, ok := second.Get(NSMedia, key); return ok && !it.Del }
		if _, err := first.Put(NSMedia, key, i, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		first.SetFloating(claim(true))
		eventuallyApp(t, "the call's audio known, and who has the address", func() bool { return there() && sees(true) })
		first.Delete(NSMedia, key)
		if i%2 == 1 {
			a.lastCopies(netip.MustParseAddr("192.0.2.10"))
		}
		first.SetFloating(claim(false))
		for !sees(false) {
			time.Sleep(50 * time.Microsecond)
		}
		free := time.Now()
		for there() {
			if time.Since(free) > 10*time.Second {
				t.Fatal("the end of the audio is not known")
			}
			time.Sleep(50 * time.Microsecond)
		}
		after[i%2] = append(after[i%2], time.Since(free))
	}
	slices.Sort(after[0])
	slices.Sort(after[1])
	without, with := after[0][rounds/2], after[1][rounds/2]
	t.Logf("the end of the audio is known %v after the address is free, and %v when it is not sent at once (medians of %d)", with, without, rounds)
	if with > without/2 {
		t.Error("the end of the audio is known little sooner than when it is not sent at once")
	}
}

// TestNothingElseWaitsForCallsInSetup: the holder waits for nothing where another
// node has the address as well, where it has lost the majority, or where its
// interface is out of order. A preferred node that goes away again is forgotten.
func TestNothingElseWaitsForCallsInSetup(t *testing.T) {
	r := newPartingRig(t, time.Minute)
	r.ring(t, "442079460000")
	if !r.elect("alive", false) || !r.elect("dead", false) || len(r.float.parting) != 0 {
		t.Errorf("the preferred node has gone again: held %v, %+v", r.float.holds(r.vip), r.float.parting)
	}
	if !r.elect("alive", false) || r.elect("alive", true) {
		t.Error("kept beside the preferred node, which has it too")
	}
	r = newPartingRig(t, time.Minute)
	r.ring(t, "442079460000")
	r.float.quorum = "on"
	if r.elect("dead", false) {
		t.Error("kept without a majority")
	}
	r = newPartingRig(t, time.Minute)
	r.ring(t, "442079460000")
	r.float.usable = func(failover.Address) bool { return false }
	if r.elect("alive", false) {
		t.Error("kept on an interface without a carrier")
	}
}
