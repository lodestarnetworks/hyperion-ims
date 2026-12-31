package pcscf

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/n5"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// sharedEdge is a P-CSCF whose phones go with its address, and what it has told
// the others, as the cluster would pass it on.
type sharedEdge struct {
	*PCSCF
	rx   *subscriptionRx
	fast time.Duration // how far its clock is ahead, in its revisions
	sure bool

	mu   sync.Mutex // guards these
	said map[string]word
	last word            // what it told last
	legs map[string]word // what it told of the legs of calls
}

type word struct {
	name  string
	data  []byte
	rev   int64
	until time.Time
}

func newSharedEdge(t *testing.T, set ...func(c *config.Config)) *sharedEdge {
	t.Helper()
	c := config.Default()
	c.PCSCF.Rx = config.Rx{Enabled: true}
	c.PCSCF.Subscribe = false
	c.SCSCF.Registration.Max = 7200
	for _, f := range set {
		f(c)
	}
	e := &sharedEdge{said: map[string]word{}, legs: map[string]word{}, sure: true}
	e.rx = &subscriptionRx{make(chan string, 8), make(chan string, 8), make(chan string, 8)}
	e.PCSCF = &PCSCF{Env: core.NewEnv(c, slog.New(slog.DiscardHandler), nil, events.NewBus(64), calls.NewTable(64, "")), ues: newTable(), Rx: e.rx, stop: make(chan struct{})}
	t.Cleanup(func() { close(e.stop) })
	e.ShareWith(Handover{RouteKey: [32]byte{1}, Name: func(id string) string { return "of " + id }, Sure: func() bool { return e.sure },
		Tell: func(names []string) {
			e.mu.Lock()
			defer e.mu.Unlock()
			for _, name := range names {
				if data, until, ok := e.PhoneRecord(name); ok {
					e.last = word{name, data, max(time.Now().Add(e.fast).UnixNano(), e.said[name].rev+1), until}
					e.said[name] = e.last
				}
			}
		},
		TellLeg: func(name string, _ bool) {
			e.mu.Lock()
			defer e.mu.Unlock()
			if data, until, ok := e.LegRecord(name); ok {
				e.legs[name] = word{name, data, time.Now().Add(e.fast).UnixNano(), until}
			}
		}})
	return e
}

// register has a phone register for some seconds, or deregister (0). The phone
// with no private identity gives none.
func (e *sharedEdge) register(src, contact, impi string, expires int) {
	in := &sip.Message{Recv: &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort(src)}}
	in.Add(sip.HdrContact, "<"+contact+">")
	if impi != "" {
		in.Add(sip.HdrAuthorization, fmt.Sprintf(`Digest username="%s", response="ok"`, impi))
	}
	reply := &sip.Message{StatusCode: 200}
	if expires > 0 {
		reply.Add(sip.HdrContact, fmt.Sprintf("<%s>;expires=%d", contact, expires))
	}
	reply.Add(sip.HdrPAssociatedURI, "<sip:"+strings.TrimSuffix(impi, "@ims.test")+"@ims.test>")
	reply.Add(sip.HdrServiceRoute, "<sip:orig@scscf.ims.test:6060;lr>")
	e.on200(&proxy.Request{In: in}, reply, false, nil, false)
}

// hears passes on what another edge has told last, or all that it has told.
func (e *sharedEdge) hears(t *testing.T, words ...word) (again bool) {
	t.Helper()
	for _, w := range words {
		a, err := e.KeepPhones(w.name, w.data, w.rev, w.until)
		if err != nil {
			t.Fatal(err)
		}
		again = again || a
	}
	return again
}

// told is what it has told last.
func (e *sharedEdge) told() word {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.last
}

// toldOf is what it has told of a subscriber last.
func (e *sharedEdge) toldOf(name string) word {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.said[name]
}

func (e *sharedEdge) all() (words []word) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, w := range e.said {
		words = append(words, w)
	}
	return words
}

// meet has edges hear each other as the nodes of a cluster do that are linked again:
// the last record of a subscriber goes to those that have an earlier one, and so does
// what they say to it. It returns when nobody has more to say.
func meet(t *testing.T, edges ...*sharedEdge) {
	t.Helper()
	until := time.Now().Add(5 * time.Second)
	for quiet := 0; quiet < 3; {
		if time.Now().After(until) {
			t.Fatal("they answer each other without end")
		}
		last, moved := map[string]word{}, false
		for _, e := range edges {
			for _, w := range e.all() {
				if w.rev > last[w.name].rev {
					last[w.name] = w
				}
			}
		}
		for name, w := range last {
			for _, e := range edges {
				if e.toldOf(name).rev >= w.rev {
					continue
				}
				e.mu.Lock()
				e.said[name] = w
				e.mu.Unlock()
				moved = true
				if e.hears(t, w) {
					e.hand.Tell([]string{name})
				}
			}
		}
		busy := false
		for _, e := range edges {
			e.ues.mu.RLock()
			busy = busy || e.hand.associating
			e.ues.mu.RUnlock()
		}
		if moved || busy {
			quiet = 0
			time.Sleep(time.Millisecond)
		} else {
			quiet++
		}
	}
}

// from is whom the P-CSCF takes a request from an address for.
func (e *sharedEdge) from(src string) string {
	u := e.ueFrom(&sip.Message{Recv: &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort(src)}})
	if u == nil {
		return "nobody"
	}
	return u.IMPI
}

func (e *sharedEdge) known() int { n, _ := e.Count(); return n }

// TestPhonesFollowTheAddress: a node that stands by has the phones ready and
// answers for none of them. It knows them as soon as it takes the address: by
// where they send from, also two behind one address, and by their contacts. The
// node that gives the address up knows nobody after that.
func TestPhonesFollowTheAddress(t *testing.T) {
	a, b := newSharedEdge(t), newSharedEdge(t)
	a.TakePhones(0)
	const nat = "198.51.100.7"
	a.register(nat+":5060", "sip:alice@192.168.1.2:5060", "alice@ims.test", 600)
	a.register(nat+":6060", "sip:bob@192.168.1.3:5060", "bob@ims.test", 600)
	a.register("198.51.100.8:5060", "sip:carol@198.51.100.8:5060", "", 600)
	b.hears(t, a.all()...)
	look := func(what string, e *sharedEdge, want map[string]string, contact string) {
		t.Helper()
		for src, impi := range want {
			if got := e.from(src); got != impi {
				t.Errorf("%s: a request from %s is taken for %s's, want %s", what, src, got, impi)
			}
		}
		u := e.ueByContact("sip:bob@192.168.1.3:5060")
		if got := u != nil && u.Src.String() == nat+":6060"; got != (contact != "") {
			t.Errorf("%s: bob found by his contact: %v", what, got)
		}
	}
	nobody := map[string]string{nat + ":5060": "nobody", nat + ":6060": "nobody", "198.51.100.8:5060": "nobody"}
	both := map[string]string{nat + ":5060": "alice@ims.test", nat + ":6060": "bob@ims.test", "198.51.100.8:5060": ""}
	look("the holder", a, both, "bob")
	look("standing by", b, nobody, "")
	if n, all := b.known(), b.StandbyPhones(); n != 0 || all != 3 || len(b.UEs("")) != 0 {
		t.Fatalf("standing by: %d phones of its own, %d copies", n, all)
	}
	if _, n := b.TakePhones(0); n != 3 || b.StandbyPhones() != 0 {
		t.Fatalf("took %d phones, %d copies left", n, b.StandbyPhones())
	}
	look("the next holder", b, both, "bob")
	if list := b.ues.byIP[netip.MustParseAddr(nat)]; len(list) != 2 || list[0].IMPI != "alice@ims.test" {
		t.Error("the phones behind one address are not in the order they registered in")
	}
	a.LeavePhones(false)
	look("the last holder", a, nobody, "")
	if a.StandbyPhones() != 3 {
		t.Errorf("the last holder kept %d copies", a.StandbyPhones())
	}
	// A 200 OK that comes when the address has gone is not for this node.
	a.register("198.51.100.9:5060", "sip:dave@198.51.100.9:5060", "dave@ims.test", 600)
	if a.known() != 0 || a.StandbyPhones() != 3 {
		t.Error("a phone registered at a node that has given the address up")
	}
}

// TestLaterHoldersWordStands: what the last holder wrote before it failed can
// come late, and its clock may be fast or slow. The phone has registered or
// deregistered with the next holder since, and that stands.
func TestLaterHoldersWordStands(t *testing.T) {
	const src, contact, impi = "198.51.100.7:5060", "sip:alice@198.51.100.7:5060", "alice@ims.test"
	const moved = "198.51.100.7:7070"
	for _, fast := range []time.Duration{0, 2 * time.Second, -2 * time.Second} {
		for _, tc := range []struct {
			name  string
			early bool // the next holder had a first copy of the phone
			next  func(b *sharedEdge)
			from  string // whom a request from the phone's last address is taken for
			again bool
		}{
			{"nothing since, known", true, func(*sharedEdge) {}, impi, false},
			{"nothing since, not known", false, func(*sharedEdge) {}, impi, false},
			{"registered again since", true, func(b *sharedEdge) { b.register(moved, contact, impi, 600) }, impi, true},
			{"registered since, not known", false, func(b *sharedEdge) { b.register(moved, contact, impi, 600) }, impi, true},
			{"deregistered since", true, func(b *sharedEdge) { b.register(src, contact, impi, 0) }, "nobody", true},
			{"deregistered since, not known", false, func(b *sharedEdge) { b.register(src, contact, impi, 0) }, "nobody", true},
		} {
			t.Run(fmt.Sprintf("clock %v fast, %s", fast, tc.name), func(t *testing.T) {
				a, b, c := newSharedEdge(t), newSharedEdge(t), newSharedEdge(t)
				a.fast = fast
				a.TakePhones(0)
				a.hand.since += int64(fast) // as such a clock has it
				a.register(src, contact, impi, 300)
				if tc.early {
					b.hears(t, a.told())
				}
				a.register(src, contact, impi, 400)
				late := a.told() // the holder has failed: only the third node had this
				c.hears(t, late)
				claim := a.hand.since
				if tc.early {
					claim = 0 // the copy says it too
				}
				b.TakePhones(claim)
				tc.next(b)
				if again := b.hears(t, late); again != tc.again {
					t.Errorf("its own word goes out again: %v, want %v", again, tc.again)
				}
				where := src
				if tc.from == impi && tc.again {
					where = moved
				}
				if got := b.from(where); got != tc.from {
					t.Errorf("a request from the phone is taken for %s's, want %s", got, tc.from)
				}
				if u := b.ueByContact(contact); u != nil && u.Src.String() != where {
					t.Errorf("calls go to %v, want %s", u.Src, where)
				}
				// The third node hears the next holder, and the late word once more.
				c.hears(t, b.all()...)
				c.hears(t, late)
				if c.TakePhones(0); c.from(where) != tc.from {
					t.Errorf("the third node takes a request from the phone for %s's, want %s", c.from(where), tc.from)
				}
			})
		}
	}
}

// TestDeregisteredElsewhereMeanwhile: the last holder's word that a phone has
// deregistered comes late. The next one, which had an older copy, lets the phone
// go, and releases the policy session that the other one did not get to.
func TestDeregisteredElsewhereMeanwhile(t *testing.T) {
	const src, contact, impi = "198.51.100.7:5060", "sip:alice@198.51.100.7:5060", "alice@ims.test"
	a, b := newSharedEdge(t), newSharedEdge(t)
	a.TakePhones(0)
	a.register(src, contact, impi, 600)
	a.session(contact, "of-alice")
	b.hears(t, a.told())
	a.register(src, contact, impi, 0)
	b.TakePhones(0)
	b.ServePhones()
	if b.from(src) != impi {
		t.Fatal("the copy was not taken over")
	}
	if b.hears(t, a.told()) || b.from(src) != "nobody" {
		t.Error("the phone is still known")
	}
	if sid := receive(b.rx.stop); sid != "of-alice" {
		t.Errorf("released %q", sid)
	}
}

// session gives a registered phone a signalling session at the policy server.
func (e *sharedEdge) session(contact, sid string) {
	e.ues.mu.Lock()
	u := e.ues.byContact[contactKey(contact)]
	u.RxSession = sid
	e.rxMap.Store(sid, u)
	e.ues.changedLocked(u)
	e.unlockUEs()
}

func receive(from chan string) string {
	select {
	case v := <-from:
		return v
	case <-time.After(2 * time.Second):
		return "nothing"
	}
}

func (e *sharedEdge) quiet(t *testing.T, what string) {
	t.Helper()
	select {
	case sid := <-e.rx.stop:
		t.Errorf("%s: policy session %s released", what, sid)
	case <-time.After(50 * time.Millisecond):
	}
	if ev := e.Events.Recent(10, "", ""); len(ev) > 0 {
		t.Errorf("%s: %s", what, ev[0].Text)
	}
}

// TestStandbyActsForNobody: copies run out without a word, some time after the
// holder has seen to it. A node that gives the address up releases nothing, and
// has nothing more to do with the phones' policy sessions. The next one takes
// them on, and releases them when the phones go.
func TestStandbyActsForNobody(t *testing.T) {
	const src, contact, impi = "198.51.100.7:5060", "sip:alice@198.51.100.7:5060", "alice@ims.test"
	a, b := newSharedEdge(t), newSharedEdge(t)
	a.TakePhones(0)
	a.register(src, contact, impi, 600)
	a.session(contact, "of-alice")
	b.hears(t, a.told())
	now := time.Now()
	for _, tc := range []struct {
		after time.Duration // of the registration
		kept  int
	}{{600*time.Second - time.Second, 1}, {600*time.Second + 90*time.Second, 1}, {600*time.Second + 3*time.Minute, 0}} {
		b.expire(now.Add(tc.after))
		b.sweepShared(now.Add(tc.after))
		if n := b.StandbyPhones(); n != tc.kept || b.known() != 0 {
			t.Errorf("%v after it registered: %d copies, want %d", tc.after, n, tc.kept)
		}
	}
	b.quiet(t, "a copy that ran out")
	told := a.told().rev
	if a.expire(now.Add(time.Hour)); a.known() != 0 || a.told().rev != told {
		t.Error("the holder told of a registration that runs out everywhere by itself, or kept it")
	}
	if sid := receive(a.rx.stop); sid != "of-alice" {
		t.Errorf("the holder released %q", sid)
	}
	a.register(src, contact, impi, 600)
	a.session(contact, "of-alice")
	if len(b.hand.copies.subs) != 0 {
		t.Error("the subscriber of a registration that is over everywhere is still kept")
	}

	b.hears(t, a.told())
	a.Events = events.NewBus(8)
	a.LeavePhones(false)
	eventually(t, "the policy session left", func() bool { _, ok := a.rxMap.Load("of-alice"); return !ok })
	a.onAbort("of-alice", 0)
	a.quiet(t, "the node that gave the address up")
	b.TakePhones(0)
	b.ServePhones()
	eventually(t, "the policy session taken on", func() bool { _, ok := b.rxMap.Load("of-alice"); return ok })
	b.register(src, contact, impi, 0)
	b.ues.mu.Lock() // not to wait for the time that its 200 OK is given
	gone := b.hand.copies.byContact[contactKey(contact)]
	b.ues.mu.Unlock()
	if gone != nil || b.known() != 0 {
		t.Error("a phone that deregistered is still known")
	}
	if sid := receiveWithin(b.rx.stop, 8*time.Second); sid != "of-alice" {
		t.Errorf("released %q", sid)
	}
}

func receiveWithin(from chan string, d time.Duration) string {
	select {
	case v := <-from:
		return v
	case <-time.After(d):
		return "nothing"
	}
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for until := time.Now().Add(5 * time.Second); !f(); time.Sleep(time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// TestHolderThatWasFrozen: a process that was frozen for long may find that
// another node has its address, before its own election tells it. Registrations
// that ran out meanwhile may go on at that node: it releases nothing.
func TestHolderThatWasFrozen(t *testing.T) {
	const src, contact, impi = "198.51.100.7:5060", "sip:alice@198.51.100.7:5060", "alice@ims.test"
	a := newSharedEdge(t)
	a.TakePhones(0)
	a.register(src, contact, impi, 600)
	a.session(contact, "of-alice")
	a.sure = false
	a.expire(time.Now().Add(time.Hour))
	select {
	case sid := <-a.rx.stop:
		t.Errorf("released %s", sid)
	case <-time.After(50 * time.Millisecond):
	}
}

// TestPhoneThatMayBeElsewhere: a cluster of two has broken apart, and both nodes have
// the address. A phone goes on registering with the first, and at the other one its
// registration runs out. That one leaves the phone's policy session alone. When the two
// hear each other again it has the phone, with its session. It ends the sessions of
// phones that the other one cannot have.
func TestPhoneThatMayBeElsewhere(t *testing.T) {
	const src, contact, impi, sid, pcf = "198.51.100.7:5060", "sip:alice@198.51.100.7:5060", "alice@ims.test", "n5-1234567890abcdef12345678", "http://pcf.test"
	var e []*sharedEdge
	for range 2 {
		x := newSharedEdge(t, func(c *config.Config) { c.PCSCF.Rx.PCF = pcf })
		x.N5 = n5.New(n5.Config{PCF: pcf}, nil)
		e = append(e, x)
	}
	a, b := e[0], e[1]
	a.TakePhones(0)
	a.register(src, contact, impi, 600)
	a.N5.TakeOver(sid, pcf+"/npcf-policyauthorization/v1/app-sessions/s1")
	a.session(contact, sid)
	b.hears(t, a.told())
	has := func() bool { v, ok := b.rxMap.Load(sid); return ok && v != nil && b.N5.Resource(sid) != "" }
	b.TakePhones(a.hand.since)
	b.ServePhones()
	eventually(t, "the policy session taken on", has)
	time.Sleep(2 * time.Millisecond)
	lost, apart := time.Now(), true // when the two lost each other
	b.hand.MayHave = func(at time.Time) bool { return apart && at.Before(lost) }
	b.register("198.51.100.8:5060", "sip:bob@198.51.100.8:5060", "bob@ims.test", 600)
	b.session("sip:bob@198.51.100.8:5060", "of-bob")
	a.register(src, contact, impi, 7200)
	b.expire(time.Now().Add(700 * time.Second))
	if got := receive(b.rx.stop); got != "of-bob" || b.known() != 0 {
		t.Errorf("released %q, %d phones known: want the session of the phone that has registered here since", got, b.known())
	}
	select {
	case got := <-b.rx.stop:
		t.Errorf("released %q too, of a phone that may be registered at the other node", got)
	case <-time.After(50 * time.Millisecond):
	}
	b.hears(t, a.told())
	if u := b.ueByContact(contact); u == nil || u.RxSession != sid || !has() {
		t.Errorf("the phone came back as %+v", u)
	}
	apart = false // the other one has stopped
	b.expire(time.Now().Add(8000 * time.Second))
	if got := receive(b.rx.stop); got != sid {
		t.Errorf("released %q, want the session of the phone that no other node can have", got)
	}
}

// TestRecordClocks: the times in a record are by another node's clock. A phone
// that seems to have registered in the future has registered before anything it
// does here, and one is kept a while after its time by a clock that is behind.
func TestRecordClocks(t *testing.T) {
	const src, contact, impi = "198.51.100.7:5060", "sip:alice@198.51.100.7:5060", "alice@ims.test"
	a, b := newSharedEdge(t), newSharedEdge(t)
	a.TakePhones(0)
	a.register(src, contact, impi, 600)
	u := a.ues.byContact[contactKey(contact)]
	u.Registered, u.Refreshed = time.Now().Add(3*time.Second), time.Now().Add(3*time.Second)
	a.ues.mu.Lock()
	a.ues.changedLocked(u)
	a.unlockUEs()
	b.hears(t, a.told())
	b.TakePhones(0)
	b.register("198.51.100.7:7070", "sip:alice@198.51.100.7:7070", impi, 600)
	now := b.resolveRegistration(handsetRegistration{contact: "gone", impi: impi, address: netip.MustParseAddr("198.51.100.7")}, "")
	if now == nil || now.Src.Port() != 7070 {
		t.Errorf("the registration that goes for the last one is %+v", now)
	}
	if n := b.dropEarlier(impi, contactKey("sip:alice@198.51.100.7:7070"), b.ues.byContact[contactKey("sip:alice@198.51.100.7:7070")].lastRegistered()); n != 1 || b.known() != 1 {
		t.Errorf("%d earlier registrations removed", n)
	}

	for _, tc := range []struct {
		ago  time.Duration
		kept int
	}{{time.Minute, 1}, {3 * time.Minute, 0}} {
		c := newSharedEdge(t)
		u.Expires = time.Now().Add(-tc.ago)
		a.ues.mu.Lock()
		a.ues.changedLocked(u)
		a.unlockUEs()
		c.hears(t, a.told())
		if n := c.StandbyPhones(); n != tc.kept {
			t.Errorf("a registration that ran out %v ago: %d copies, want %d", tc.ago, n, tc.kept)
		}
	}
}

// TestRecordsOfRivals: a contact or an address has gone from one subscriber to
// another. Their records come in any order, and the later registration has it.
// With addresses of their own, nobody is taken for the phone that had it before.
func TestRecordsOfRivals(t *testing.T) {
	own := func(c *config.Config) { c.PCSCF.OwnAddresses = true }
	const src = "198.51.100.7:5060"
	a := newSharedEdge(t, own)
	a.TakePhones(0)
	a.register(src, "sip:alice@198.51.100.7:5060", "alice@ims.test", 600)
	before := a.told()
	time.Sleep(2 * time.Millisecond)
	// The holder fails before it can say that the first phone has gone.
	tell := a.hand.Tell
	n := 0
	a.hand.Tell = func(names []string) {
		if n++; n == 1 {
			tell(names)
		}
	}
	a.register(src, "sip:bob@198.51.100.7:5060", "bob@ims.test", 600)
	after := a.told()
	if after.name == before.name {
		t.Fatal("the second phone's record was not told")
	}
	for _, order := range [][]word{{before, after}, {after, before}} {
		b := newSharedEdge(t, own)
		b.hears(t, order...)
		b.TakePhones(0)
		if got := b.from(src); got != "bob@ims.test" || b.known() != 1 {
			t.Errorf("records in the order %s, %s: a request is taken for %s's, %d phones known", order[0].name, order[1].name, got, b.known())
		}
	}
	// The same contact, registered by another subscriber from the same flow.
	a = newSharedEdge(t)
	a.TakePhones(0)
	a.register(src, "sip:phone@198.51.100.7:5060", "alice@ims.test", 600)
	before = a.told()
	time.Sleep(2 * time.Millisecond)
	a.register(src, "sip:phone@198.51.100.7:5060", "bob@ims.test", 600)
	for _, order := range [][]word{{before, a.toldOf("of bob@ims.test")}, {a.toldOf("of bob@ims.test"), before}} {
		b := newSharedEdge(t)
		b.hears(t, order...)
		b.TakePhones(0)
		if u := b.ueByContact("sip:phone@198.51.100.7:5060"); u == nil || u.IMPI != "bob@ims.test" || b.known() != 1 {
			t.Errorf("records in the order %s, %s: the contact is %+v's", order[0].name, order[1].name, u)
		}
	}
	if w := a.toldOf("of alice@ims.test"); w.rev <= before.rev || strings.Contains(string(w.data), "alice") {
		t.Errorf("the first subscriber's record still has the contact: %s", w.data)
	}
}

// TestTwoHolders: two nodes could not hear each other and both had the address.
// The one that keeps it goes on with what the phones told the other, and what it
// says after that counts for more.
func TestTwoHolders(t *testing.T) {
	const impi = "alice@ims.test"
	a, b, c := newSharedEdge(t), newSharedEdge(t), newSharedEdge(t)
	a.TakePhones(0)
	a.register("198.51.100.7:5060", "sip:alice@198.51.100.7:5060", impi, 600)
	b.hears(t, a.told())
	b.TakePhones(0)
	b.register("198.51.100.7:7070", "sip:alice@198.51.100.7:5060", impi, 900)
	// They hear each other again, and the second gives way.
	a.hears(t, b.told())
	b.hears(t, a.told())
	b.LeavePhones(false)
	at := func(e *sharedEdge) string {
		if u := e.ueByContact("sip:alice@198.51.100.7:5060"); u != nil {
			return u.Src.String()
		}
		return "nowhere"
	}
	if got := at(a); got != "198.51.100.7:7070" {
		t.Errorf("the one that keeps the address has the phone at %s", got)
	}
	a.register("198.51.100.7:9090", "sip:alice@198.51.100.7:5060", impi, 900)
	for _, e := range []*sharedEdge{b, c} {
		e.hears(t, a.told())
		e.hears(t, b.told())
		if e.TakePhones(0); at(e) != "198.51.100.7:9090" {
			t.Errorf("the last word of the one that kept the address does not stand: the phone is at %s", at(e))
		}
	}
}

// TestApart: two nodes have lost each other, and the second has taken the address as
// well, or the first one lets it go only now. A phone goes on with the first one. When
// they hear each other again, the second keeps the address and knows the phone as it is
// by now. It has said something of its old copy meanwhile. That came before what the
// phone told the first one, or after it, and is no news of the phone.
func TestApart(t *testing.T) {
	const src, moved, contact, impi = "198.51.100.7:5060", "198.51.100.7:7070", "sip:alice@198.51.100.7:5060", "alice@ims.test"
	for _, tc := range []struct {
		name  string
		known bool // when they lose each other
		tells func(a, b *sharedEdge)
		at    string // from where the phone sends then
	}{
		{"registers again", true, func(a, _ *sharedEdge) { a.register(moved, contact, impi, 900) }, moved},
		{"deregisters", true, func(a, _ *sharedEdge) { a.register(src, contact, impi, 0) }, ""},
		{"registers for the first time", false, func(a, _ *sharedEdge) { a.register(moved, contact, impi, 900) }, moved},
		{"goes to the second one and back", true, func(a, b *sharedEdge) {
			b.register("198.51.100.7:9090", contact, impi, 900)
			a.register(moved, contact, impi, 900)
		}, moved},
		{"goes to the second one", true, func(a, b *sharedEdge) {
			a.register(src, contact, impi, 700)
			b.register(moved, contact, impi, 900)
		}, moved},
		{"goes to the second one, as the first was frozen and has not dealt with its last request", true, func(a, b *sharedEdge) {
			b.register(moved, contact, impi, 900)
			a.sure = false
			a.register("198.51.100.7:9090", contact, impi, 900)
		}, moved},
	} {
		for _, first := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, before the other says something: %v", tc.name, first), func(t *testing.T) {
				a, b, c := newSharedEdge(t), newSharedEdge(t), newSharedEdge(t)
				a.TakePhones(0)
				a.since(time.Hour)
				if tc.known {
					a.register(src, contact, impi, 600)
				}
				meet(t, a, b, c)
				b.TakePhones(a.hand.since)
				b.since(2 * clocksApart)
				if first {
					tc.tells(a, b)
				}
				if tc.known {
					b.session(contact, "of-alice") // as when the policy server has answered
				}
				if !first {
					tc.tells(a, b)
				}
				a.LeavePhones(false)
				meet(t, a, b, c)
				for _, e := range []*sharedEdge{b, a, c} { // the next ones know what this one does
					e.TakePhones(b.hand.since)
					where := ""
					if u := e.ueByContact(contact); u != nil {
						where = u.Src.String()
					}
					if where != tc.at || tc.at != "" && e.from(tc.at) != impi {
						t.Errorf("the phone is at %q, want %q", where, tc.at)
					}
				}
			})
		}
	}
}

// since has an edge that has just taken the address have it for so long.
func (e *sharedEdge) since(d time.Duration) {
	e.hand.held -= int64(d)
	e.hand.since, e.hand.latest = e.hand.held, e.hand.held
}

// TestRequestWaitsForALateRecord: for a short while after the address has come,
// a request for a phone that is not known waits for its record.
func TestRequestWaitsForALateRecord(t *testing.T) {
	const src, contact, impi = "198.51.100.7:5060", "sip:alice@198.51.100.7:5060", "alice@ims.test"
	a, b := newSharedEdge(t), newSharedEdge(t)
	a.TakePhones(0)
	a.register(src, contact, impi, 600)
	find := func(e *sharedEdge) (*UE, time.Duration) {
		at := time.Now()
		u := e.awaitUE(func() *UE { return e.ueByContact(contact) })
		return u, time.Since(at)
	}
	if u, took := find(b); u != nil || took > time.Second {
		t.Errorf("standing by: %v after %v", u, took)
	}
	b.TakePhones(0)
	go func() {
		time.Sleep(20 * time.Millisecond)
		b.register("198.51.100.8:5060", "sip:bob@198.51.100.8:5060", "bob@ims.test", 600) // not this one
		w := a.told()
		_, _ = b.KeepPhones(w.name, w.data, w.rev, w.until)
	}()
	if u, took := find(b); u == nil || took < 10*time.Millisecond || took > time.Second {
		t.Errorf("with the record on its way: %v after %v", u, took)
	}
	b.hand.took = time.Now().Add(-lateRecordWait)
	b.register(src, contact, impi, 0)
	if u, took := find(b); u != nil || took > time.Second {
		t.Errorf("later: %v after %v", u, took)
	}
	if u, took := find(&sharedEdge{PCSCF: &PCSCF{ues: newTable()}}); u != nil || took > time.Second {
		t.Errorf("without the option: %v after %v", u, took)
	}
}

// TestAnotherPhoneAtTheAddress: two phones share an address, and the next node has the
// record of one of them when it takes over. As long as the other one's may come, the
// first is not taken for it: not for a call to it, nor for a request from it. After that
// a phone is known by its address alone, if there is no other, as at any other time.
func TestAnotherPhoneAtTheAddress(t *testing.T) {
	const nat, bob = "198.51.100.7", "sip:bob@198.51.100.7:6060"
	a := newSharedEdge(t)
	a.TakePhones(0)
	a.register(nat+":5060", "sip:alice@"+nat+":5060", "alice@ims.test", 600)
	a.register(nat+":6060", bob, "bob@ims.test", 600)
	from := func(port string) *sip.Message {
		return &sip.Message{Recv: &sip.RecvInfo{Proto: "UDP", Src: netip.MustParseAddrPort(nat + ":" + port)}}
	}
	for what, find := range map[string]func(b *sharedEdge) *UE{
		"a call to the other phone":          func(b *sharedEdge) *UE { return b.ueByContact(bob) },
		"a request from the other phone":     func(b *sharedEdge) *UE { return b.sender(from("6060")) },
		"a request in a call of its":         func(b *sharedEdge) *UE { return b.dialogUE("pcscf|unknown|term", legRequest("x", "y"), bob) },
		"a request of the one that is known": func(b *sharedEdge) *UE { return b.sender(from("5060")) },
	} {
		want := "bob@ims.test"
		if strings.Contains(what, "known") {
			want = "alice@ims.test"
		}
		for _, comes := range []bool{true, false} {
			b := newSharedEdge(t)
			b.hears(t, a.toldOf("of alice@ims.test"))
			b.TakePhones(a.hand.since)
			b.hand.took = time.Now().Add(100*time.Millisecond - lateRecordWait)
			if !comes {
				want = "alice@ims.test"
			}
			w := a.toldOf("of bob@ims.test")
			late := time.AfterFunc(30*time.Millisecond, func() {
				if comes {
					_, _ = b.KeepPhones(w.name, w.data, w.rev, w.until)
				}
			})
			if u := b.awaitUE(func() *UE { return find(b) }); u == nil || u.IMPI != want {
				t.Errorf("%s, whose record comes: %v: taken for %+v's, want %s", what, comes, u, want)
			}
			late.Stop()
		}
	}
}

// TestSharedPhonesOnDisk: what this node had on its disk when it started counts
// only as long as no other node has had the address. It never writes down what
// it keeps for another. The phones it starts with are told to the others once
// they are its own.
func TestSharedPhonesOnDisk(t *testing.T) {
	const src, contact, impi = "198.51.100.7:5060", "sip:alice@198.51.100.7:5060", "alice@ims.test"
	path := filepath.Join(t.TempDir(), "ues.json")
	saved := func() int {
		t.Helper()
		var list []savedUE
		b, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(b, &list) != nil {
			t.Fatalf("%s %v", b, err)
		}
		return len(list)
	}
	save := func(e *sharedEdge) int {
		t.Helper()
		if err := e.SaveFile(path); err != nil {
			t.Fatal(err)
		}
		return saved()
	}
	a, b := newSharedEdge(t), newSharedEdge(t)
	a.TakePhones(0)
	a.register(src, contact, impi, 600)
	b.hears(t, a.told())
	if n := save(b); n != 0 {
		t.Errorf("a node that stands by wrote %d phones down", n)
	}
	if n := save(a); n != 1 {
		t.Errorf("the holder wrote %d phones down", n)
	}

	c := newSharedEdge(t)
	if n, err := c.LoadFile(path); n != 1 || err != nil || c.known() != 0 || c.StandbyPhones() != 1 {
		t.Fatalf("started with %d phones (%v), %d its own, %d copies", n, err, c.known(), c.StandbyPhones())
	}
	if n := save(c); n != 1 {
		t.Errorf("%d phones left on the disk of a node that waits for its election", n)
	}
	if c.TakePhones(0); !c.PhonesUntold() || a.PhonesUntold() {
		t.Errorf("a node has yet to tell of the phone it started with: %v, and one that started with none: %v", c.PhonesUntold(), a.PhonesUntold())
	}
	c.ServePhones()
	eventually(t, "the end of what it has to tell", func() bool { return !c.PhonesUntold() })
	if w := c.told(); w.name != "of "+impi {
		t.Errorf("it has nothing more to tell, and what it told last is %q", w.name)
	}
	if c.from(src) != impi {
		t.Error("the phone is not known")
	}
	c.LeavePhones(true) // it stops
	if n := save(c); n != 1 {
		t.Errorf("a holder that stops wrote %d phones down", n)
	}

	d := newSharedEdge(t)
	if _, err := d.LoadFile(path); err != nil {
		t.Fatal(err)
	}
	a.register("198.51.100.8:5060", "sip:bob@198.51.100.8:5060", "bob@ims.test", 600)
	d.hears(t, a.told())
	d.ForgetSaved()
	if n := d.StandbyPhones(); n != 1 {
		t.Errorf("%d copies after another node was seen with the address, want what that one said", n)
	}
	if n := save(d); n != 0 {
		t.Errorf("%d phones left on the disk", n)
	}
	d.TakePhones(0)
	if d.LeavePhones(false); save(d) != 0 {
		t.Error("a node that gave the address up wrote the phones down")
	}
}

// TestPhoneOnAnotherConnection: the connection of a phone on TCP has gone with
// the node that had it. On the next one, from another port, the phone is known by
// its address, unless there are two behind it. Calls to it have to wait until it
// has registered there.
func TestPhoneOnAnotherConnection(t *testing.T) {
	a, b := newSharedEdge(t, func(c *config.Config) { c.PCSCF.NAT = true }), newSharedEdge(t, func(c *config.Config) { c.PCSCF.NAT = true })
	a.TakePhones(0)
	a.register("198.51.100.7:40001", "sip:alice@198.51.100.7:5060;transport=tcp", "alice@ims.test", 600)
	b.hears(t, a.all()...)
	b.TakePhones(0)
	from := func(port string) string {
		u := b.ueFrom(&sip.Message{Recv: &sip.RecvInfo{Proto: "TCP", Src: netip.MustParseAddrPort("198.51.100.7:" + port)}})
		if u == nil {
			return "nobody"
		}
		return u.IMPI
	}
	if got := from("40002"); got != "alice@ims.test" {
		t.Errorf("a request on a new connection is taken for %s's", got)
	}
	b.register("198.51.100.7:40003", "sip:bob@198.51.100.7:5062;transport=tcp", "bob@ims.test", 600)
	if got := from("40002"); got != "nobody" {
		t.Errorf("with another phone behind the address, a request on a new connection is taken for %s's", got)
	}
}

// TestRecordForms: a record that this version cannot read is refused, and one
// with too many phones has the last ones.
func TestRecordForms(t *testing.T) {
	a, b := newSharedEdge(t), newSharedEdge(t)
	a.TakePhones(0)
	for i := range 2 * recordPhones {
		a.register(fmt.Sprintf("198.51.100.7:%d", 5000+i), fmt.Sprintf("sip:alice@198.51.100.7:%d", 5000+i), "alice@ims.test", 600)
		time.Sleep(time.Millisecond)
	}
	b.hears(t, a.told())
	b.TakePhones(0)
	if b.known() != recordPhones || b.from("198.51.100.7:5015") != "alice@ims.test" {
		t.Errorf("%d phones known", b.known())
	}
	for _, bad := range []string{"", "null", "[]", `{"v":2,"since":1}`, `{"v":1,"phones":3}`} {
		if _, err := b.KeepPhones("x", []byte(bad), 1, time.Now().Add(time.Hour)); err == nil {
			t.Errorf("%q kept", bad)
		}
	}
	if _, _, ok := b.PhoneRecord("nobody"); ok {
		t.Error("a record of nobody")
	}
	if _, _, ok := newSharedEdge(t).PhoneRecord("of alice@ims.test"); ok {
		t.Error("a record from a node that stands by")
	}
}
