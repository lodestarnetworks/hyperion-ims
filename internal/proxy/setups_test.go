package proxy_test

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/relay"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// ringer is a called party that rings, and notes what it gets.
type ringer struct {
	tr  *ua.Transport
	mu  sync.Mutex
	got []string
}

func (r *ringer) heard(what string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.got, what)
}

// calls is how many INVITEs it has had.
func (r *ringer) calls() (n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, x := range r.got {
		if strings.HasPrefix(x, "INVITE ") {
			n++
		}
	}
	return n
}

// newRinger makes a party that rings for every call. A CANCEL ends one, unless
// the call's user part says otherwise: "mute" never answers it, and "quick..." is
// answered in that very moment.
func newRinger(t *testing.T) *ringer {
	t.Helper()
	r := &ringer{}
	invites := map[string]*sip.Message{}
	r.tr = uas(t, func(tr *ua.Transport, m *sip.Message) {
		who, _, _ := strings.Cut(strings.TrimPrefix(m.RequestURI, "sip:"), "@")
		r.mu.Lock()
		defer r.mu.Unlock()
		r.got = append(r.got, m.Method+" "+who)
		switch m.Method {
		case sip.MethodInvite:
			invites[who] = m
			respondVia(tr, m, 180, "callee")
		case sip.MethodCancel:
			if who == "mute" {
				return
			}
			respondVia(tr, m, 200, "callee")
			if strings.HasPrefix(who, "quick") {
				respondVia(tr, invites[who], 200, "callee")
			} else {
				respondVia(tr, invites[who], 487, "callee")
			}
		}
	})
	return r
}

// setupLab is a node with two addresses, a phone and another node of its cluster
// that place calls through it, and a party that rings for them.
type setupLab struct {
	*testing.T
	tl          *txn.Layer
	at          [2]netip.AddrPort // by UDP and TCP
	callee      *ringer
	phone, peer *ua.Transport
}

func newSetupLab(t *testing.T) *setupLab {
	t.Helper()
	nothing := func(*ua.Transport, *sip.Message) {}
	x := &setupLab{T: t, callee: newRinger(t), phone: uas(t, nothing), peer: uas(t, nothing)}
	tm := transport.NewManager(nil)
	t.Cleanup(func() { go tm.Close() })
	x.tl = txn.NewLayer(tm, nil)
	x.tl.Peer = func(at netip.AddrPort) bool { return at == x.peer.Local() }
	eng := proxy.NewEngine(x.tl, tm, proxy.NewResolver(), nil)
	for i, addr := range []string{"127.0.0.1:0", "127.0.0.2:0"} {
		// A node of its own for each address: what comes there goes on from there.
		node := eng.NewNode(relay.Relay{}, proxy.NodeConfig{Send100: true})
		udp, err := tm.Listen(transport.ListenerConfig{Name: addr, Proto: "UDP", Addr: netip.MustParseAddrPort(addr)}, node.Handler())
		if err != nil {
			t.Skipf("cannot bind %s: %v", addr, err)
		}
		tcp, err := tm.Listen(transport.ListenerConfig{Name: addr + "-tcp", Proto: "TCP", Addr: udp.LocalAddr()}, node.Handler())
		if err != nil {
			t.Fatal(err)
		}
		node.SetListeners([]*transport.Listener{udp, tcp})
		x.at[i] = udp.LocalAddr()
	}
	return x
}

// setupCall is a call that a trial places, and its final answer.
type setupCall struct {
	mu  sync.Mutex
	res *sip.Message
}

func (c *setupCall) got(code int) func() bool {
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.res == nil && code == 0 || c.res != nil && c.res.StatusCode == code
	}
}

func (x *setupLab) invite(user, toTag string) *sip.Message {
	m := request(sip.MethodInvite, "sip:"+user+"@"+x.callee.tr.Local().String(), 1)
	if toTag != "" {
		m.Set(sip.HdrTo, m.Get(sip.HdrTo)+";tag="+toTag)
	}
	return m
}

// call places one through address i of the node. toTag makes it a request within
// an answered call.
func (x *setupLab) call(from *ua.Transport, i int, user, toTag string) *setupCall {
	c := &setupCall{}
	go func() {
		if res, err := from.Do(x.Context(), x.invite(user, toTag), x.at[i], nil); err == nil {
			c.mu.Lock()
			c.res = res
			c.mu.Unlock()
		}
	}()
	return c
}

// stream sends an INVITE over a connection, and returns what comes back within a
// moment. The node takes it for one from the given sender.
func (x *setupLab) stream(from *ua.Transport, i int, user string) string {
	x.Helper()
	c, err := net.Dial("tcp", x.at[i].String())
	if err != nil {
		x.Fatal(err)
	}
	defer c.Close()
	m := x.invite(user, "")
	m.Prepend(sip.HdrVia, "SIP/2.0/TCP "+from.Local().String()+";branch="+sip.NewBranch())
	_, _ = c.Write(m.Bytes())
	_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	b := make([]byte, 4096)
	n, _ := c.Read(b)
	line, _, _ := strings.Cut(string(b[:n]), "\r\n")
	return line
}

func (x *setupLab) wait(what string, f func() bool) {
	x.Helper()
	for until := time.Now().Add(3 * time.Second); !f(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(until) {
			x.Fatalf("not so within 3 s: %s", what)
		}
	}
}

func (x *setupLab) left(at netip.Addr, want txn.Setups) func() bool {
	return func() bool { return x.tl.SettingUp(at) == want }
}

// TestSetupsEndBeforeTheNodeGoes: a node that is about to stop ends the calls
// that ring beyond it, and those only. Their callers can place them another way. A
// node of the cluster that sent one is told nothing but an answer. After that the
// node takes no more calls.
func TestSetupsEndBeforeTheNodeGoes(t *testing.T) {
	x := newSetupLab(t)
	plain, mute, quick := x.call(x.phone, 0, "plain", ""), x.call(x.phone, 0, "mute", ""), x.call(x.phone, 1, "quick", "")
	sent, sentQuick := x.call(x.peer, 0, "peers", ""), x.call(x.peer, 0, "quick2", "")
	sos, inside := x.call(x.phone, 0, "999", ""), x.call(x.phone, 0, "inside", "up")
	x.wait("the calls out", x.left(netip.Addr{}, txn.Setups{Calls: 10, Emergency: 2, InDialog: 2}))
	if n := x.tl.SettingUp(x.at[1].Addr()); n != (txn.Setups{Calls: 2}) {
		t.Errorf("%+v at the other address", n)
	}
	x.wait("they ring", func() bool { return x.callee.calls() == 7 })
	time.Sleep(20 * time.Millisecond)

	x.tl.TakeNoCalls(netip.Addr{})
	x.tl.EndSetups(netip.Addr{}, `SIP;cause=503;text="stops"`)
	x.wait("the caller of a call that rang has an answer", plain.got(503))
	if why := plain.res.Get(sip.HdrReason); why != `SIP;cause=503;text="stops"` {
		t.Errorf("the caller is told %q", why)
	}
	x.wait("the callers of those answered in that moment", func() bool { return quick.got(200)() && sentQuick.got(200)() })
	x.wait("a CANCEL for the one from a node of the cluster", func() bool { return x.callee.heard("CANCEL peers") })
	x.wait("only the silent party is left", x.left(netip.Addr{}, txn.Setups{Calls: 2, Emergency: 2, InDialog: 2}))
	if !mute.got(0)() {
		t.Error("the caller of a party that does not confirm the end has an answer already")
	}
	x.tl.DropSetups(netip.Addr{})
	x.wait("the caller of the silent party has an answer", mute.got(503))

	late, lateSOS := x.call(x.phone, 0, "late", ""), x.call(x.phone, 1, "112", "")
	x.wait("an emergency call out", func() bool { return x.callee.heard("INVITE 112") })
	if res := x.stream(x.phone, 0, "late"); res != "SIP/2.0 503 Service Unavailable" {
		t.Errorf("a call over a stream, which does not come again, got %q", res)
	}
	if res := x.stream(x.peer, 0, "late"); res != "" {
		t.Errorf("one from a node of the cluster got %q", res)
	}
	for user, c := range map[string]*setupCall{"peers": sent, "999": sos, "112": lateSOS, "inside": inside, "late": late} {
		if !c.got(0)() {
			t.Errorf("%s: the caller got %d", user, c.res.StatusCode)
		}
	}
	for _, not := range []string{"CANCEL 999", "CANCEL 112", "CANCEL inside", "INVITE late"} {
		if x.callee.heard(not) {
			t.Errorf("the called party got %s", not)
		}
	}
}

// TestSetupsEndBeforeAnAddressMoves: a node gives one of its two addresses to
// another one. The calls that are being set up there end, also for a node of the
// cluster, which cannot know. What comes there from then on is for the next
// holder. Calls by way of the other address go on.
func TestSetupsEndBeforeAnAddressMoves(t *testing.T) {
	x := newSetupLab(t)
	moves := x.at[1].Addr()
	plain, sent, stays := x.call(x.phone, 1, "plain", ""), x.call(x.peer, 1, "peers", ""), x.call(x.phone, 0, "stays", "")
	x.wait("they ring", func() bool { return x.callee.calls() == 3 })
	time.Sleep(20 * time.Millisecond)
	x.tl.TakeNoCalls(moves)
	x.tl.EndSetups(moves, "SIP;cause=503")
	x.wait("the caller has an answer", plain.got(503))
	x.wait("the node of the cluster has one", sent.got(487))
	x.wait("nothing is left there", x.left(moves, txn.Setups{}))

	late, other := x.call(x.phone, 1, "late", ""), x.call(x.phone, 0, "other", "")
	x.wait("a new call by way of the other address", func() bool { return x.callee.heard("INVITE other") })
	for _, from := range []*ua.Transport{x.phone, x.peer} {
		if res := x.stream(from, 1, "late"); res != "SIP/2.0 503 Service Unavailable" {
			t.Errorf("a call over a stream got %q", res)
		}
	}
	if x.callee.heard("INVITE late") || x.callee.heard("CANCEL stays") || x.callee.heard("CANCEL other") {
		t.Error("the called party got one of the new calls, or the end of one that goes on")
	}
	if !late.got(0)() || !stays.got(0)() || !other.got(0)() {
		t.Error("a caller has an answer that should have none")
	}
	// The address stays after all: the caller has sent its INVITE again by now.
	x.tl.TakeCalls(moves)
	x.wait("calls are taken there again", func() bool { return x.callee.heard("INVITE late") })
}
