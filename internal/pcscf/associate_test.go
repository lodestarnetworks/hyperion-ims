package pcscf

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// protectedEdge is a sharedEdge for phones registered with IPsec. It tells no
// kernel of them (package ipsec tests that, and the trials of a lost edge).
func protectedEdge(t *testing.T, set ...func(c *config.Config)) *sharedEdge {
	t.Helper()
	e := newSharedEdge(t, append([]func(c *config.Config){func(c *config.Config) {
		c.PCSCF.IPsec = config.IPsec{Enabled: true, Address: "192.0.2.10", PortC: 5100, PortCAlt: 5102, PortS: 5101, SPIMin: 4096, SPIMax: 8192}
	}}, set...)...)
	e.IPsec, _ = ipsec.NewManager(4096, 8192)
	e.IPsec.Disabled = true
	return e
}

const (
	protectedPhone = "198.51.100.7"
	protectedURI   = "sip:alice@198.51.100.7:6101"
)

// agree has the phone at protectedPhone register over an association of its own,
// the n-th that it sets up, beside the one that it has.
func (e *sharedEdge) agree(t *testing.T, n int) *ipsec.SA {
	t.Helper()
	if u := e.ueByContact(protectedURI); u != nil {
		return e.agreed(t, n, u.SA)
	}
	return e.agreed(t, n, nil)
}

// attach is agree for a phone that has been switched off and on: it knows of nothing
// that it had.
func (e *sharedEdge) attach(t *testing.T, n int) *ipsec.SA {
	t.Helper()
	return e.agreed(t, n, nil)
}

func (e *sharedEdge) agreed(t *testing.T, n int, before *ipsec.SA) *ipsec.SA {
	t.Helper()
	pc, ps, err := e.IPsec.AllocSPIs()
	if err != nil {
		t.Fatal(err)
	}
	ue := netip.MustParseAddr(protectedPhone)
	sa := &ipsec.SA{UE: ue, PCSCF: netip.MustParseAddr("192.0.2.10"), PortUC: 6100 + 2*n, PortUS: 6101, PortPC: 5100 + 2*(n%2), PortPS: 5101, SPIUC: uint32(100 + 2*n), SPIUS: uint32(101 + 2*n),
		SPIPC: pc, SPIPS: ps, Alg: "hmac-sha-1-96", EAlg: "aes-cbc", IK: []byte("integrity key " + string(rune('a'+n)) + " "), CK: []byte("encryption key " + string(rune('a'+n)))}
	ch := &registrationChallenge{SA: sa, impi: "alice@ims.test", previous: before, expires: time.Now().Add(time.Minute)}
	e.ues.mu.Lock()
	e.ues.pending[ue] = ch
	e.ues.mu.Unlock()
	in := &sip.Message{Recv: &sip.RecvInfo{Proto: "UDP", Src: netip.AddrPortFrom(ue, uint16(sa.PortUC)), Local: netip.AddrPortFrom(sa.PCSCF, uint16(sa.PortPS))}}
	in.Add(sip.HdrContact, "<"+protectedURI+">")
	in.Add(sip.HdrAuthorization, `Digest username="alice@ims.test", response="ok"`)
	reply := &sip.Message{StatusCode: 200}
	reply.Add(sip.HdrContact, "<"+protectedURI+">;expires=600")
	reply.Add(sip.HdrPAssociatedURI, "<sip:alice@ims.test>")
	e.on200(&proxy.Request{In: in}, reply, true, ch, true)
	return sa
}

// has checks what a node knows of the phone: the associations that go on, as "SPI
// of the P-CSCF's server port/turn".
func (e *sharedEdge) has(t *testing.T, what string, retiring, inUse, next *ipsec.SA, turn int) {
	t.Helper()
	e.ues.mu.RLock()
	defer e.ues.mu.RUnlock()
	u := e.phonesLocked().byContact[contactKey(protectedURI)]
	if u == nil {
		t.Fatalf("%s: the phone is not known", what)
	}
	for _, is := range []struct {
		name      string
		got, want *ipsec.SA
	}{{"retiring", u.RetiringSA, retiring}, {"in use", u.SA, inUse}, {"next", u.NextSA, next}} {
		switch {
		case is.want == nil && is.got == nil:
		case is.want == nil || is.got == nil || !is.got.Same(is.want) || len(is.got.IK) != 16 || len(is.got.CK) != 16:
			t.Errorf("%s: the association %s is %+v, want %+v", what, is.name, is.got, is.want)
		case is.got.Turn != turn:
			t.Errorf("%s: the association %s is at turn %d, want %d", what, is.name, is.got.Turn, turn)
		}
	}
}

// turn is the turn of the phone's association in use, or -1 for none.
func (e *sharedEdge) turn() int {
	e.ues.mu.RLock()
	defer e.ues.mu.RUnlock()
	if u := e.phonesLocked().byContact[contactKey(protectedURI)]; u != nil && u.SA != nil {
		return u.SA.Turn
	}
	return -1
}

// TestProtectedPhonesFollowTheAddress: the nodes that stand by have a phone's
// associations with their keys, for the turn that comes next. The one that takes
// the address goes on with them and says so, and the others prepare for the turn
// after that. So does the one that had the address before.
func TestProtectedPhonesFollowTheAddress(t *testing.T) {
	a, b, c := protectedEdge(t), protectedEdge(t), protectedEdge(t)
	since, _ := a.TakePhones(0)
	sa := a.agree(t, 0)
	a.has(t, "the holder", nil, sa, nil, 0)
	local, peer := netip.AddrPortFrom(sa.PCSCF, 5101), netip.AddrPortFrom(sa.UE, 6100)
	for _, e := range []*sharedEdge{b, c} {
		e.hears(t, a.all()...)
		eventually(t, "the phone at a node that stands by", func() bool { return e.StandbyPhones() == 1 })
		e.has(t, "standing by", nil, sa, nil, 1)
		if n := e.IPsec.Count(); n != 2 {
			t.Errorf("%d SPIs taken at a node that stands by, want the phone's 2", n)
		}
		if e.MatchesSecurityAssociation(local, peer) {
			t.Error("a node that stands by takes requests of the phone")
		}
	}
	since, _ = b.TakePhones(since)
	b.ServePhones()
	if !b.MatchesSecurityAssociation(local, peer) || b.from(peer.String()) != "alice@ims.test" {
		t.Error("the next node does not know the phone")
	}
	eventually(t, "the next node's word", func() bool { return len(b.all()) == 1 })
	b.has(t, "the next node", nil, sa, nil, 1)
	a.LeavePhones(false)
	for _, e := range []*sharedEdge{a, c} {
		e.hears(t, b.all()...)
		eventually(t, "the turn after the next node's", func() bool {
			e.ues.mu.RLock()
			defer e.ues.mu.RUnlock()
			return e.hand.copies.byContact[contactKey(protectedURI)].SA.Turn == 2
		})
		e.has(t, "standing by for the next node", nil, sa, nil, 2)
	}
	a.TakePhones(since)
	a.ServePhones()
	eventually(t, "the word of the first node", func() bool { return strings.Contains(string(a.told().data), `"turn":2`) })
	a.has(t, "the first node again", nil, sa, nil, 2)

	// A phone that deregisters leaves nothing behind.
	b.LeavePhones(false)
	a.removeUEsOf(sa.UE, "", "alice@ims.test")
	b.hears(t, a.told())
	eventually(t, "the SPIs of a phone that has deregistered given back", func() bool { return b.IPsec.Count() == 0 })
	if n := b.StandbyPhones(); n != 0 {
		t.Errorf("%d copies of a phone that has deregistered", n)
	}
}

// TestRenewedAssociations: a phone agrees on new associations when it registers
// again, takes them into use later, and the old ones retire. The nodes that stand
// by follow each step, and keep what is in use as it is.
func TestRenewedAssociations(t *testing.T) {
	a, b := protectedEdge(t), protectedEdge(t)
	a.TakePhones(0)
	step := func(what string, retiring, inUse, next *ipsec.SA, spis int) {
		t.Helper()
		a.has(t, what+", the holder", retiring, inUse, next, 0)
		b.hears(t, a.told())
		eventually(t, what+": the SPIs at the node that stands by", func() bool { return b.IPsec.Count() == spis })
		b.has(t, what+", standing by", retiring, inUse, next, 1)
	}
	first := a.agree(t, 0)
	step("registered", nil, first, nil, 2)
	kept := b.hand.copies.byContact[contactKey(protectedURI)].SA
	second := a.agree(t, 1)
	step("registered again", nil, first, second, 4)

	before := a.told().rev
	a.ObserveProtected(&sip.Message{StatusCode: 200, Recv: &sip.RecvInfo{Local: netip.AddrPortFrom(second.PCSCF, uint16(second.PortPC)), Src: netip.AddrPortFrom(second.UE, uint16(second.PortUS))}})
	eventually(t, "the word of the phone's first answer on the new association", func() bool { return a.told().rev != before })
	step("taken into use", first, second, nil, 4)
	if got := b.hand.copies.byContact[contactKey(protectedURI)].RetiringSA; got != kept {
		t.Error("an association that goes on has been made anew")
	}

	a.expire(time.Now().Add(a.associationGrace() + time.Second))
	if n := a.IPsec.Count(); n != 2 {
		t.Errorf("%d SPIs taken at the holder after the old association has retired", n)
	}
	step("the old one retired", nil, second, nil, 2)
}

// TestPhoneWithoutItsAssociations: a phone that registered with IPsec is not known
// at a node that cannot protect it. Else its calls would go to it in the clear, and
// anybody could call in its name.
func TestPhoneWithoutItsAssociations(t *testing.T) {
	a := protectedEdge(t)
	a.TakePhones(0)
	sa := a.agree(t, 0)
	word := a.told()
	unknown := func(what string, e *sharedEdge) {
		t.Helper()
		e.TakePhones(0)
		if e.known() != 0 || e.ueByContact(protectedURI) != nil || e.MatchesSecurityAssociation(netip.AddrPortFrom(sa.PCSCF, 5101), netip.AddrPortFrom(sa.UE, 6100)) {
			t.Errorf("%s: the phone is served", what)
		}
	}
	for name, set := range map[string]func(c *config.IPsec){
		"other ports":     func(c *config.IPsec) { c.PortS = 5201 },
		"another address": func(c *config.IPsec) { c.Address = "192.0.2.11" },
		"no IPsec":        func(c *config.IPsec) { c.Enabled = false },
	} {
		b := protectedEdge(t, func(c *config.Config) { set(&c.PCSCF.IPsec) })
		if _, err := b.KeepPhones(word.name, word.data, word.rev, word.until); err == nil || !strings.Contains(err.Error(), "5100 and 5101") {
			t.Errorf("a node with %s: %v", name, err)
		}
		unknown("a node with "+name, b)
	}

	// The holder has them in the kernel, and this node may not put them there.
	b := protectedEdge(t)
	word.data = []byte(strings.Replace(string(word.data), `"kernel":false`, `"kernel":true`, 1))
	b.hears(t, word)
	eventually(t, "the kernel asked", func() bool { b.ues.mu.RLock(); defer b.ues.mu.RUnlock(); return !b.hand.warned.IsZero() })
	unknown("a node without the right to change the kernel's associations", b)
	if len(b.hand.waiting) != 1 {
		t.Errorf("%d records wait for another try", len(b.hand.waiting))
	}

	// Its keys are not known: the kernel of the holder does not tell them.
	a.ues.mu.Lock()
	a.ues.byContact[contactKey(protectedURI)].SA.IK = nil
	a.ues.changedLocked(a.ues.byContact[contactKey(protectedURI)])
	a.unlockUEs()
	if strings.Contains(string(a.told().data), "alice") {
		t.Errorf("a phone whose keys are not known was told of: %s", a.told().data)
	}
	b = protectedEdge(t)
	bare := regexp.MustCompile(`"ik":"[^"]*"`).ReplaceAllString(string(word.data), `"ik":""`)
	if _, err := b.KeepPhones(word.name, []byte(bare), word.rev, word.until); err == nil || !strings.Contains(err.Error(), "without keys") {
		t.Errorf("a record without the keys: %v", err)
	}
	unknown("a node that has not got the keys", b)
}

// TestCallAheadOfItsPhone: the next node has a call, and its kernel has not got the
// association of the phone yet, or cannot take it. So it does not know the phone. It
// takes nothing in the clear in that call all the same, as the node before it did
// not. Only a hang-up passes.
func TestCallAheadOfItsPhone(t *testing.T) {
	a, b := protectedEdge(t), protectedEdge(t)
	for _, e := range []*sharedEdge{a, b} {
		connect(t, e.PCSCF)
		e.routeKey.Store(&e.hand.RouteKey)
	}
	a.take(0)
	a.agree(t, 0)
	b.hearsLeg(t, a.leg(a.answer(t, legID, "orig")))
	b.take(a.hand.since)
	if b.liveLegs() != 1 || b.known() != 0 {
		t.Fatalf("%d legs live and %d phones known", b.liveLegs(), b.known())
	}
	open := func(answer func(m *sip.Message)) *transport.Listener {
		l, err := b.Node.E.TM.Listen(transport.ListenerConfig{Name: "p", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0"), Workers: 1}, answer)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	core := open(func(m *sip.Message) { b.Node.E.TL.Receive(byeResponder{}, m) })
	here := open(func(m *sip.Message) { b.Node.E.TL.Receive(b.Node, m) })
	protected := &transport.Listener{Cfg: transport.ListenerConfig{Name: "ps", Proto: "UDP", Addr: netip.MustParseAddrPort("192.0.2.10:5101")}}
	b.Node.SetListeners([]*transport.Listener{here, protected})
	b.SetProtected(map[string][]*transport.Listener{"UDP": {protected}}, nil)
	sender, err := net.Dial("udp4", here.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	rest := "<sip:" + core.LocalAddr().String() + ";lr>"
	entry := a.signedEntry("sip:192.0.2.10:5101;lr;ue;orig", legID, []string{rest}, "")
	for method, want := range map[string]int{sip.MethodInfo: 403, sip.MethodUpdate: 403, sip.MethodBye: 200} {
		req := fmt.Sprintf("%s sip:alice@192.0.2.9 SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=z9hG4bK-%s;rport\r\nMax-Forwards: 70\r\nRoute: <%s>, %s\r\n"+
			"From: <sip:bob@ims.test>;tag=from\r\nTo: <sip:alice@ims.test>;tag=to\r\nCall-ID: %s\r\nCSeq: 9 %[1]s\r\nContent-Length: 0\r\n\r\n",
			method, sender.LocalAddr(), method, entry, rest, legID)
		if _, err := sender.Write([]byte(req)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		_ = sender.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := sender.Read(buf)
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		if res, err := sip.Parse(buf[:n]); err != nil || res.StatusCode != want {
			t.Errorf("%s in the clear: %s, want %d", method, buf[:n], want)
		}
	}
}

// TestKeysStayInMemory: the keys of the associations are in the record that goes to
// the other nodes, and nowhere on a disk.
func TestKeysStayInMemory(t *testing.T) {
	a, b := protectedEdge(t), protectedEdge(t)
	a.TakePhones(0)
	sa := a.agree(t, 0)
	keys := func(raw string) (n int) {
		for _, k := range [][]byte{sa.IK, sa.CK} {
			if strings.Contains(raw, string(k)) || strings.Contains(raw, base64.StdEncoding.EncodeToString(k)) {
				n++
			}
		}
		return n
	}
	if n := keys(string(a.told().data)); n != 2 {
		t.Errorf("%d keys in the record", n)
	}
	b.hears(t, a.told())
	eventually(t, "the copy", func() bool { return b.StandbyPhones() == 1 })
	b.TakePhones(0)
	for name, e := range map[string]*sharedEdge{"the holder": a, "the next one": b} {
		path := filepath.Join(t.TempDir(), "pcscf-ues.json")
		if err := e.SaveFile(path); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(path)
		if !strings.Contains(string(raw), `"spi_ps":`) || keys(string(raw)) != 0 {
			t.Errorf("%s wrote %s", name, raw)
		}
	}
}

// TestApartWithIPsec: TestApart for a phone with associations. The node that takes the
// address says of its old copy whose turn it is. By that it has heard nothing of the
// phone, and the node before it knows better.
func TestApartWithIPsec(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tells func(t *testing.T, a *sharedEdge, first *ipsec.SA) (retiring, inUse, next *ipsec.SA)
	}{
		{"is switched off and on", func(t *testing.T, a *sharedEdge, first *ipsec.SA) (retiring, inUse, next *ipsec.SA) {
			return first, a.attach(t, 1), nil
		}},
		{"agrees on a new one", func(t *testing.T, a *sharedEdge, first *ipsec.SA) (retiring, inUse, next *ipsec.SA) {
			return nil, first, a.agree(t, 1)
		}},
		{"deregisters", func(t *testing.T, a *sharedEdge, first *ipsec.SA) (retiring, inUse, next *ipsec.SA) {
			a.removeUEsOf(first.UE, "", "alice@ims.test")
			return nil, nil, nil
		}},
	} {
		for _, before := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, before the other says something: %v", tc.name, before), func(t *testing.T) {
				a, b, c := protectedEdge(t), protectedEdge(t), protectedEdge(t)
				a.TakePhones(0)
				first := a.agree(t, 0)
				meet(t, a, b, c)
				var retiring, inUse, next *ipsec.SA
				if before {
					retiring, inUse, next = tc.tells(t, a, first)
				}
				was := b.toldOf("of alice@ims.test").rev
				b.TakePhones(a.hand.since)
				b.ServePhones()
				eventually(t, "the second one's word", func() bool { return b.toldOf("of alice@ims.test").rev != was })
				if !before {
					retiring, inUse, next = tc.tells(t, a, first)
				}
				a.LeavePhones(false)
				meet(t, a, b, c)
				for turn, e := range map[int][]*sharedEdge{1: {b}, 2: {a, c}} {
					for _, e := range e {
						if inUse != nil {
							e.has(t, "after they have heard each other", retiring, inUse, next, turn)
						} else if n, all := e.known(), e.StandbyPhones(); n+all != 0 || e.IPsec.Count() != 0 && e != a { // which has them for a moment more
							t.Errorf("a phone that has deregistered: %d known, %d copies, %d SPIs", n, all, e.IPsec.Count())
						}
					}
				}
			})
		}
	}
}

// TestTwoHoldersWithIPsec: two nodes hear each other, and both have the address of a
// phone with an association. They do not answer each other without end. The one that
// took the address first leaves the association as it is, and has the turn after the
// other one's ready as soon as it has given way. If it goes on instead, it takes that
// turn: the other one may have sent something to the phone.
func TestTwoHoldersWithIPsec(t *testing.T) {
	for _, stays := range []bool{false, true} {
		t.Run(fmt.Sprintf("the first one stays: %v", stays), func(t *testing.T) {
			a, b, c := protectedEdge(t), protectedEdge(t), protectedEdge(t)
			a.TakePhones(0)
			sa := a.agree(t, 0)
			meet(t, a, b, c)
			b.TakePhones(a.hand.since)
			b.ServePhones()
			eventually(t, "the second one's word", func() bool { return strings.Contains(string(b.toldOf("of alice@ims.test").data), `"turn":1`) })
			meet(t, a, b, c)
			a.has(t, "the first one, as both have the address", nil, sa, nil, 0)
			b.has(t, "the second one", nil, sa, nil, 1)
			c.has(t, "the one that stands by", nil, sa, nil, 2)
			now, others, turn := b, []*sharedEdge{a, c}, 1
			if stays {
				now, others, turn = a, []*sharedEdge{b, c}, 2
				b.LeavePhones(false)
				a.ues.mu.Lock()
				a.hand.beside = time.Now().Add(-againSoon)
				a.ues.mu.Unlock()
				a.sweepShared(time.Now())
				eventually(t, "the turn after the one that has given way", func() bool { return a.turn() == 2 && a.PhonesWaiting() == 0 })
			} else {
				a.LeavePhones(false)
			}
			meet(t, a, b, c)
			now.has(t, "the one that has the address", nil, sa, nil, turn)
			for _, e := range others {
				e.has(t, "the others", nil, sa, nil, turn+1)
			}
		})
	}
}

// TestChallengeAfterTheAddress: a phone has asked an edge to register it, and the address
// goes before the core has answered. The phone asks again with the same SPIs and ports, and
// agrees on an association with the next edge. The first one has that ready, and leaves it
// alone when the core's answer comes after all.
func TestChallengeAfterTheAddress(t *testing.T) {
	simple := func(c *config.Config) { c.PCSCF.IPsec.PortCAlt = 0 } // else it wants a kernel
	a, b := protectedEdge(t, simple), protectedEdge(t, simple)
	a.TakePhones(0)
	b.TakePhones(a.hand.since)
	sa := b.agree(t, 0)
	answered := func() bool {
		r := &proxy.Request{In: &sip.Message{Method: sip.MethodRegister}}
		resp := &sip.Message{StatusCode: 401}
		resp.Add(sip.HdrWWWAuthenticate, `Digest realm="ims.test", nonce="n", ck="000102030405060708090a0b0c0d0e0f", ik="101112131415161718191a1b1c1d1e1f"`)
		offer := ipsec.Mechanism{Alg: sa.Alg, EAlg: sa.EAlg, SPIC: sa.SPIUC, SPIS: sa.SPIUS, PortC: sa.PortUC, PortS: sa.PortUS}
		return a.on401(r, resp, sa.UE, sa.PCSCF, offer, true, nil)
	}
	if !answered() || len(a.ues.pending) != 1 || a.IPsec.Count() != 2 {
		t.Fatalf("the edge that has the address: %d being set up, %d SPIs", len(a.ues.pending), a.IPsec.Count())
	}
	a.LeavePhones(false)
	meet(t, a, b)
	a.has(t, "the edge that had the address", nil, sa, nil, 1)
	if set := answered(); set || len(a.ues.pending) != 0 || a.IPsec.Count() != 2 {
		t.Errorf("an answer after that is taken: %v, %d being set up, %d SPIs of the phone's 2", set, len(a.ues.pending), a.IPsec.Count())
	}
}

// TestTurnHeardOfLate: an edge that was frozen takes the address back, and does not know
// that another one had it meanwhile. The phone has heard packets of that one's turn. This
// edge goes on behind it as soon as anybody tells of it, also by a record that is outdated
// otherwise. Of such a record it takes nothing else.
func TestTurnHeardOfLate(t *testing.T) {
	const alice = "of alice@ims.test"
	// lost has the second edge take the address from the first one, which does not
	// hear of it, and be lost. The third one stands by.
	lost := func(t *testing.T) (a, b, c *sharedEdge, sa *ipsec.SA) {
		a, b, c = protectedEdge(t), protectedEdge(t), protectedEdge(t)
		a.TakePhones(0)
		sa = a.agree(t, 0)
		meet(t, a, b, c)
		b.TakePhones(a.hand.since)
		b.ServePhones()
		eventually(t, "the second one's word", func() bool { return strings.Contains(string(b.toldOf(alice).data), `"turn":1`) })
		return a, b, c, sa
	}
	back := func(t *testing.T, a *sharedEdge) {
		a.LeavePhones(false)
		a.TakePhones(0)
		a.ServePhones()
		eventually(t, "the first one's word", func() bool { return a.toldOf(alice).rev > a.hand.held })
	}
	t.Run("from one that stands by", func(t *testing.T) {
		a, b, c, sa := lost(t)
		meet(t, b, c)
		back(t, a)
		a.has(t, "the first one again", nil, sa, nil, 0)
		meet(t, a, c)
		a.has(t, "once it has been told", nil, sa, nil, 2)
		c.has(t, "the one that stands by", nil, sa, nil, 3)
	})
	t.Run("from one that stands by, and nobody goes by that", func(t *testing.T) {
		a, b, c, _ := lost(t)
		meet(t, b, c)
		back(t, a)
		w := a.toldOf(alice)
		for i := range 3 { // it is said once, or they would answer each other without end
			if w.rev++; c.hears(t, w) != (i == 0) {
				t.Errorf("answered the %d. time: %v", i+1, i != 0)
			}
		}
		back(t, a) // which has it from now on, and may never have heard the answer
		if !c.hears(t, a.toldOf(alice)) {
			t.Error("not said again when the address has been taken again")
		}
	})
	t.Run("from the one that was lost", func(t *testing.T) {
		a, b, c, sa := lost(t)
		meet(t, a, c)
		back(t, a)
		u := a.ueByContact(protectedURI)
		a.hears(t, b.toldOf(alice))
		eventually(t, "the turn after that one's", func() bool { return a.turn() == 2 && strings.Contains(string(a.toldOf(alice).data), `"turn":2`) })
		if now := a.ueByContact(protectedURI); !now.Expires.Equal(u.Expires) || !now.Registered.Equal(u.Registered) {
			t.Errorf("the registration has changed: %+v, was %+v", now, u)
		}
		meet(t, a, c)
		c.has(t, "the one that stands by", nil, sa, nil, 3)
	})
	t.Run("while the kernel was told of it", func(t *testing.T) {
		_, b, c, _ := lost(t)
		c.ues.mu.Lock()
		c.hand.associating = true // the test does it
		c.ues.mu.Unlock()
		c.hears(t, b.toldOf(alice))
		_, _, w, list, _ := c.nextAssociations()
		if w == nil || len(list) != 1 || !list[0].raise {
			t.Fatalf("the kernel is told of %v", list)
		}
		c.TakePhones(b.hand.since)
		c.ues.mu.Lock()
		c.ues.dueLocked(c.ues.byContact[contactKey(protectedURI)].sub)
		c.unlockUEs()
		if _, again := c.installed(w, nil, nil); !again || c.turn() != 2 {
			t.Errorf("the kernel is at turn 2, and the edge says turn %d: %v", c.turn(), again)
		}
	})
	t.Run("before its turn has come", func(t *testing.T) {
		_, b, c, _ := lost(t) // the third one knows that the second had the address, and no more
		c.saMu.Lock()
		c.TakePhones(b.hand.since)
		c.ServePhones()
		c.ues.mu.Lock()
		c.ues.toldLocked(c.ues.byContact[contactKey(protectedURI)]) // the phone registers
		c.unlockUEs()
		c.saMu.Unlock()
		eventually(t, "a turn that nobody has used", func() bool { return c.turn() == 3 })
	})
}

// TestReceivedByTheNodeBefore: the record of a phone says which of its packets have
// come, and goes out again a moment after the phone has begun a call or sent a text. The
// next node has it by the time it takes the address, and one after that has what both
// have received.
func TestReceivedByTheNodeBefore(t *testing.T) {
	const alice = "of alice@ims.test"
	a, b, c := protectedEdge(t), protectedEdge(t), protectedEdge(t)
	a.TakePhones(0)
	sa := a.agree(t, 0)
	sends := func(e *sharedEdge, method, toTag string, n uint32) (told bool) {
		t.Helper()
		was := e.toldOf(alice).rev
		e.ues.mu.Lock()
		e.ues.byContact[contactKey(protectedURI)].SA.Received[0] = ipsec.Received{Seq: n, Seen: 1} // for want of a kernel
		e.ues.mu.Unlock()
		m := &sip.Message{Method: method, Recv: &sip.RecvInfo{Local: netip.AddrPortFrom(sa.PCSCF, uint16(sa.PortPS)), Src: netip.AddrPortFrom(sa.UE, uint16(sa.PortUC))}}
		m.Add(sip.HdrTo, "<sip:bob@ims.test>"+toTag)
		for range 3 { // it is sent again before it is answered
			e.ObserveProtected(m)
		}
		time.Sleep(3 * beganWait / 2)
		return e.toldOf(alice).rev != was
	}
	meet(t, a, b, c)
	for _, tc := range []struct {
		method, toTag string
		told          bool
	}{{sip.MethodInvite, "", true}, {sip.MethodMessage, "", true}, {sip.MethodInfo, ";tag=x", false}, {sip.MethodRegister, "", false}} {
		if told := sends(a, tc.method, tc.toTag, 4); told != tc.told {
			t.Errorf("the record goes out after %s%s: %v", tc.method, tc.toTag, told)
		}
	}
	has := func(what string, e *sharedEdge, want ipsec.Received) {
		t.Helper()
		e.ues.mu.RLock()
		defer e.ues.mu.RUnlock()
		if got := e.phonesLocked().byContact[contactKey(protectedURI)].SA.Received; got != [2]ipsec.Received{want} {
			t.Errorf("%s has %b as received, want %b", what, got, want)
		}
	}
	meet(t, a, b, c)
	has("the node that stands by", b, ipsec.Received{Seq: 4, Seen: 1})
	b.TakePhones(a.hand.since)
	b.ServePhones()
	eventually(t, "the next node's word", func() bool { return strings.Contains(string(b.toldOf(alice).data), `"turn":1`) })
	a.LeavePhones(false)
	sends(b, sip.MethodInvite, "", 6)
	meet(t, a, b, c)
	has("the one that had the address", a, ipsec.Received{Seq: 6, Seen: 0b101})
	has("the third one", c, ipsec.Received{Seq: 6, Seen: 0b101})
	a.has(t, "with the turn after the next node's", nil, sa, nil, 2)
}

// TestSPIsOfTheNextNode: the first node to have the address gives out its SPIs from the
// first one on, as a server alone does. The next one begins elsewhere: it may not have
// heard of the last phones that registered with the first, or that one goes on beside it.
func TestSPIsOfTheNextNode(t *testing.T) {
	a, b := protectedEdge(t), protectedEdge(t)
	for _, e := range []*sharedEdge{a, b} {
		e.IPsec, _ = ipsec.NewManager(4096, 1<<31-1)
		e.IPsec.Disabled = true
	}
	since, _ := a.TakePhones(0)
	if sa := a.agree(t, 0); sa.SPIPC != 4096 || sa.SPIPS != 4097 {
		t.Errorf("the first node gave out %d and %d", sa.SPIPC, sa.SPIPS)
	}
	meet(t, a, b)
	b.TakePhones(since)
	if pc, ps, err := b.IPsec.AllocSPIs(); err != nil || pc < 5000 || ps < 5000 {
		t.Errorf("the next one gives out %d and %d (%v)", pc, ps, err)
	}
}

// TestTurnThatNobodyTold: a node took the address, and was lost before it had said
// of every phone that it was its turn. The next one leaves room for what it used.
func TestTurnThatNobodyTold(t *testing.T) {
	a, c := protectedEdge(t), protectedEdge(t)
	since, _ := a.TakePhones(0)
	sa := a.agree(t, 0)
	c.hears(t, a.told())
	eventually(t, "the copy", func() bool { return c.StandbyPhones() == 1 })
	c.TakePhones(since + 1) // what the lost one's claim said
	c.ServePhones()
	eventually(t, "the next one's word", func() bool { return len(c.all()) == 1 })
	c.has(t, "after a turn that nobody told", nil, sa, nil, 3)
	if !strings.Contains(string(c.told().data), `"turn":3`) {
		t.Errorf("it told %s", c.told().data)
	}
}

// TestRecordsWaitForTheKernel: a later record takes the place of one that waits,
// and one that comes while the phone is registering here waits until that is done.
func TestRecordsWaitForTheKernel(t *testing.T) {
	a, b := protectedEdge(t), protectedEdge(t)
	a.TakePhones(0)
	a.agree(t, 0)
	registered := a.told()
	a.removeUEsOf(netip.MustParseAddr(protectedPhone), "", "alice@ims.test")
	b.saMu.Lock() // the kernel is slow
	b.hears(t, registered, a.told(), registered)
	b.saMu.Unlock()
	idle := func(e *sharedEdge) func() bool {
		return func() bool { e.ues.mu.RLock(); defer e.ues.mu.RUnlock(); return !e.hand.associating }
	}
	eventually(t, "the kernel to follow", idle(b))
	if b.StandbyPhones() != 0 || b.IPsec.Count() != 0 || len(b.hand.waiting) != 0 {
		t.Errorf("a phone that deregistered while its record waited: %d copies, %d SPIs, %d records", b.StandbyPhones(), b.IPsec.Count(), len(b.hand.waiting))
	}

	// The later one comes while the kernel is told of the earlier one's.
	for _, next := range []word{a.told(), registered} {
		b = protectedEdge(t)
		b.hand.associating = true // the test does what has to be done
		first := registered
		first.rev--
		b.hears(t, first)
		_, _, w, list, _ := b.nextAssociations()
		if w == nil || len(list) != 1 {
			t.Fatalf("the record does not wait for its association: %v", list)
		}
		added, err := b.install(list)
		b.hears(t, next)
		if gone, again := b.installed(w, added, err); len(gone) != 0 || again {
			t.Errorf("%d phones have gone, tell again: %v", len(gone), again)
		}
		for b.associate() {
		}
		want := 1
		if next.rev == a.told().rev {
			want = 0
		}
		if s := b.hand.copies.subs[next.name]; b.StandbyPhones() != want || b.IPsec.Count() != 2*want || s == nil || s.at != next.rev {
			t.Errorf("after a record that came in the middle: %d copies and %d SPIs, want %d and %d; the last word is %+v", b.StandbyPhones(), b.IPsec.Count(), want, 2*want, s)
		}
	}

	c := protectedEdge(t)
	c.TakePhones(0)
	ue := netip.MustParseAddr(protectedPhone)
	c.ues.pending[ue] = &registrationChallenge{SA: &ipsec.SA{UE: ue}, expires: time.Now().Add(time.Minute)}
	c.hears(t, registered)
	eventually(t, "the kernel to follow", idle(c))
	if c.known() != 0 || len(c.hand.waiting) != 1 {
		t.Errorf("a record that came while the phone was registering: %d phones known, %d records wait", c.known(), len(c.hand.waiting))
	}
	c.ues.mu.Lock()
	delete(c.ues.pending, ue)
	c.ues.mu.Unlock()
	eventually(t, "the phone, once that is over", func() bool { return c.known() == 1 })
	eventually(t, "the word that it is this node's turn", func() bool { return len(c.all()) == 1 })
}

// TestPortsOfAnotherPhone: an address went to another phone, which registered from
// the same ports. The kernel has room for one association between them. In whatever
// order the records come, that is the later phone's.
func TestPortsOfAnotherPhone(t *testing.T) {
	a := protectedEdge(t)
	a.TakePhones(0)
	a.agree(t, 0)
	first := a.told()
	second := word{name: "of bob@ims.test", rev: first.rev + 1, until: first.until}
	later := regexp.MustCompile(`"(registered|refreshed)":"[^"]*"`).ReplaceAllString(string(first.data), `"$1":"`+time.Now().Format(time.RFC3339Nano)+`"`)
	for from, to := range map[string]string{"alice@": "bob@", `"spi_pc":4096`: `"spi_pc":4196`, `"spi_ps":4097`: `"spi_ps":4197`, `"spi_uc":100`: `"spi_uc":200`, `"spi_us":101`: `"spi_us":201`} {
		if !strings.Contains(later, from) {
			t.Fatalf("no %s in %s", from, later)
		}
		later = strings.ReplaceAll(later, from, to)
	}
	second.data = []byte(later)
	for _, order := range [][]word{{first, second}, {second, first}} {
		b := protectedEdge(t)
		for _, w := range order {
			b.hears(t, w)
			eventually(t, "the kernel to follow", func() bool { b.ues.mu.RLock(); defer b.ues.mu.RUnlock(); return !b.hand.associating })
		}
		b.TakePhones(0)
		if got := b.from(protectedPhone + ":6100"); got != "bob@ims.test" || b.known() != 1 || b.IPsec.Count() != 2 {
			t.Errorf("records in the order %s, %s: a request is taken for %s's, %d phones known, %d SPIs", order[0].name, order[1].name, got, b.known(), b.IPsec.Count())
		}
	}
}

// TestAssociationsAfterARestart: a holder that restarts has its phones from its
// disk and their associations in the kernel, without keys. It gets the keys back
// from there, so that another node can go on with them. What a node that stood by
// has left in the kernel goes when it starts again. It needs what
// ipsec.TestKernelHandover does.
func TestAssociationsAfterARestart(t *testing.T) {
	if os.Getenv("HYPERION_IPSEC_NETNS") != "1" {
		t.Skip("needs root in a dedicated network namespace (HYPERION_IPSEC_NETNS=1)")
	}
	edge := func() *sharedEdge {
		e := protectedEdge(t)
		e.IPsec.Disabled = false
		return e
	}
	kernel := func() (spis []int) {
		t.Helper()
		states, err := netlink.XfrmStateList(netlink.FAMILY_V4)
		if err != nil {
			t.Fatal(err)
		}
		for _, st := range states {
			spis = append(spis, st.Spi)
		}
		slices.Sort(spis)
		return spis
	}
	path := filepath.Join(t.TempDir(), "pcscf-ues.json")
	a := edge()
	a.TakePhones(0)
	sa := a.agree(t, 0)
	sa.Turn = 3 // it has come from other nodes
	if err := a.IPsec.Install(sa); err != nil || !sa.Kernel {
		t.Fatal("not in the kernel: ", err)
	}
	a.LeavePhones(true)
	if err := a.SaveFile(path); err != nil {
		t.Fatal(err)
	}

	again := edge()
	again.Start(path)
	again.TakePhones(0)
	again.ServePhones()
	eventually(t, "the word of the node that has restarted", func() bool { return len(again.all()) == 1 })
	again.has(t, "restarted", nil, sa, nil, 3)
	if got, want := kernel(), []int{100, 101, int(sa.SPIPC), int(sa.SPIPS)}; !slices.Equal(got, want) {
		t.Errorf("the kernel has the SPIs %v, want %v", got, want)
	}

	// The same kernel serves for a node that stands by: it raises what is there.
	b := edge()
	b.hears(t, again.told())
	eventually(t, "the copy", func() bool { return b.StandbyPhones() == 1 })
	b.has(t, "standing by", nil, sa, nil, 4)
	out, err := netlink.XfrmStateGet(&netlink.XfrmState{Dst: sa.UE.AsSlice(), Proto: netlink.XFRM_PROTO_ESP, Spi: int(sa.SPIUS)})
	if err != nil || out.Replay == nil || out.Replay.OSeq != 4<<24 {
		t.Errorf("a node that stands by would go on after %v: %v", out, err)
	}

	// Somebody clears the kernel. The next word of the phone puts it right.
	if err := netlink.XfrmStateFlush(netlink.XFRM_PROTO_ESP); err != nil {
		t.Fatal(err)
	}
	word := again.told()
	word.rev, word.data = word.rev+1, []byte(strings.Replace(string(word.data), `"turn":3`, `"turn":4`, 1))
	b.hears(t, word)
	eventually(t, "the associations made anew", func() bool { return len(kernel()) == 4 && b.turn() == 5 })
	b.has(t, "after the kernel was cleared", nil, sa, nil, 5)

	// It is killed, and has no phones on its disk.
	c := edge()
	c.Start(filepath.Join(t.TempDir(), "none"))
	eventually(t, "what the node before it has left to go", func() bool { return len(kernel()) == 0 })
	c.hears(t, again.told())
	eventually(t, "the associations of the record", func() bool { return len(kernel()) == 4 && c.StandbyPhones() == 1 })

	// A phone that has deregistered here has one of the SPIs for some seconds more. It
	// keeps it as long, and the record does not wait for much longer.
	d := edge()
	d.Start(filepath.Join(t.TempDir(), "none"))
	eventually(t, "the kernel to be empty", func() bool { return len(kernel()) == 0 })
	gone := &ipsec.SA{UE: netip.MustParseAddr("198.51.100.8"), PCSCF: sa.PCSCF, PortUC: 6100, PortUS: 6101, PortPC: 5100, PortPS: 5101, SPIUC: 7, SPIUS: 8, SPIPC: sa.SPIPS, SPIPS: 9000,
		Alg: "hmac-sha-1-96", EAlg: "null", IK: make([]byte, 16)}
	if err := d.IPsec.Install(gone); err != nil {
		t.Fatal(err)
	}
	d.hears(t, again.told())
	eventually(t, "the kernel to refuse", func() bool { d.ues.mu.RLock(); defer d.ues.mu.RUnlock(); return d.hand.soon })
	if got := kernel(); !slices.Equal(got, []int{7, 8, int(sa.SPIPS), 9000}) || d.StandbyPhones() != 0 {
		t.Errorf("the kernel has the SPIs %v, and %d phones are kept", got, d.StandbyPhones())
	}
	d.IPsec.Remove(gone)
	eventually(t, "the phone, once the other one has let go of the SPI", func() bool { return len(kernel()) == 4 && d.StandbyPhones() == 1 })
}
