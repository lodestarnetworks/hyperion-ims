//go:build linux

package app

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// Sent only over the private worker pipes. The active reader must have
// learnt all four RTP sources. RTCP is silent throughout this trial.
type drillProof struct {
	Pair [2]media.SessionToken
	RTP  [2][2]netip.AddrPort // [leg][side]
}

var errDrillUnlatched = errors.New("still waiting for the four drill RTP sources")

func (d *drillWorker) observed(pair drillPair) (drillProof, error) {
	tokens, err := pair.validate(d.pairs)
	if err != nil || !d.r.PairActive(tokens) {
		return drillProof{}, errors.New("inactive drill pair")
	}
	proof := drillProof{Pair: tokens}
	for i, leg := range pair {
		// Snapshot loads each peer before its latch. Read the peers again
		// after observing both latches, to exclude a first-packet race.
		first, ok := d.r.Snapshot(leg.Key)
		if !ok || len(first.Streams) != 1 || !first.Streams[0].Latched[0][0] || !first.Streams[0].Latched[1][0] {
			return drillProof{}, errDrillUnlatched
		}
		s, ok := d.r.Snapshot(leg.Key)
		if !ok || len(s.Streams) != 1 || s.Streams[0].Latched != [2][2]bool{{true, false}, {true, false}} {
			return drillProof{}, errors.New("unexpected drill latch state")
		}
		s.Streams[0].Latched = [2][2]bool{}
		if !reflect.DeepEqual(s, leg) {
			return drillProof{}, errors.New("drill session changed since installation")
		}
		for side := range proof.RTP[i] {
			at, err := netip.ParseAddrPort(s.Streams[0].Peers[side][0])
			if err != nil {
				return drillProof{}, errors.New("invalid observed drill peer")
			}
			proof.RTP[i][side] = at
		}
	}
	return proof, nil
}

func (d *drillWorker) prove() ([]drillProof, error) {
	if d.queue == nil || d.queue.listener == nil || d.queue.released || len(d.live) == 0 {
		return nil, errors.New("expected a running drill sender")
	}
	out := make([]drillProof, 0, len(d.live))
	for _, pair := range d.live {
		p, err := d.observed(pair)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// Build detached stream records only after matching the actual observations
// to the immutable installation. A replay for a reused call key cannot match.
func (d *drillWorker) proofCopies(batch []drillProof) ([]drillPair, error) {
	if len(batch) == 0 || len(batch) != len(d.live) {
		return nil, errors.New("incomplete drill proof batch")
	}
	seen := make(map[string]bool, len(batch))
	copies := make([]drillPair, len(batch))
	for n, p := range batch {
		key := p.Pair[0].Key
		pair, ok := d.live[key]
		current, err := pair.validate(d.pairs)
		if !ok || err != nil || current != p.Pair || seen[key] {
			return nil, errors.New("missing, repeated or stale drill pair")
		}
		seen[key] = true
		for i := range pair {
			st := pair[i].Streams[0]
			for side, at := range p.RTP[i] {
				if !at.IsValid() || at.String() != st.Peers[side][0] {
					return nil, errors.New("drill source differs from the installed peer")
				}
				st.Peers[side][0], st.Latched[side][0] = at.String(), true
			}
			pair[i].Streams = []media.StreamSnapshot{st}
		}
		copies[n] = pair
	}
	return copies, nil
}

// The single command loop excludes install, release and wake while readers
// are gated. Restore updates the existing sockets in place. Any failure
// after preflight aborts the fixture with the gate still closed.
func (d *drillWorker) prime(batch []drillProof) error {
	q := d.queue
	if q == nil || q.listener != nil || q.released || q.wake == nil || len(q.pending) != 0 || len(q.groups) != len(d.live) {
		return errors.New("expected a gated drill receiver")
	}
	copies, err := d.proofCopies(batch)
	if err != nil {
		return err
	}
	total := 2 * len(batch)
	if active, standby := d.r.RelayCounts(); active != total || standby != 0 {
		return errors.New("unexpected relay count before drill sync")
	}
	for i, p := range batch {
		if _, ok := q.groups[p.Pair[0].Incarnation]; !ok || !d.r.PairActive(p.Pair) {
			return errors.New("stale queued drill pair")
		}
		for j, leg := range d.live[p.Pair[0].Key] {
			s, ok := d.r.Snapshot(leg.Key)
			if !ok || !reflect.DeepEqual(s, leg) && !reflect.DeepEqual(s, copies[i][j]) {
				return errors.New("drill receiver changed since installation")
			}
		}
	}
	return d.restoreGatedProof(batch, copies)
}

// Both fixtures verify every proof and every current session before
// entering this function. Only closed gates can reach this point.
func (d *drillWorker) restoreGatedProof(batch []drillProof, copies []drillPair) error {
	total := 2 * len(batch)
	vip := netip.MustParseAddr(routedVIP)
	if len(d.r.Standby(vip)) != total {
		return errors.New("incomplete drill standby")
	}
	for _, pair := range copies {
		for _, s := range pair {
			if d.r.Restore(s) != nil {
				return errors.New("could not restore drill sources")
			}
		}
	}
	if len(d.r.Activate(vip)) != total {
		return errors.New("incomplete drill activation")
	}
	for _, p := range batch {
		if got, err := d.observed(d.live[p.Pair[0].Key]); err != nil || got != p {
			return errors.New("drill receiver did not retain the learned sources")
		}
	}
	return nil
}

func TestDrillLatchProof(t *testing.T) {
	pair := testDrillPair()
	d := drillWorker{pairs: 4, live: map[string]drillPair{pair[0].Key: pair}}
	token, err := pair.validate(d.pairs)
	lossCheck(t, err)
	p := drillProof{Pair: token, RTP: [2][2]netip.AddrPort{
		{netip.MustParseAddrPort("192.0.2.60:43001"), netip.MustParseAddrPort(drillMediaIP + ":32004")},
		{netip.MustParseAddrPort(drillMediaIP + ":32002"), netip.MustParseAddrPort("192.0.2.184:45000")},
	}}
	reject := func(batch ...drillProof) {
		t.Helper()
		if got, err := d.proofCopies(batch); err == nil || got != nil {
			t.Fatal("accepted invalid drill evidence")
		}
	}
	reject()
	bad := p
	bad.Pair[1].Incarnation = "33333333333333333333333333333333"
	reject(bad)
	bad = p
	bad.Pair[0].Key = "missing"
	reject(bad)
	bad = p
	bad.RTP[1][0] = p.RTP[0][1]
	reject(bad)
	bad = p
	bad.RTP[0][0] = netip.AddrPort{}
	reject(bad)
	d.live["other"] = testDrillPair()
	reject(p)
	reject(p, p)
	delete(d.live, "other")
	copies, err := d.proofCopies([]drillProof{p})
	lossCheck(t, err)
	for i, s := range copies[0] {
		if s.Streams[0].Latched != [2][2]bool{{true, false}, {true, false}} {
			t.Fatal("wrong learned direction")
		}
		copies[0][i].Streams[0].Peers[0][0] = ""
	}
	if !reflect.DeepEqual(d.live[p.Pair[0].Key], testDrillPair()) {
		t.Fatal("changed the original unlatched installation")
	}
}

// Two local relay instances use the same private socket handover as the
// trial. The private namespace has only loopback, including the two phones.
func TestDrillLatchTransfer(t *testing.T) {
	requireLossNamespace(t)
	if _, ok := any((*media.Relay)(nil)).(drillSocketProvider); !ok {
		t.Skip("requires -tags hyperion_relay_lab")
	}
	if os.Getenv("HYPERION_DRILL_LATCH_CHILD") != "1" {
		exe, err := os.Executable()
		lossCheck(t, err)
		cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestDrillLatchTransfer$", "-test.timeout=20s")
		cmd.Env = append(os.Environ(), "HYPERION_DRILL_LATCH_CHILD=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated latch transfer: %v\n%s", err, output)
		}
		return
	}
	ifaces, err := net.Interfaces()
	lossCheck(t, err)
	if len(ifaces) != 1 || ifaces[0].Name != "lo" || ifaces[0].Flags&net.FlagUp != 0 {
		t.Fatal("expected a fresh network namespace")
	}
	lo, err := netlink.LinkByName("lo")
	lossCheck(t, err)
	lossCheck(t, netlink.LinkSetUp(lo))
	for _, ip := range []string{drillMediaIP, "192.0.2.60", "192.0.2.184"} {
		addr, err := netlink.ParseAddr(ip + "/32")
		lossCheck(t, err)
		lossCheck(t, netlink.AddrAdd(lo, addr))
	}
	dir, err := os.MkdirTemp("", "latch-")
	lossCheck(t, err)
	defer os.RemoveAll(dir)
	const pairs = 500 // includes the two phone ports on this same host
	ip := netip.MustParseAddr(drillMediaIP)
	worker := func(name string) *drillWorker {
		r, err := media.NewRelay([]media.Interface{{Bind: ip}}, 32000, 31999+2*pairs, time.Minute, time.Minute)
		lossCheck(t, err)
		q := newDrillQueue(t, lossSpec{Name: name, Role: &groundRole{SocketPath: filepath.Join(dir, "sockets")}}, r)
		return &drillWorker{r: r, queue: q, pairs: pairs, live: make(map[string]drillPair)}
	}
	active, backup := worker("relay0"), worker("relay1")
	pair := testDrillPair()
	pair[0].Streams[0].Peers[0] = [2]string{"192.0.2.60:32800", "192.0.2.60:32801"}
	pair[1].Streams[0].Peers[1] = [2]string{"192.0.2.184:32802", "192.0.2.184:32803"}
	var phones [2]*net.UDPConn
	for i := range phones {
		at := netip.MustParseAddrPort(pair[i].Streams[0].Peers[i][0])
		phones[i], err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(at))
		lossCheck(t, err)
		defer phones[i].Close()
	}
	lossCheck(t, backup.apply(drillOperation{Install: &pair}))
	lossCheck(t, active.apply(drillOperation{Install: &pair}))
	conflict := testDrillPair()
	for i, side := range []string{"orig", "term"} {
		conflict[i].CallID = "1234567890abcdef-76543210"
		conflict[i].Key = calls.Key("pcscf", conflict[i].CallID, side)
	}
	_, err = conflict.validate(pairs)
	lossCheck(t, err)
	if backup.apply(drillOperation{Install: &conflict}) == nil || len(backup.queue.groups) != 1 {
		t.Fatal("a reused generation disturbed the original readers")
	}
	if got, err := active.prove(); !errors.Is(err, errDrillUnlatched) || got != nil {
		t.Fatal("an offer alone must not establish any RTP source")
	}
	talk := func(i int, seq byte) {
		t.Helper()
		pkt := [172]byte{0x80, 8, 0, seq, 0, 0, 0, 160, 0, 0, 0, byte(i + 1)}
		port := pair[i].Streams[0].Ports[i]
		_, err := phones[i].WriteToUDPAddrPort(pkt[:], netip.AddrPortFrom(ip, uint16(port)))
		lossCheck(t, err)
		lossCheck(t, phones[1-i].SetReadDeadline(time.Now().Add(time.Second)))
		var heard [172]byte
		n, _, err := phones[1-i].ReadFromUDPAddrPort(heard[:])
		lossCheck(t, err)
		if n != len(pkt) || heard != pkt {
			t.Fatal("incorrect drill audio")
		}
	}
	talk(0, 1)
	if got, err := active.prove(); !errors.Is(err, errDrillUnlatched) || got != nil {
		t.Fatal("one direction alone established all sources")
	}
	talk(1, 1)
	batch, err := active.prove()
	lossCheck(t, err)
	if len(batch) != 1 || active.prime(batch) == nil {
		t.Fatal("unexpected sender state")
	}
	lossCheck(t, backup.prime(batch))
	if st := backup.counters(); st.In+st.Out != 0 || st.Pending != 0 || st.Active != 2 {
		t.Fatal("backup carried traffic before release")
	}
	end := drillOperation{Delete: &batch[0].Pair}
	lossCheck(t, active.apply(end))
	backup.queue.release(t)
	if backup.prime(batch) == nil {
		t.Fatal("updated live readers")
	}
	talk(0, 2)
	talk(1, 2)
	if st := backup.counters(); st.Local != 2 || st.Errors != 0 {
		t.Fatal("first packets did not use both learned local paths")
	}
	lossCheck(t, backup.apply(end))
}
