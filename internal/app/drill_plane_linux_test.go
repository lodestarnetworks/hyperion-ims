//go:build linux

package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// Lab only. With a separate address in SDP, the lifetime of the UDP sockets
// need not be the lifetime of the elected SIP node. This is a single-host
// experiment. The local supervisor, its pipes and the unicast route are a
// single point of failure. No claim about partitions or remote liveness.
const drillMediaIP = "198.51.100.40"

type drillOperation struct {
	Audit   bool `json:",omitempty"`
	Wake    bool
	Prove   bool
	Prime   []drillProof `json:",omitempty"`
	Install *drillPair
	Delete  *[2]media.SessionToken
}

type drillCounters struct {
	Datagrams                           *drillUDP `json:",omitempty"`
	Active, Pending, Installed, Deleted int
	Waiting, Notified                   int
	In, Out, Local, Errors              uint64
}

type drillWorker struct {
	queue              *drillQueue
	r                  *media.Relay
	pairs              int
	live               map[string]drillPair
	installed, deleted int
}

// Serialized by the worker's one private command pipe. Activate promotes
// every pending leg for this address, so never leave a partial install.
func (d *drillWorker) apply(op drillOperation) error {
	if op.Audit || op.Wake || op.Prove || op.Prime != nil || (op.Install == nil) == (op.Delete == nil) {
		return errors.New("expected exactly one operation")
	}
	if op.Delete != nil {
		token := *op.Delete
		current, err := d.live[token[0].Key].validate(d.pairs)
		if err != nil || current != token {
			return errors.New("mismatched release")
		}
		if _, ok := d.r.DeletePair(token); !ok {
			return errors.New("stale release")
		}
		if d.queue != nil {
			d.queue.retire(token[0].Incarnation)
		}
		delete(d.live, token[0].Key)
		d.deleted++
		return nil
	}
	pair := *op.Install
	token, err := pair.validate(d.pairs)
	if err != nil {
		return err
	}
	if old, ok := d.live[token[0].Key]; ok {
		if !reflect.DeepEqual(old, pair) || !d.r.PairActive(token) {
			return errors.New("conflicting pair")
		}
		return nil
	}
	if len(d.live) >= d.pairs/4 {
		return errors.New("full")
	}
	if d.queue != nil {
		// Reject before scheduling cleanup. The group belongs to another call.
		if _, ok := d.queue.groups[token[0].Incarnation]; ok {
			return errors.New("repeated transfer generation")
		}
		defer func() {
			d.queue.clear()
			if _, ok := d.live[token[0].Key]; !ok {
				d.queue.retire(token[0].Incarnation)
			}
		}()
		if err := d.queue.prepare(pair); err != nil {
			return err
		}
	}
	if err := d.r.Restore(pair[0]); err != nil {
		return fmt.Errorf("first leg: %w", err)
	}
	if err := d.r.Restore(pair[1]); err != nil {
		d.r.DropStandby(token[0].Key)
		return fmt.Errorf("second leg: %w", err)
	}
	if len(d.r.Activate(token[0].Addr)) != 2 || !d.r.PairActive(token) {
		return errors.New("inconsistent activation")
	}
	d.live[token[0].Key] = pair
	d.installed++
	return nil
}

func (d *drillWorker) counters() drillCounters {
	st := drillCounters{Installed: d.installed, Deleted: d.deleted}
	st.Active, st.Pending = d.r.RelayCounts()
	if d.queue != nil && d.queue.events != nil {
		st.Waiting, st.Notified = d.queue.events.counts()
	}
	for _, p := range d.r.Traffic() {
		st.In += p.RTPPacketsIn
		st.Out += p.RTPPacketsOut
		st.Local += p.LocalPackets
		st.Errors += p.ReadErrors + p.WriteErrors + p.SourceDrops + p.NoPeerDrops + p.DestinationRefused + p.NonMediaDrops + p.SRTPDrops
	}
	return st
}

func drillWorkerChild(t *testing.T, s lossSpec, in *json.Decoder, out *json.Encoder) {
	// One dedicated local inode per process. A POSIX lock is lost when
	// *any* descriptor on that inode closes in this process. Never reopen it.
	lease := trialWorkerLease(t, s)
	defer lease.Close()
	lossCheck(t, unix.FcntlFlock(lease.Fd(), unix.F_SETLK, &unix.Flock_t{Type: unix.F_WRLCK}))
	link, err := netlink.LinkByName(routedLink)
	lossCheck(t, err)
	at, err := netlink.ParseAddr(drillMediaIP + "/32")
	lossCheck(t, err)
	lossCheck(t, netlink.AddrAdd(link, at))
	pairs := s.Role.Pairs
	relay, err := media.NewRelay([]media.Interface{{Bind: netip.MustParseAddr(drillMediaIP)}}, 32000, 31999+2*pairs, time.Minute, time.Minute)
	lossCheck(t, err)
	d := drillWorker{r: relay, pairs: pairs, live: make(map[string]drillPair)}
	if s.Role.SocketPath != "" {
		d.queue = newDrillQueue(t, s, relay)
	}
	primeGate := newDrillPrimeGate(t, s, &d)
	for {
		var op drillOperation
		if err := in.Decode(&op); err == io.EOF {
			return
		} else if err != nil {
			t.Fatal(err)
		}
		if op.Audit {
			lossCheck(t, out.Encode(d.independentSources(t, op)))
			continue
		}
		if op.Prime != nil && primeGate != nil {
			lossCheck(t, primeGate.prepare(&d, op))
		} else if op.Prove || op.Prime != nil {
			if os.Getenv("HYPERION_SPLIT_PROOF") != "1" || op.Wake || op.Install != nil || op.Delete != nil || op.Prove && op.Prime != nil {
				t.Fatal("unexpected peer operation")
			}
			if op.Prove {
				proof, err := d.prove()
				lossCheck(t, err)
				lossCheck(t, out.Encode(proof))
				continue
			}
			lossCheck(t, d.prime(op.Prime))
		}
		if op.Wake {
			if op.Install != nil || op.Delete != nil {
				t.Fatal("unexpected wake")
			}
			d.queue.release(t)
		}
		if op.Install != nil || op.Delete != nil {
			if err := d.apply(op); err != nil {
				t.Fatal(err)
			}
		}
		if len(d.live) == 0 && (d.r.FreePorts() != pairs || (d.queue != nil && (len(d.queue.groups) != 0 || len(d.queue.pending) != 0))) {
			t.Fatal("residual queued sockets or allocated ports")
		}
		st := d.counters()
		if s.Name == "relay1" && d.queue != nil && len(d.live) == 0 && op.Install == nil && op.Delete == nil && !op.Wake {
			snapshot := drillUDPRead(t)
			st.Datagrams = &snapshot
		}
		lossCheck(t, out.Encode(st))
	}
}

type drillPlane struct {
	receipt               *routeControl
	queued, events, proof bool
	locked                time.Time
	path                  string
	mu                    sync.Mutex
	workers               []*lossNode
	bridge                netlink.Link
	moved                 chan drillMove
}

func (d *drillPlane) route(n *lossNode) error {
	if d.receipt != nil {
		if n.IP != receiptNew {
			return errors.New("unexpected relay target")
		}
		return d.receipt.replace()
	}
	return netlink.RouteReplace(&netlink.Route{LinkIndex: d.bridge.Attrs().Index, Gw: net.ParseIP(n.IP),
		Dst: &net.IPNet{IP: net.ParseIP(drillMediaIP).To4(), Mask: net.CIDRMask(32, 32)}})
}

func startDrillPlane(t *testing.T, g *lossGround, pairs int) *drillPlane {
	checkPrimeTrial(t)
	// A short private path also fits long test names in the race build.
	dir, err := os.MkdirTemp("", "relay-")
	lossCheck(t, err)
	// A killed primary cannot unlink its listener.
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	d := &drillPlane{path: filepath.Join(dir, "control"), bridge: g.bridge, moved: make(chan drillMove, 1)}
	switch os.Getenv("HYPERION_SPLIT_QUEUE") {
	case "1":
		d.queued = true
	case "":
	default:
		t.Fatal("HYPERION_SPLIT_QUEUE must be empty or 1")
	}
	option := func(name string) bool {
		v := os.Getenv(name)
		if v != "" && (v != "1" || !d.queued) {
			t.Fatalf("%s requires queued sockets and value 1", name)
		}
		return v == "1"
	}
	d.events = option("HYPERION_SPLIT_EVENTS")
	d.proof = option("HYPERION_SPLIT_PROOF")
	t.Logf("BACKUP events=%t proof=%t", d.events, d.proof)
	serial := os.Getenv("HYPERION_SPLIT_SERIAL")
	if serial != "" && serial != "1" {
		t.Fatal("HYPERION_SPLIT_SERIAL must be empty or 1")
	}
	t.Logf("QUEUE enabled=%t serial_control=%t", d.queued, serial == "1")
	for i := range 2 {
		node := &lossNode{lossSpec: lossSpec{Name: fmt.Sprintf("relay%d", i), IP: fmt.Sprintf("192.0.2.%d", 40+i),
			Data: t.TempDir(), Role: &groundRole{Kind: "relay", Routed: true, Pairs: pairs}}}
		if d.queued {
			node.Role.SocketPath = filepath.Join(dir, "sockets")
		}
		launchLossNode(t, g.bridge, node)
		d.workers = append(d.workers, node)
	}
	d.check(t, 0)
	if option("HYPERION_SPLIT_LINK") {
		d.directLink(t, d.workers[1])
	} else if d.queued {
		lossCheck(t, d.route(d.workers[1]))
	} else {
		lossCheck(t, d.route(d.workers[0]))
	}
	primary := d.workers[0]
	lease, err := os.OpenFile(filepath.Join(primary.Data, "running"), os.O_RDWR, 0)
	lossCheck(t, err)
	lock := unix.Flock_t{Type: unix.F_WRLCK}
	lossCheck(t, unix.FcntlFlock(lease.Fd(), unix.F_GETLK, &lock))
	if lock.Type != unix.F_WRLCK || int(lock.Pid) != primary.cmd.Process.Pid {
		lease.Close()
		t.Fatal("wrong relay lock holder")
	}
	if os.Getenv("HYPERION_TRIAL_RECEIPT") != "" {
		t.Cleanup(func() { lease.Close() })
	}
	d.initReceipt(t, lease)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if d.receipt == nil {
			defer lease.Close()
		}
		err := d.watch(lease)
		d.moved <- drillMove{at: time.Now(), locked: d.locked, err: err}
	}()
	t.Cleanup(func() { primary.stop(); <-done })
	ln, err := net.Listen("unix", d.path)
	lossCheck(t, err)
	served := make(chan struct{})
	go func() {
		defer close(served)
		for {
			conn, err := ln.Accept()
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
				return
			}
			if err := d.command(conn); err != nil {
				t.Errorf("relay control: %v", err)
				return
			}
		}
	}()
	t.Cleanup(func() { ln.Close(); <-served })
	return d
}

// Acquire the process lock at descriptor teardown, before the kernel
// finishes retiring thousands of media sockets. A stopped or sluggish
// relay keeps its lock. The injector never unlocks, polls or moves the route.
// This requires a local filesystem and controlled descriptor ownership.
func (d *drillPlane) watch(lease *os.File) error {
	for {
		err := d.acquireWorker(lease)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		d.locked = time.Now()
		d.mu.Lock()
		defer d.mu.Unlock()
		d.workers = d.workers[1:]
		if d.queued {
			_, err := drillRequest(d.workers[0], drillOperation{Wake: true})
			return err
		}
		return d.route(d.workers[0])
	}
}

func (d *drillPlane) command(conn net.Conn) error {
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	var op drillOperation
	if err := json.NewDecoder(io.LimitReader(conn, 32768)).Decode(&op); err != nil {
		return err
	}
	if op.Audit || op.Wake || op.Prove || op.Prime != nil || (op.Install == nil) == (op.Delete == nil) {
		return errors.New("invalid request")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := range d.workers {
		if d.queued && op.Install != nil {
			i = len(d.workers) - 1 - i
		}
		if _, err := drillRequest(d.workers[i], op); err != nil {
			return err
		}
	}
	return json.NewEncoder(conn).Encode(true)
}

func drillRequest(n *lossNode, op drillOperation) (st drillCounters, err error) {
	if err = n.ask.Encode(op); err == nil {
		err = n.reply.Decode(&st)
	}
	return
}

// These observations travel on the private worker pipes, never through
// the signalling observer. This fixture has no changes of peer or codec.
func (d *drillPlane) syncPeers(t *testing.T, calls int) {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.queued || !d.proof || len(d.workers) != 2 {
		t.Fatal("no gated standby for peer observations")
	}
	start := time.Now()
	n := d.workers[0]
	lossCheck(t, n.ask.Encode(drillOperation{Prove: true}))
	var batch []drillProof
	lossCheck(t, n.reply.Decode(&batch))
	if len(batch) != calls {
		t.Fatal("missing active peer observations")
	}
	st, err := drillRequest(d.workers[1], drillOperation{Prime: batch})
	lossCheck(t, err)
	if st.Active != 2*calls || st.Pending != 0 || st.In+st.Out+st.Local+st.Errors != 0 {
		t.Fatal("unexpected backup traffic or call count during peer sync")
	}
	t.Logf("PRIMED calls=%d latched=%d elapsed_us=%d", len(batch), 4*len(batch), time.Since(start).Microseconds())
}

func (d *drillPlane) released(t *testing.T) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	st, err := drillRequest(d.workers[0], drillOperation{})
	lossCheck(t, err)
	return st.Active+st.Pending == 0
}

func (d *drillPlane) check(t *testing.T, calls int) drillCounters {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	var first drillCounters
	for i, n := range d.workers {
		st, err := drillRequest(n, drillOperation{})
		lossCheck(t, err)
		t.Logf("RELAY name=%s calls=%d active=%d pending=%d installed=%d deleted=%d in=%d out=%d local=%d errors=%d", n.Name, calls, st.Active, st.Pending, st.Installed, st.Deleted, st.In, st.Out, st.Local, st.Errors)
		if d.queued && n.Name == "relay1" && calls == 0 {
			if st.Datagrams == nil {
				t.Fatal("no media namespace accounting")
			}
			phase := "start"
			if st.Installed > 0 {
				phase = "end"
			}
			st.Datagrams.log(t, "media", phase)
			drillUDPRead(t).log(t, "parent", phase)
		}
		if d.events && n.Name == "relay1" {
			t.Logf("READERS waiting=%d notified=%d", st.Waiting, st.Notified)
			if (i != 0 && (st.Waiting != 8*calls || st.Notified != 0)) || (calls == 0 && st.Waiting != 0) {
				t.Fatal("unexpected standby reader state")
			}
		}
		if st.Active != calls*2 || st.Pending != 0 || st.Installed-st.Deleted != calls || st.Errors != 0 {
			t.Fatal("relay accounting or delivery failure")
		}
		if i == 0 {
			first = st
		} else if st.In+st.Out+st.Local != 0 || st.Installed != first.Installed || st.Deleted != first.Deleted {
			t.Fatal("unexpected standby traffic or divergence")
		}
	}
	return first
}

type drillMove struct {
	at, locked time.Time
	err        error
}

func (d *drillPlane) crash(t *testing.T, inject time.Time) func() {
	t.Helper()
	d.mu.Lock()
	n := d.workers[0]
	d.mu.Unlock()
	now := time.Now()
	n.kill(t)
	return func() {
		select {
		case move := <-d.moved:
			lossCheck(t, move.err)
			if move.locked.Before(now) || move.at.Before(move.locked) {
				t.Fatal("premature relay move")
			}
			t.Logf("DETECTION offset_us=%d release_us=%d action_us=%d", now.Sub(inject).Microseconds(), move.locked.Sub(now).Microseconds(), move.at.Sub(move.locked).Microseconds())
			if d.receipt != nil {
				d.receipt.audit(t)
			}
			t.Logf("MEDIA_MOVE observed_us=%d", move.at.Sub(now).Microseconds())
		case <-time.After(3 * time.Second):
			t.Fatal("media route did not move")
		}
		n.stop()
	}
}
