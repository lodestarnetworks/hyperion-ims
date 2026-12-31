package media

import (
	"net/netip"
	"testing"
)

func TestKernelAttachmentHistory(t *testing.T) {
	var a kernelAttachment
	a.Store(nil)
	if a.ever.Load() || a.Load() != nil {
		t.Fatal("an empty startup enabled kernel work")
	}
	for _, path := range []*kernelPath{{names: "first"}, {names: "second"}} {
		a.Store(path)
		if a.Load() != path || !a.ever.Load() {
			t.Fatal("lost attachment")
		}
		a.Store(nil)
		if a.Load() != nil || !a.ever.Load() {
			t.Fatal("detaching forgot existing streams")
		}
	}
}

func TestKernelSyncRetiresDetachedPartners(t *testing.T) {
	// No forwarder is present. Looking up counters on a detached path
	// or deleting through it would be an error.
	if kernelCur.Load() != nil {
		t.Fatal("unexpected live kernel path")
	}
	old := &kernelPath{names: "retired"}
	kernelCur.Store(old)
	kernelCur.Store(nil)
	a, b := new(stream), new(stream)
	for st, other := range map[*stream]*stream{a: b, b: a} {
		st.kern = kernelState{on: old, entries: []kentry{{}}, partners: []*stream{other}}
		st.fromA.packets.Store(7)
	}
	a.kernelSync()
	for _, st := range []*stream{a, b} {
		if st.kern.on != nil || len(st.kern.entries) != 0 || len(st.kern.partners) != 0 || st.fromA.packets.Load() != 7 {
			t.Fatal("detached state survived or previously accounted traffic changed")
		}
		st.kernelClear()
		if !st.over.Load() {
			t.Fatal("teardown skipped")
		}
	}
}

// Run alone in a fresh process. This isolates the synchronisation work
// on a newly learnt leg of a twice-anchored call, without any socket I/O.
func BenchmarkKernelSyncUserspace(b *testing.B) {
	addr := netip.MustParseAddr("192.0.2.10")
	peer := netip.AddrPortFrom(addr, 46000)
	r := &Relay{defaultBind: addr}
	a, z := &stream{sess: &session{relay: r}}, &stream{sess: &session{relay: r}}
	for _, st := range []*stream{a, z} {
		for sock := range 2 {
			st.a[sock], st.b[sock] = new(leg), new(leg)
		}
	}
	r.indexLeg(peer, legRef{st: z})
	a.b[0].peer.Store(&peer)
	a.b[0].latch.Store(true)
	b.ReportAllocs()
	for b.Loop() {
		a.kernelSync()
	}
}
