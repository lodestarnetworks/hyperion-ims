package ipsec

import (
	"bytes"
	"crypto/rand"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestNegotiation(t *testing.T) {
	offers := ParseMechanisms([]string{
		"ipsec-3gpp;alg=hmac-md5-96;ealg=null;spi-c=1111;spi-s=2222;port-c=5100;port-s=5101;q=0.1, ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=3333;spi-s=4444;port-c=5102;port-s=5103",
	})
	if len(offers) != 2 || offers[1].SPIS != 4444 || offers[1].PortC != 5102 {
		t.Fatalf("parsed %+v", offers)
	}
	m, ok := Choose(offers, []string{"hmac-sha-1-96", "hmac-md5-96"}, []string{"aes-cbc", "null"})
	if !ok || m.Alg != "hmac-sha-1-96" || m.EAlg != "aes-cbc" {
		t.Fatalf("chose %+v", m)
	}
	if _, ok := Choose(offers, []string{"hmac-sha-256-128"}, []string{"null"}); ok {
		t.Fatal("must not choose an unsupported algorithm")
	}
	srv := Mechanism{Q: "0.1", Alg: "hmac-sha-1-96", EAlg: "null", SPIC: 10, SPIS: 11, PortC: 5100, PortS: 5101}
	if back := ParseMechanisms([]string{srv.String()}); len(back) != 1 || back[0] != (Mechanism{Mech: "ipsec-3gpp", Q: "0.1", Alg: "hmac-sha-1-96", EAlg: "null", SPIC: 10, SPIS: 11, PortC: 5100, PortS: 5101}) {
		t.Fatalf("Security-Server round trip: %s -> %+v", srv.String(), back)
	}
}

func TestKeys(t *testing.T) {
	ik := bytes.Repeat([]byte{0xab}, 16)
	ck := append(bytes.Repeat([]byte{1}, 8), bytes.Repeat([]byte{2}, 8)...)
	a, _ := AuthAlgo("hmac-sha-1-96", ik)
	if a.Name != "hmac(sha1)" || len(a.Key) != 20 || !bytes.Equal(a.Key[16:], []byte{0, 0, 0, 0}) || a.TruncateLen != 96 {
		t.Fatalf("sha1 key %+v", a)
	}
	c, _ := CryptAlgo("des-ede3-cbc", ck)
	if !bytes.Equal(c.Key, append(append(bytes.Repeat([]byte{1}, 8), bytes.Repeat([]byte{2}, 8)...), bytes.Repeat([]byte{1}, 8)...)) {
		t.Fatalf("3DES key must be CK1||CK2||CK1: %x", c.Key)
	}
	if _, err := CryptAlgo("chacha20", ck); err == nil {
		t.Fatal("unknown encryption accepted")
	}
}

// TestKernelDatapath installs the P-CSCF's associations and sends traffic
// through ESP, over IPv4 and IPv6. Run it inside a throwaway network
// namespace as root:
//
//	ip netns add hyptest && HYPERION_IPSEC_NETNS=1 ip netns exec hyptest ./ipsec.test -test.run TestKernelDatapath -test.v; ip netns del hyptest
func TestKernelDatapath(t *testing.T) {
	if os.Getenv("HYPERION_IPSEC_NETNS") != "1" {
		t.Skip("needs root in a dedicated network namespace (HYPERION_IPSEC_NETNS=1)")
	}
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	// Linux exempts the loopback device from IPsec (disable_xfrm and
	// disable_policy are set on lo). Clear them in this namespace only so
	// traffic between the two local addresses goes through ESP.
	for _, k := range []string{"ipv4/conf/lo/disable_xfrm", "ipv4/conf/lo/disable_policy", "ipv6/conf/lo/disable_xfrm", "ipv6/conf/lo/disable_policy"} {
		if err := os.WriteFile("/proc/sys/net/"+k, []byte("0"), 0o644); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	m, err := NewManager(4096, 8192)
	if err != nil {
		t.Fatal(err)
	}
	for _, fam := range []struct{ name, pc, ue string }{{"IPv4", "10.99.0.1", "10.99.0.2"}, {"IPv6", "fd99::1", "fd99::2"}} {
		pc, ue := netip.MustParseAddr(fam.pc), netip.MustParseAddr(fam.ue)
		for _, a := range []netip.Addr{pc, ue} {
			bits := "/32"
			if a.Is6() {
				bits = "/128"
			}
			addr, _ := netlink.ParseAddr(a.String() + bits)
			addr.Flags = unix.IFA_F_NODAD // usable immediately in the test namespace
			if err := netlink.AddrAdd(lo, addr); err != nil {
				t.Fatal(err)
			}
		}
		for _, combo := range [][2]string{{"hmac-sha-1-96", "aes-cbc"}, {"hmac-sha-1-96", "des-ede3-cbc"}, {"hmac-sha-1-96", "null"},
			{"hmac-md5-96", "aes-cbc"}, {"hmac-md5-96", "null"}} {
			datapath(t, m, fam.name, pc, ue, combo[0], combo[1])
		}
	}
	foreignSA(t, m)
	leftovers(t, m)
}

// leftovers: an association restored without its keys is removed from the
// kernel all the same, and Sweep removes what earlier runs left there
// without touching what a registration holds or what is not this
// manager's.
func leftovers(t *testing.T, m *Manager) {
	t.Helper()
	pc, ue, ue2 := netip.MustParseAddr("10.99.0.1"), netip.MustParseAddr("10.99.0.2"), netip.MustParseAddr("10.99.0.3")
	count := func() (int, int) {
		states, _ := netlink.XfrmStateList(netlink.FAMILY_ALL)
		policies, _ := netlink.XfrmPolicyList(netlink.FAMILY_ALL)
		return len(states), len(policies)
	}
	install := func(ue netip.Addr, uc, us uint32) *SA {
		spc, sps, _ := m.AllocSPIs()
		ik, ck := make([]byte, 16), make([]byte, 16)
		_, _ = rand.Read(ik)
		_, _ = rand.Read(ck)
		sa := &SA{UE: ue, PCSCF: pc, PortUC: 6100, PortUS: 6101, SPIUC: uc, SPIUS: us, PortPC: 5100, PortPS: 5101, SPIPC: spc, SPIPS: sps,
			Alg: "hmac-sha-1-96", EAlg: "aes-cbc", IK: ik, CK: ck}
		if err := m.Install(sa); err != nil {
			t.Fatal(err)
		}
		return sa
	}
	if s, p := count(); s != 0 || p != 0 {
		t.Fatalf("the namespace starts with %d states and %d policies", s, p)
	}
	// Restored after a restart: the same association, without its keys.
	a := install(ue, 31001, 31002)
	restored := *a
	restored.IK, restored.CK = nil, nil
	m.Remove(&restored)
	if s, p := count(); s != 0 || p != 0 {
		t.Fatalf("an association without keys left %d states and %d policies", s, p)
	}
	// Two associations left by an earlier run, one a registration still
	// holds; beside them an IKE daemon's SA (its request id is not its
	// SPI) and one with our mark whose SPI is not of our range.
	held, orphan := install(ue, 31003, 31004), install(ue2, 31005, 31006)
	key := make([]byte, 20)
	algo := func() (*netlink.XfrmStateAlgo, *netlink.XfrmStateAlgo) {
		return &netlink.XfrmStateAlgo{Name: "hmac(sha1)", Key: key, TruncateLen: 96}, &netlink.XfrmStateAlgo{Name: "ecb(cipher_null)", Key: []byte{}}
	}
	ikeAuth, ikeCrypt := algo()
	ike := &netlink.XfrmState{Src: ue2.AsSlice(), Dst: pc.AsSlice(), Proto: netlink.XFRM_PROTO_ESP, Mode: netlink.XFRM_MODE_TRANSPORT,
		Spi: 5000, Reqid: 7, Auth: ikeAuth, Crypt: ikeCrypt}
	outAuth, outCrypt := algo()
	outside := &netlink.XfrmState{Src: ue2.AsSlice(), Dst: pc.AsSlice(), Proto: netlink.XFRM_PROTO_ESP, Mode: netlink.XFRM_MODE_TRANSPORT,
		Spi: 900000, Reqid: 900000, Auth: outAuth, Crypt: outCrypt}
	for _, st := range []*netlink.XfrmState{ike, outside} {
		if err := netlink.XfrmStateAdd(st); err != nil {
			t.Fatal(err)
		}
	}
	if s, p := count(); s != 10 || p != 8 {
		t.Fatalf("before the sweep: %d states and %d policies, want 10 and 8", s, p)
	}
	if n := m.Sweep([]netip.Addr{pc}, [][2]uint32{{4096, 8192}}, []*SA{held}); n != 8 {
		t.Fatalf("the sweep removed %d SAs and policies, want the orphan's 4 and 4", n)
	}
	if s, p := count(); s != 6 || p != 4 {
		t.Fatalf("after the sweep: %d states and %d policies, want the held association's and the two that are not ours", s, p)
	}
	for _, st := range orphan.ids() {
		if _, err := netlink.XfrmStateGet(&netlink.XfrmState{Src: st.Src, Dst: st.Dst, Proto: netlink.XFRM_PROTO_ESP, Spi: st.Spi}); err == nil {
			t.Fatalf("the orphan's SA %d is still there", st.Spi)
		}
	}
	if n := m.Sweep([]netip.Addr{pc}, [][2]uint32{{4096, 8192}}, []*SA{held}); n != 0 {
		t.Fatalf("a second sweep removed %d more", n)
	}
	m.Remove(held)
	_ = netlink.XfrmStateDel(ike)
	_ = netlink.XfrmStateDel(outside)
	// A handset re-authenticates: new SPIs and client port, the same
	// server port, so two of the four policies are the same ones. Removing
	// the association it had before leaves the new one whole.
	before := install(ue, 31007, 31008)
	spc, sps, _ := m.AllocSPIs()
	ik, ck := make([]byte, 16), make([]byte, 16)
	_, _ = rand.Read(ik)
	_, _ = rand.Read(ck)
	after := &SA{UE: ue, PCSCF: pc, PortUC: 6200, PortUS: 6101, SPIUC: 31009, SPIUS: 31010, PortPC: 5100, PortPS: 5101, SPIPC: spc, SPIPS: sps,
		Alg: "hmac-sha-1-96", EAlg: "aes-cbc", IK: ik, CK: ck}
	if err := m.Install(after); err != nil {
		t.Fatal(err)
	}
	if s, p := count(); s != 8 || p != 6 {
		t.Fatalf("with both associations: %d states and %d policies, want 8 and 6 (two policies shared)", s, p)
	}
	m.RemoveExcept(before, after)
	if s, p := count(); s != 4 || p != 4 {
		t.Fatalf("after the earlier association went: %d states and %d policies, want the new one's 4 and 4", s, p)
	}
	policies, _ := netlink.XfrmPolicyList(netlink.FAMILY_ALL)
	for _, p := range policies {
		if spi := uint32(p.Tmpls[0].Spi); spi != after.SPIPC && spi != after.SPIPS && spi != after.SPIUC && spi != after.SPIUS {
			t.Fatalf("a policy still names SPI %d of the earlier association", spi)
		}
	}
	// The same handset again with the SPIs and ports it had (a Pixel
	// after it re-attaches): everything is shared, nothing may go.
	again := *after
	m.RemoveExcept(&again, after)
	if s, p := count(); s != 4 || p != 4 {
		t.Fatalf("removing a copy of the association in use left %d states and %d policies", s, p)
	}
	m.Remove(after)
	if s, p := count(); s != 0 || p != 0 {
		t.Fatalf("%d states and %d policies left at the end", s, p)
	}
	t.Log("keyless removal and the sweep of leftovers work, and leave other IPsec users alone")
}

func datapath(t *testing.T, m *Manager, family string, pc, ue netip.Addr, alg, ealg string) {
	t.Helper()
	spc, sps, _ := m.AllocSPIs()
	ik, ck := make([]byte, 16), make([]byte, 16)
	_, _ = rand.Read(ik)
	_, _ = rand.Read(ck)
	sa := &SA{UE: ue, PCSCF: pc, PortUC: 6100, PortUS: 6101, SPIUC: 30001, SPIUS: 30002, PortPC: 5100, PortPS: 5101, SPIPC: spc, SPIPS: sps,
		Alg: alg, EAlg: ealg, IK: ik, CK: ck}
	name := family + " " + alg + "/" + ealg
	if err := m.Install(sa); err != nil {
		t.Fatalf("%s: install: %v", name, err)
	}
	states, _ := netlink.XfrmStateList(netlink.FAMILY_ALL)
	policies, _ := netlink.XfrmPolicyList(netlink.FAMILY_ALL)
	if len(states) != 4 || len(policies) != 4 {
		t.Fatalf("%s: kernel has %d states and %d policies, want 4 and 4", name, len(states), len(policies))
	}
	// The fixture shares one namespace and therefore both sides use the
	// same kernel SA. Match its request ID when selecting the UE outbound SA.
	ueOut := &netlink.XfrmPolicy{Src: host(ue), Dst: host(pc), SrcPort: sa.PortUC, DstPort: sa.PortPS, Dir: netlink.XFRM_DIR_OUT,
		Tmpls: []netlink.XfrmPolicyTmpl{{Src: ue.AsSlice(), Dst: pc.AsSlice(), Proto: netlink.XFRM_PROTO_ESP, Mode: netlink.XFRM_MODE_TRANSPORT, Spi: int(sa.SPIPS), Reqid: int(sa.SPIPS)}}}
	if err := netlink.XfrmPolicyAdd(ueOut); err != nil {
		t.Fatal(err)
	}
	// UE client port -> P-CSCF protected server port.
	srv, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(pc, uint16(sa.PortPS))))
	if err != nil {
		t.Fatal(err)
	}
	cli, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ue, uint16(sa.PortUC))))
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("REGISTER over ESP " + name)
	if _, err := cli.WriteToUDPAddrPort(msg, netip.AddrPortFrom(pc, uint16(sa.PortPS))); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := srv.ReadFromUDPAddrPort(buf)
	if err != nil || !bytes.Equal(buf[:n], msg) || from.Port() != uint16(sa.PortUC) {
		t.Fatalf("%s: protected datagram not delivered: %v", name, err)
	}
	// The reply from the server port goes out through the P-CSCF's SA.
	if _, err := srv.WriteToUDPAddrPort([]byte("200 OK"), from); err != nil {
		t.Fatal(err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _, err := cli.ReadFromUDPAddrPort(buf); err != nil || string(buf[:n]) != "200 OK" {
		t.Fatalf("%s: protected reply not delivered: %v", name, err)
	}
	for _, spi := range []uint32{sa.SPIPS, sa.SPIUC} {
		src, dst := ue, pc
		if spi == sa.SPIUC {
			src, dst = pc, ue
		}
		st, err := netlink.XfrmStateGet(&netlink.XfrmState{Src: src.AsSlice(), Dst: dst.AsSlice(), Proto: netlink.XFRM_PROTO_ESP, Spi: int(spi)})
		if err != nil || st.Statistics.Packets == 0 {
			dump, _ := exec.Command("ip", "-s", "xfrm", "state").CombinedOutput()
			pol, _ := exec.Command("ip", "xfrm", "policy").CombinedOutput()
			t.Fatalf("%s: SA %d carried no packets (%v)\n%s\n%s", name, spi, err, dump, pol)
		}
	}
	srv.Close()
	cli.Close()
	_ = netlink.XfrmPolicyDel(ueOut)
	m.Remove(sa)
	states, _ = netlink.XfrmStateList(netlink.FAMILY_ALL)
	policies, _ = netlink.XfrmPolicyList(netlink.FAMILY_ALL)
	if len(states) != 0 || len(policies) != 0 {
		t.Fatalf("%s: %d states and %d policies left after removal", name, len(states), len(policies))
	}
	t.Logf("%s: SAs installed, ESP traffic in both directions, removed cleanly", name)
}

// foreignSA: an SA another IPsec user holds with the same destination and
// SPI (a strongSwan tunnel, say) must make Install fail, not be replaced.
func foreignSA(t *testing.T, m *Manager) {
	t.Helper()
	pc, ue, other := netip.MustParseAddr("10.99.0.1"), netip.MustParseAddr("10.99.0.2"), netip.MustParseAddr("10.99.0.7")
	key := make([]byte, 20)
	foreign := &netlink.XfrmState{Src: other.AsSlice(), Dst: ue.AsSlice(), Proto: netlink.XFRM_PROTO_ESP, Mode: netlink.XFRM_MODE_TRANSPORT,
		Spi: 30002, Auth: &netlink.XfrmStateAlgo{Name: "hmac(sha1)", Key: key, TruncateLen: 96}, Crypt: &netlink.XfrmStateAlgo{Name: "ecb(cipher_null)", Key: []byte{}}}
	if err := netlink.XfrmStateAdd(foreign); err != nil {
		t.Fatal(err)
	}
	defer netlink.XfrmStateDel(foreign)
	spc, sps, _ := m.AllocSPIs()
	ik, ck := make([]byte, 16), make([]byte, 16)
	sa := &SA{UE: ue, PCSCF: pc, PortUC: 6100, PortUS: 6101, SPIUC: 30001, SPIUS: 30002, PortPC: 5100, PortPS: 5101, SPIPC: spc, SPIPS: sps,
		Alg: "hmac-sha-1-96", EAlg: "null", IK: ik, CK: ck}
	if err := m.Install(sa); err == nil {
		t.Fatal("Install replaced another component's SA")
	}
	st, err := netlink.XfrmStateGet(&netlink.XfrmState{Dst: ue.AsSlice(), Proto: netlink.XFRM_PROTO_ESP, Spi: 30002})
	if err != nil || !st.Src.Equal(other.AsSlice()) {
		t.Fatalf("the foreign SA was changed: %v %+v", err, st)
	}
	states, _ := netlink.XfrmStateList(netlink.FAMILY_ALL)
	policies, _ := netlink.XfrmPolicyList(netlink.FAMILY_ALL)
	if len(states) != 1 || len(policies) != 0 {
		t.Fatalf("after the refused install: %d states and %d policies, want only the foreign SA", len(states), len(policies))
	}
	t.Log("an SA held by another IPsec user is left alone and the install is refused")
}

// TestRemoveReplaced: an association can be removed without its keys (one
// restored after a restart has none), and removing one that a later
// association with the same handset has replaced leaves what the later
// one uses: a handset may come back with the SPIs or the ports it had,
// and the kernel knows an SA by destination and SPI, a policy by its
// addresses and ports.
func TestRemoveReplaced(t *testing.T) {
	ue, pc := netip.MustParseAddr("198.51.100.72"), netip.MustParseAddr("192.0.2.3")
	old := &SA{UE: ue, PCSCF: pc, PortUC: 49184, PortUS: 49185, SPIUC: 2326, SPIUS: 2327, PortPC: 5100, PortPS: 6100, SPIPC: 65536, SPIPS: 65537,
		Alg: "hmac-sha-1-96", EAlg: "aes-cbc"}
	if _, err := old.states(); err == nil {
		t.Fatal("states without keys must fail: this test is about associations that have none")
	}
	ids := old.ids()
	if len(ids) != 4 || ids[0].Spi != 65537 || ids[2].Spi != 2327 || !ids[2].Dst.Equal(ue.AsSlice()) || ids[0].Auth != nil {
		t.Fatalf("ids: %+v", ids)
	}
	// The handset came back with the same SPIs and client port, another
	// server port.
	again := &SA{UE: ue, PCSCF: pc, PortUC: 49184, PortUS: 49171, SPIUC: 2326, SPIUS: 2327, PortPC: 5100, PortPS: 6100, SPIPC: 65538, SPIPS: 65539}
	shared := 0
	for _, a := range old.ids() {
		for _, b := range again.ids() {
			if sameState(a, b) {
				shared++
			}
		}
	}
	if shared != 2 {
		t.Fatalf("%d of the old SAs are the new one's, want the 2 towards the handset", shared)
	}
	shared = 0
	for _, a := range old.policies() {
		for _, b := range again.policies() {
			if samePolicy(a, b) {
				shared++
			}
		}
	}
	if shared != 2 {
		t.Fatalf("%d of the old policies are the new one's, want the 2 on the client port", shared)
	}
	// Another address: nothing is shared.
	moved := &SA{UE: netip.MustParseAddr("198.51.100.68"), PCSCF: pc, PortUC: 49184, PortUS: 49185, SPIUC: 2326, SPIUS: 2327, PortPC: 5100, PortPS: 6100, SPIPC: 65540, SPIPS: 65541}
	for _, a := range old.ids() {
		for _, b := range moved.ids() {
			if sameState(a, b) {
				t.Fatalf("SA %d towards %s taken for one towards %s", a.Spi, a.Dst, b.Dst)
			}
		}
	}
	// The SPIs this node gave the old association are free again; the
	// later one's stay taken.
	m := &Manager{Disabled: true, min: 65536, max: 66535, used: map[uint32]bool{}}
	m.Reserve(old.SPIPC, old.SPIPS, again.SPIPC, again.SPIPS)
	m.RemoveExcept(old, again)
	if m.Count() != 2 || !m.used[again.SPIPC] || !m.used[again.SPIPS] {
		t.Fatalf("SPIs in use after the old association went: %v", m.used)
	}
	m.RemoveExcept(again, again)
	if m.Count() != 2 {
		t.Fatal("an association was removed in favour of itself")
	}
}
