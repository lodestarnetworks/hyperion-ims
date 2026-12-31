// Package ipsec implements the P-CSCF side of IMS security agreement
// (RFC 3329, TS 33.203): Security-Client/Server/Verify handling, SPI and key
// derivation, and the four ESP transport-mode security associations and
// policies per UE installed in the kernel through netlink XFRM.
package ipsec

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Mechanism is one ipsec-3gpp security mechanism offer.
type Mechanism struct {
	Mech  string
	Q     string
	Alg   string // integrity: hmac-sha-1-96, hmac-md5-96
	EAlg  string // encryption: null, aes-cbc, des-ede3-cbc
	Prot  string
	Mod   string
	SPIC  uint32
	SPIS  uint32
	PortC int
	PortS int
}

// ParseMechanisms parses Security-Client / Security-Verify header values.
func ParseMechanisms(values []string) []Mechanism {
	var out []Mechanism
	for _, v := range values {
		for _, item := range sip.SplitList(v, nil) {
			parts := sip.SplitParameters(item)
			m := Mechanism{Mech: strings.TrimSpace(parts[0]), EAlg: "null"}
			if !strings.EqualFold(m.Mech, "ipsec-3gpp") {
				continue
			}
			for _, p := range parts[1:] {
				k, val, _ := strings.Cut(strings.TrimSpace(p), "=")
				val = strings.Trim(strings.TrimSpace(val), `"`)
				switch strings.ToLower(k) {
				case "q":
					m.Q = val
				case "alg":
					m.Alg = strings.ToLower(val)
				case "ealg":
					m.EAlg = strings.ToLower(val)
				case "prot":
					m.Prot = val
				case "mod":
					m.Mod = val
				case "spi-c":
					n, _ := strconv.ParseUint(val, 10, 32)
					m.SPIC = uint32(n)
				case "spi-s":
					n, _ := strconv.ParseUint(val, 10, 32)
					m.SPIS = uint32(n)
				case "port-c":
					m.PortC, _ = strconv.Atoi(val)
				case "port-s":
					m.PortS, _ = strconv.Atoi(val)
				}
			}
			out = append(out, m)
		}
	}
	return out
}

// String formats a mechanism for Security-Server.
func (m Mechanism) String() string {
	var b strings.Builder
	b.WriteString("ipsec-3gpp")
	if m.Q != "" {
		b.WriteString(";q=" + m.Q)
	}
	b.WriteString(";alg=" + m.Alg)
	if m.EAlg != "" {
		b.WriteString(";ealg=" + m.EAlg)
	}
	fmt.Fprintf(&b, ";spi-c=%d;spi-s=%d;port-c=%d;port-s=%d", m.SPIC, m.SPIS, m.PortC, m.PortS)
	if m.Prot != "" {
		b.WriteString(";prot=" + m.Prot)
	}
	if m.Mod != "" {
		b.WriteString(";mod=" + m.Mod)
	}
	return b.String()
}

// Choose selects the UE offer we prefer: the first integrity algorithm in
// our order the UE offers, with the best encryption both support.
func Choose(offers []Mechanism, integrity, encryption []string) (Mechanism, bool) {
	rank := func(list []string, v string) int {
		for i, x := range list {
			if strings.EqualFold(x, v) {
				return i
			}
		}
		return -1
	}
	best, bestScore := Mechanism{}, -1
	for _, o := range offers {
		ri, re := rank(integrity, o.Alg), rank(encryption, o.EAlg)
		if ri < 0 || re < 0 || o.SPIC == 0 || o.SPIS == 0 || o.PortC < 1 || o.PortC > 65535 || o.PortS < 1 || o.PortS > 65535 {
			continue
		}
		score := (len(integrity)-ri)*100 + (len(encryption) - re)
		if score > bestScore {
			best, bestScore = o, score
		}
	}
	return best, bestScore >= 0
}

// AuthAlgo derives the kernel integrity algorithm and key from IK
// (TS 33.203 §6.3, Annex I).
func AuthAlgo(alg string, ik []byte) (*netlink.XfrmStateAlgo, error) {
	if len(ik) != 16 {
		return nil, errors.New("ipsec: IK must be 128 bits")
	}
	switch strings.ToLower(alg) {
	case "hmac-sha-1-96":
		return &netlink.XfrmStateAlgo{Name: "hmac(sha1)", Key: append(append([]byte(nil), ik...), 0, 0, 0, 0), TruncateLen: 96}, nil
	case "hmac-md5-96":
		return &netlink.XfrmStateAlgo{Name: "hmac(md5)", Key: append([]byte(nil), ik...), TruncateLen: 96}, nil
	}
	return nil, fmt.Errorf("ipsec: unsupported integrity algorithm %q", alg)
}

// CryptAlgo derives the kernel encryption algorithm and key from CK.
func CryptAlgo(ealg string, ck []byte) (*netlink.XfrmStateAlgo, error) {
	switch strings.ToLower(ealg) {
	case "", "null":
		return &netlink.XfrmStateAlgo{Name: "ecb(cipher_null)", Key: []byte{}}, nil
	case "aes-cbc":
		if len(ck) != 16 {
			return nil, errors.New("ipsec: CK must be 128 bits")
		}
		return &netlink.XfrmStateAlgo{Name: "cbc(aes)", Key: append([]byte(nil), ck...)}, nil
	case "des-ede3-cbc":
		if len(ck) != 16 {
			return nil, errors.New("ipsec: CK must be 128 bits")
		}
		// CK1 || CK2 || CK1 (TS 33.203 Annex I).
		k := append(append(append([]byte(nil), ck[:8]...), ck[8:16]...), ck[:8]...)
		return &netlink.XfrmStateAlgo{Name: "cbc(des3_ede)", Key: k}, nil
	}
	return nil, fmt.Errorf("ipsec: unsupported encryption algorithm %q", ealg)
}

// SA is the set of associations protecting one UE's signalling.
type SA struct {
	UE     netip.Addr `json:"ue"`
	PCSCF  netip.Addr `json:"pcscf"`
	PortUC int        `json:"port_uc"`
	PortUS int        `json:"port_us"`
	SPIUC  uint32     `json:"spi_uc"`
	SPIUS  uint32     `json:"spi_us"`
	PortPC int        `json:"port_pc"`
	PortPS int        `json:"port_ps"`
	SPIPC  uint32     `json:"spi_pc"`
	SPIPS  uint32     `json:"spi_ps"`
	Alg    string     `json:"alg"`
	EAlg   string     `json:"ealg"`
	IK     []byte     `json:"-"`
	CK     []byte     `json:"-"`
	Kernel bool       `json:"kernel"`
	// Turn counts the nodes that had the association before this one, where a
	// P-CSCF moves from node to node with its address (Install). Received is what
	// they have received by the two SAs from the UE, in the order of ids.
	Turn     int            `json:"turn,omitempty"`
	Received [toUE]Received `json:"-"`
}

// Received is how far an SA has got with the packets that it receives: the highest
// number, and which of the 32 up to it have come (bit 0 is that one). The kernel takes
// no packet twice by that.
type Received struct {
	Seq  uint32 `json:"seq"`
	Seen uint32 `json:"seen"`
}

// With adds what has been received elsewhere by the same SA. One that has not come
// anywhere stays missing: it may be on its way.
func (r Received) With(o Received) Received {
	if o.Seq > r.Seq {
		r, o = o, r
	}
	r.Seen |= o.Seen << (r.Seq - o.Seq)
	return r
}

// Behind reports whether another node has more of the same association than is known
// here: it is at a later turn, or has received packets that this one has not heard of.
func (sa *SA) Behind(o *SA) bool {
	for i, r := range sa.Received {
		if r.With(o.Received[i]) != r {
			return true
		}
	}
	return sa.Turn < o.Turn
}

// Learn adds what another node has more of the same association.
func (sa *SA) Learn(o *SA) {
	for i, r := range sa.Received {
		sa.Received[i] = r.With(o.Received[i])
	}
	sa.Turn = max(sa.Turn, o.Turn)
}

// The packets of an SA are numbered, and the handset takes none with a number
// below those it has had. The node that takes a P-CSCF's address over cannot know
// how far the one before it has counted. So each turn has numbers of its own,
// above those of the turns before it, and more of them than signalling ever uses.
const (
	turnBits = 24
	maxTurn  = 1<<(32-turnBits) - 1
)

// Same reports whether two are one association: between the same ports, under the
// same SPIs, and with the same keys as far as they are known.
func (sa *SA) Same(o *SA) bool {
	alike := func(a, b []byte) bool { return len(a) == 0 || len(b) == 0 || bytes.Equal(a, b) }
	type names struct {
		ue, pcscf              netip.Addr
		uc, us, pc, ps         int
		spiUC, spiUS, sPC, sPS uint32
		alg, ealg              string
	}
	of := func(sa *SA) names {
		return names{sa.UE.Unmap(), sa.PCSCF.Unmap(), sa.PortUC, sa.PortUS, sa.PortPC, sa.PortPS, sa.SPIUC, sa.SPIUS, sa.SPIPC, sa.SPIPS, sa.Alg, sa.EAlg}
	}
	return of(sa) == of(o) && alike(sa.IK, o.IK) && alike(sa.CK, o.CK)
}

// Manager allocates SPIs and installs XFRM state.
type Manager struct {
	h           *netlink.Handle
	mu          sync.Mutex
	min, max    uint32
	next        map[[2]uint32]uint32 // by range: the next SPI to try
	anywhere    bool                 // where a range has none yet, it is anywhere (StartAnywhere)
	used        map[uint32]bool      // across every range: an SPI names one SA
	ranges      [][2]uint32          // pools currently reported to monitoring
	occupied    []int64              // one count per reported pool, protected by mu
	exhaustions map[[2]uint32]uint64
	Disabled    bool // no kernel changes (tests, unprivileged runs)
}

// NewManager opens a netlink handle in the current network namespace.
func NewManager(spiMin, spiMax uint32) (*Manager, error) {
	if spiMin == 0 {
		spiMin = 4096
	}
	if spiMax <= spiMin {
		spiMax = 0x7fffffff
	}
	m := &Manager{min: spiMin, max: spiMax, next: map[[2]uint32]uint32{}, used: map[uint32]bool{}}
	h, err := netlink.NewHandle()
	if err != nil {
		m.Disabled = true
		return m, err
	}
	m.h = h
	return m, nil
}

// Inbound request IDs use the allocator's half-open interval. The
// adjacent range and its kernel state can belong to a different owner.
func inboundOwned(spi, lo, hi uint32) bool { return spi >= lo && spi < hi }

// AllocSPIs reserves the P-CSCF's client and server SPIs.
func (m *Manager) AllocSPIs() (pc, ps uint32, err error) {
	return m.AllocSPIsIn(m.min, m.max)
}

// AllocSPIsIn reserves the P-CSCF's client and server SPIs from a range
// (min included, max excluded); zero values take the manager's range.
func (m *Manager) AllocSPIsIn(lo, hi uint32) (pc, ps uint32, err error) {
	lo, hi = m.bounds(lo, hi)
	m.mu.Lock()
	defer m.mu.Unlock()
	key := [2]uint32{lo, hi}
	alloc := func() (uint32, error) {
		for i := uint32(0); i < hi-lo; i++ {
			v, ok := m.next[key]
			if !ok && m.anywhere {
				v = lo + rand.Uint32N(hi-lo)
			} else if !ok || v < lo || v >= hi {
				v = lo
			}
			next := v + 1
			if next >= hi {
				next = lo
			}
			m.next[key] = next
			if !m.used[v] {
				m.used[v] = true
				return v, nil
			}
		}
		if m.exhaustions == nil {
			m.exhaustions = make(map[[2]uint32]uint64)
		}
		m.exhaustions[key]++
		return 0, errors.New("ipsec: SPI range exhausted")
	}
	if pc, err = alloc(); err != nil {
		return
	}
	if ps, err = alloc(); err != nil {
		delete(m.used, pc)
	} else {
		m.adjustOccupancy(pc, 1)
		m.adjustOccupancy(ps, 1)
	}
	return
}

// StartAnywhere has the SPIs that are given out from now on begin anywhere in their
// range. Another node has given SPIs of the same range to handsets that this one may
// not have heard of. The next ones that are free by what it knows are the very ones
// that the other node gave out last, or goes on to give out if both have the address.
func (m *Manager) StartAnywhere() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.anywhere = true
	clear(m.next)
}

func (m *Manager) bounds(lo, hi uint32) (uint32, uint32) {
	if lo == 0 && hi == 0 {
		lo, hi = m.min, m.max
	}
	if lo == 0 {
		lo = 4096
	}
	if hi <= lo+1 {
		hi = 0x7fffffff
	}
	return lo, hi
}

// Reserve marks SPIs as used (after a restart).
func (m *Manager) Reserve(spis ...uint32) {
	m.mu.Lock()
	for _, s := range spis {
		if !m.used[s] {
			m.used[s] = true
			m.adjustOccupancy(s, 1)
		}
	}
	m.mu.Unlock()
}

// Exists reports whether the kernel still holds the UE-to-P-CSCF SA.
func (m *Manager) Exists(sa *SA) bool {
	if m.Disabled || m.h == nil || !sa.Kernel {
		return !sa.Kernel || m.Disabled || m.h == nil
	}
	_, err := m.h.XfrmStateGet(&netlink.XfrmState{Src: sa.UE.Unmap().AsSlice(), Dst: sa.PCSCF.Unmap().AsSlice(),
		Proto: netlink.XFRM_PROTO_ESP, Spi: int(sa.SPIPS)})
	return err == nil
}

// ReleaseSPIs returns SPIs to the pool.
func (m *Manager) ReleaseSPIs(spis ...uint32) {
	m.mu.Lock()
	for _, s := range spis {
		if m.used[s] {
			delete(m.used, s)
			m.adjustOccupancy(s, -1)
		}
	}
	m.mu.Unlock()
}

func host(a netip.Addr) *net.IPNet {
	a = a.Unmap()
	bits := 32
	if a.Is6() {
		bits = 128
	}
	return &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(bits, bits)}
}

func (sa *SA) states() ([]*netlink.XfrmState, error) {
	auth, err := AuthAlgo(sa.Alg, sa.IK)
	if err != nil {
		return nil, err
	}
	crypt, err := CryptAlgo(sa.EAlg, sa.CK)
	if err != nil {
		return nil, err
	}
	if sa.Turn > maxTurn {
		return nil, errors.New("ipsec: the association has been handed over too often: the handset has to register anew")
	}
	out := sa.ids()
	for i, st := range out {
		a, c := *auth, *crypt
		st.Auth, st.Crypt, st.ReplayWindow = &a, &c, 32
		if i >= toUE && sa.Turn > 0 {
			st.Replay = &netlink.XfrmReplayState{OSeq: uint32(sa.Turn) << turnBits}
		} else if i < toUE && sa.Received[i].Seq > 0 {
			st.Replay = &netlink.XfrmReplayState{Seq: sa.Received[i].Seq, BitMap: sa.Received[i].Seen}
		}
	}
	return out, nil
}

// toUE is where the SAs towards the UE begin among the four.
const toUE = 2

// ids are the four SAs as the kernel knows them, by their endpoints and
// SPI, without the keys: enough to find and delete them. The keys are
// never written to disk, so an association restored after a restart has
// none, and must still be removable.
func (sa *SA) ids() []*netlink.XfrmState {
	ue, pc := sa.UE.Unmap().AsSlice(), sa.PCSCF.Unmap().AsSlice()
	mk := func(src, dst net.IP, spi uint32) *netlink.XfrmState {
		// The request id is the SPI, as Kamailio's ims_ipsec_pcscf sets
		// it, so firewall rules written for it ("ipsec in reqid <the SPI
		// range>") accept what arrives protected.
		return &netlink.XfrmState{Src: src, Dst: dst, Proto: netlink.XFRM_PROTO_ESP, Mode: netlink.XFRM_MODE_TRANSPORT,
			Spi: int(spi), Reqid: int(spi)}
	}
	return []*netlink.XfrmState{
		mk(ue, pc, sa.SPIPS), // UE client -> P-CSCF server
		mk(ue, pc, sa.SPIPC), // UE server -> P-CSCF client (responses)
		mk(pc, ue, sa.SPIUS), // P-CSCF client -> UE server
		mk(pc, ue, sa.SPIUC), // P-CSCF server -> UE client (responses)
	}
}

// sameState reports whether the kernel takes two SAs for one: it knows an
// SA by its destination and SPI.
func sameState(a, b *netlink.XfrmState) bool {
	return a.Spi == b.Spi && a.Proto == b.Proto && a.Dst.Equal(b.Dst)
}

// samePolicy reports whether the kernel takes two policies for one: it
// knows a policy by its direction, addresses and ports.
func samePolicy(a, b *netlink.XfrmPolicy) bool {
	return a.Dir == b.Dir && a.SrcPort == b.SrcPort && a.DstPort == b.DstPort && a.Src.String() == b.Src.String() && a.Dst.String() == b.Dst.String()
}

func (sa *SA) policies() []*netlink.XfrmPolicy {
	ue, pc := sa.UE.Unmap().AsSlice(), sa.PCSCF.Unmap().AsSlice()
	mk := func(src, dst net.IP, sport, dport int, dir netlink.Dir, spi uint32) *netlink.XfrmPolicy {
		return &netlink.XfrmPolicy{Src: host(netip.MustParseAddr(net.IP(src).String())), Dst: host(netip.MustParseAddr(net.IP(dst).String())),
			SrcPort: sport, DstPort: dport, Dir: dir, Priority: 2000,
			Tmpls: []netlink.XfrmPolicyTmpl{{Src: src, Dst: dst, Proto: netlink.XFRM_PROTO_ESP, Mode: netlink.XFRM_MODE_TRANSPORT, Spi: int(spi), Reqid: int(spi)}}}
	}
	return []*netlink.XfrmPolicy{
		mk(ue, pc, sa.PortUC, sa.PortPS, netlink.XFRM_DIR_IN, sa.SPIPS),
		mk(ue, pc, sa.PortUS, sa.PortPC, netlink.XFRM_DIR_IN, sa.SPIPC),
		mk(pc, ue, sa.PortPC, sa.PortUS, netlink.XFRM_DIR_OUT, sa.SPIUS),
		mk(pc, ue, sa.PortPS, sa.PortUC, netlink.XFRM_DIR_OUT, sa.SPIUC),
	}
}

// ErrTaken says that the kernel has another association under an SPI: one with another
// handset, or somebody else's on this host.
var ErrTaken = errors.New("belongs to another security association")

// Install creates the four SAs and policies.
func (m *Manager) Install(sa *SA) error {
	if m.Disabled || m.h == nil {
		return nil
	}
	states, err := sa.states()
	if err != nil {
		return err
	}
	// The host may run other IPsec users (strongSwan): an SA is only ever
	// replaced when it already joins the same two endpoints, never when its
	// destination and SPI belong to someone else.
	// The kernel identifies (and deletes) an SA by destination and SPI
	// alone, so on failure only what this call added is taken back.
	var added []*netlink.XfrmState
	var addedPolicies []*netlink.XfrmPolicy
	undo := func() {
		for _, p := range addedPolicies {
			_ = m.h.XfrmPolicyDel(p)
		}
		for _, st := range added {
			m.delOwn(st)
		}
	}
	for _, st := range states {
		err := m.h.XfrmStateAdd(st)
		if errors.Is(err, syscall.EEXIST) {
			if !m.own(st) {
				undo()
				return fmt.Errorf("ipsec: SPI %d towards %s %w", st.Spi, st.Dst, ErrTaken)
			}
			err = m.succeed(st)
		}
		if err != nil {
			undo()
			return fmt.Errorf("ipsec: add SA spi %d: %w", st.Spi, err)
		}
		added = append(added, st)
	}
	for _, p := range sa.policies() {
		err := m.h.XfrmPolicyAdd(p)
		if errors.Is(err, syscall.EEXIST) {
			err = m.h.XfrmPolicyUpdate(p) // the selector names our own address and ports
		}
		if err != nil {
			undo()
			return fmt.Errorf("ipsec: add policy: %w", err)
		}
		addedPolicies = append(addedPolicies, p)
	}
	sa.Kernel = true
	return nil
}

// Raise has an association that this node has already begin the numbers of a
// later turn, and take nothing any more that has been received elsewhere. Until
// then it goes on as it is.
func (m *Manager) Raise(sa *SA) error {
	if m.Disabled || m.h == nil {
		return nil
	}
	states, err := sa.states()
	if err != nil {
		return err
	}
	for _, st := range states {
		if err := m.succeed(st); err != nil {
			return fmt.Errorf("ipsec: raise SA spi %d: %w", st.Spi, err)
		}
	}
	return nil
}

// succeed puts an SA in the place of the one that the kernel has under its SPI: an
// update changes neither keys nor numbers. A handset that begins with the same
// SPIs after every attach could read nothing by the old keys. If it is the same
// SA, this node has had it before. Then what it has received by it stays known,
// and it does not go back behind a number of its own.
func (m *Manager) succeed(st *netlink.XfrmState) error {
	cur, err := m.h.XfrmStateGet(&netlink.XfrmState{Dst: st.Dst, Proto: st.Proto, Spi: st.Spi})
	if err != nil {
		return err
	}
	if sameAlgo(cur.Auth, st.Auth) && sameAlgo(cur.Crypt, st.Crypt) {
		var had, all netlink.XfrmReplayState
		if cur.Replay != nil {
			had = *cur.Replay
		}
		if all = had; st.Replay != nil {
			in := Received{had.Seq, had.BitMap}.With(Received{st.Replay.Seq, st.Replay.BitMap})
			all = netlink.XfrmReplayState{OSeq: max(had.OSeq, st.Replay.OSeq), Seq: in.Seq, BitMap: in.Seen}
		}
		if all == had || renumber(st, all) == nil {
			return nil
		}
		st.Replay = &all
	}
	if err := m.h.XfrmStateDel(st); err != nil {
		return err
	}
	return m.h.XfrmStateAdd(st)
}

// renumber has an SA go on with other numbers where it is. If it were taken out for
// that and put back, the kernel would drop what came or went at that moment, and the
// handset may be using it already.
func renumber(st *netlink.XfrmState, numbers netlink.XfrmReplayState) error {
	id := nl.XfrmUsersaId{Spi: nl.Swap32(uint32(st.Spi)), Family: uint16(nl.GetIPFamily(st.Dst)), Proto: uint8(st.Proto)}
	id.Daddr.FromIP(st.Dst)
	var rest [24]byte // of struct xfrm_aevent_id, which this message does not need
	req := nl.NewNetlinkRequest(nl.XFRM_MSG_NEWAE, unix.NLM_F_REPLACE|unix.NLM_F_ACK)
	req.AddRawData(slices.Concat(id.Serialize(), rest[:],
		nl.NewRtAttr(nl.XFRMA_REPLAY_VAL, (&nl.XfrmReplayState{OSeq: numbers.OSeq, Seq: numbers.Seq, BitMap: numbers.BitMap}).Serialize()).Serialize()))
	_, err := req.Execute(unix.NETLINK_XFRM, 0)
	return err
}

// ReceivedBy is what has been received by an association by now, here and elsewhere.
func (m *Manager) ReceivedBy(sa *SA) [toUE]Received {
	out := sa.Received
	if m.Disabled || m.h == nil || !sa.Kernel {
		return out
	}
	for i, id := range sa.ids()[:toUE] {
		if st, err := m.h.XfrmStateGet(id); err == nil && st.Replay != nil {
			out[i] = out[i].With(Received{st.Replay.Seq, st.Replay.BitMap})
		}
	}
	return out
}

func sameAlgo(a, b *netlink.XfrmStateAlgo) bool {
	return a != nil && b != nil && a.Name == b.Name && bytes.Equal(a.Key, b.Key)
}

func recalledKey(a *netlink.XfrmStateAlgo) []byte {
	if a == nil || len(a.Key) < 16 || !slices.ContainsFunc(a.Key, func(b byte) bool { return b != 0 }) {
		return nil
	}
	return bytes.Clone(a.Key[:16]) // IK and CK lead what AuthAlgo and CryptAlgo make of them
}

// Recall completes an association that was restored without its keys: the kernel
// has kept them, and its numbers say whose turn it is. It reports whether the
// kernel has the association (Exists). The keys stay unknown on a host that tells
// them to nobody.
func (m *Manager) Recall(sa *SA) bool {
	if m.Disabled || m.h == nil || !sa.Kernel {
		return m.Exists(sa)
	}
	ids := sa.ids()
	st, err := m.h.XfrmStateGet(ids[0])
	if err != nil {
		return false
	}
	sa.IK, sa.CK = recalledKey(st.Auth), recalledKey(st.Crypt)
	for _, id := range ids[toUE:] {
		if st, err := m.h.XfrmStateGet(id); err == nil && st.Replay != nil {
			sa.Turn = max(sa.Turn, int(st.Replay.OSeq>>turnBits))
		}
	}
	return true
}

// Remove deletes the SAs and policies and frees the SPIs.
func (m *Manager) Remove(sa *SA) { m.RemoveExcept(sa) }

// RemoveExcept is Remove when other associations with the same handset
// address are in use: what any of them also uses stays. A handset that
// registers anew, or the next handset given an address, may come with the
// SPIs or the ports the earlier one had (a Pixel starts from the same SPI
// after every attach), and its association then lives in the kernel under
// the old one's names: an SA is known there by destination and SPI, a
// policy by its addresses and ports.
func (m *Manager) RemoveExcept(sa *SA, keep ...*SA) {
	if sa == nil || slices.Contains(keep, sa) {
		return
	}
	var keptStates []*netlink.XfrmState
	var keptPolicies []*netlink.XfrmPolicy
	free := []uint32{sa.SPIPC, sa.SPIPS}
	for _, k := range keep {
		if k == nil {
			continue
		}
		keptStates, keptPolicies = append(keptStates, k.ids()...), append(keptPolicies, k.policies()...)
		free = slices.DeleteFunc(free, func(s uint32) bool { return s == k.SPIPC || s == k.SPIPS })
	}
	defer m.ReleaseSPIs(free...)
	if m.Disabled || m.h == nil {
		return
	}
	for _, p := range sa.policies() {
		if !slices.ContainsFunc(keptPolicies, func(k *netlink.XfrmPolicy) bool { return samePolicy(p, k) }) {
			_ = m.h.XfrmPolicyDel(p)
		}
	}
	for _, st := range sa.ids() {
		if !slices.ContainsFunc(keptStates, func(k *netlink.XfrmState) bool { return sameState(st, k) }) {
			m.delOwn(st)
		}
	}
	sa.Kernel = false
}

// Sweep deletes from the kernel the SAs and policies this manager made
// that none of the given associations holds: what earlier runs left
// behind (a registration that expired while the server was down, or one
// restored without its keys by a version that could not remove such an
// association). Left there they do no harm until the SPI range comes
// round again: an SA with the SPI a new registration is given, towards
// this host from another handset's address, makes that registration fail.
//
// An SA is this manager's when it is transport-mode ESP, its request id
// is its SPI (the mark Install gives; an IKE daemon's are small numbers),
// and it runs between one of the local addresses and another host:
// towards a local address with an SPI of that address's range, or from
// one. A policy is, when its one template is such an SA's and its
// priority is Install's. Everything else on the host is left alone. It
// returns how many SAs and policies it removed.
func (m *Manager) Sweep(local []netip.Addr, ranges [][2]uint32, held []*SA) int {
	if m.Disabled || m.h == nil || len(local) == 0 {
		return 0
	}
	// By what sameState and samePolicy go by: there can be very many of both.
	type stateID struct {
		dst string
		spi int
	}
	type policyID struct {
		dir          netlink.Dir
		sport, dport int
		src, dst     string
	}
	stateOf := func(st *netlink.XfrmState) stateID { return stateID{st.Dst.String(), st.Spi} }
	policyOf := func(p *netlink.XfrmPolicy) policyID {
		return policyID{p.Dir, p.SrcPort, p.DstPort, p.Src.String(), p.Dst.String()}
	}
	keptStates, keptPolicies := map[stateID]bool{}, map[policyID]bool{}
	for _, sa := range held {
		for _, st := range sa.ids() {
			keptStates[stateOf(st)] = true
		}
		for _, p := range sa.policies() {
			keptPolicies[policyOf(p)] = true
		}
	}
	side := func(ip net.IP) int {
		a, ok := netip.AddrFromSlice(ip)
		if !ok {
			return -1
		}
		return slices.Index(local, a.Unmap())
	}
	ours := func(src, dst net.IP, spi int) bool {
		to, from := side(dst), side(src)
		switch {
		case to >= 0 && from < 0:
			lo, hi := m.min, m.max
			if to < len(ranges) && ranges[to][0] != 0 && ranges[to][1] > ranges[to][0] {
				lo, hi = ranges[to][0], ranges[to][1]
			}
			return inboundOwned(uint32(spi), lo, hi)
		case from >= 0 && to < 0:
			return true
		}
		return false
	}
	n := 0
	if policies, err := m.h.XfrmPolicyList(netlink.FAMILY_ALL); err == nil {
		for i := range policies {
			p := &policies[i]
			if p.Priority != 2000 || len(p.Tmpls) != 1 || p.Src == nil || p.Dst == nil {
				continue
			}
			t := p.Tmpls[0]
			if t.Proto != netlink.XFRM_PROTO_ESP || t.Mode != netlink.XFRM_MODE_TRANSPORT || t.Spi == 0 || t.Reqid != t.Spi || !ours(p.Src.IP, p.Dst.IP, t.Spi) {
				continue
			}
			if keptPolicies[policyOf(p)] {
				continue
			}
			if m.h.XfrmPolicyDel(p) == nil {
				n++
			}
		}
	}
	if states, err := m.h.XfrmStateList(netlink.FAMILY_ALL); err == nil {
		for i := range states {
			st := &states[i]
			if st.Proto != netlink.XFRM_PROTO_ESP || st.Mode != netlink.XFRM_MODE_TRANSPORT || st.Spi == 0 || st.Reqid != st.Spi || !ours(st.Src, st.Dst, st.Spi) {
				continue
			}
			if keptStates[stateOf(st)] {
				continue
			}
			if m.h.XfrmStateDel(st) == nil {
				n++
			}
		}
	}
	return n
}

// own reports whether the kernel's SA with st's destination and SPI joins
// the same two endpoints as st, that is, it is one of ours.
func (m *Manager) own(st *netlink.XfrmState) bool {
	cur, err := m.h.XfrmStateGet(&netlink.XfrmState{Dst: st.Dst, Proto: st.Proto, Spi: st.Spi})
	return err == nil && cur.Src.Equal(st.Src)
}

// delOwn deletes an SA only when it is ours: another IPsec user on the
// host may hold the same destination and SPI.
func (m *Manager) delOwn(st *netlink.XfrmState) {
	if m.own(st) {
		_ = m.h.XfrmStateDel(st)
	}
}

// Count returns the number of reserved SPIs.
func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.used)
}

// SPIStats counts individual local identifiers, including pending challenges
// and overlapping associations, and failed attempts to allocate a pair.
type SPIStats struct {
	Allocated, Capacity, Exhaustions uint64
}

// Usage takes a consistent snapshot in the supplied pool order. Index the
// reservations once on first inspection or when the configured pools change.
// Ordinary scrapes cost only the number of pools, independent of UE count.
func (m *Manager) Usage(ranges [][2]uint32) []SPIStats {
	pools := slices.Clone(ranges)
	for i, r := range pools {
		pools[i][0], pools[i][1] = m.bounds(r[0], r[1])
	}
	out := make([]SPIStats, len(pools))
	m.mu.Lock()
	defer m.mu.Unlock()
	if !slices.Equal(m.ranges, pools) {
		m.ranges = pools
		m.occupied = make([]int64, len(pools))
		for s := range m.used {
			m.adjustOccupancy(s, 1)
		}
	}
	for i, r := range pools {
		out[i] = SPIStats{Allocated: uint64(m.occupied[i]), Capacity: uint64(r[1] - r[0]), Exhaustions: m.exhaustions[r]}
	}
	return out
}

// Caller holds m.mu. Only the reported pools are indexed, including on reload.
func (m *Manager) adjustOccupancy(s uint32, delta int64) {
	for i, r := range m.ranges {
		if s >= r[0] && s < r[1] {
			m.occupied[i] += delta
		}
	}
}

// SortedOffers returns offers ordered by q value, highest first.
func SortedOffers(offers []Mechanism) []Mechanism {
	out := append([]Mechanism(nil), offers...)
	sort.SliceStable(out, func(i, j int) bool {
		qi, _ := strconv.ParseFloat(out[i].Q, 64)
		qj, _ := strconv.ParseFloat(out[j].Q, 64)
		return qi > qj
	})
	return out
}
