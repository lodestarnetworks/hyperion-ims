//go:build linux

package app

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// The ground for trials with mobile calls. Its edges, cores and full nodes
// are processes in network namespaces of their own on one Ethernet segment,
// as the nodes of the account trials are (site_loss_protected_linux_test.go).
// Phones that register with AKA, a carrier behind a trunk and the one HSS
// that every node asks live in the parent, each on an address of its own.

const (
	groundEdgeVIP  = "192.0.2.10" // floats between edges
	groundTrunkVIP = "192.0.2.11" // floats between cores
	groundHSS      = "192.0.2.20"
	groundCarrier  = "192.0.2.31"
	groundCrowdIP  = "192.0.2.60"
	groundPSTN     = "442079460000" // a number the carrier answers
	groundMailbox  = "voicemail"    // so does it this user, without asking for credentials

	groundTrunkUser, groundTrunkPass = "hyperion", "trunk-secret"
)

// groundRole is what a node of the ground runs.
type groundRole struct {
	Guarded    bool   // floating addresses need this process's permit
	SocketPath string // optional lab-only channel for the two relay processes
	Kind       string // edge: P-CSCF and relay; core: I-CSCF, S-CSCF and TAS; full: all of it
	Site       string
	HSS        string
	// Float is an address that the node stands by for. What faces phones and
	// carriers is on it, or on the node's own address when there is none:
	// both sides of the P-CSCF, the trunk's listener, and their relay.
	Float string
	// Routed: the address is a /32 on an interface that leads nowhere, and the
	// routes to it follow it (site_loss_routed_linux_test.go).
	Routed  bool
	Preempt bool // it takes that address back from a node that ranks below it
	Pairs   int  // how many port pairs its relay has (0: 200)
	Trunk   bool // the core has a trunk to the carrier
	Calls   int  // how many calls the trunk takes at once (0: any number)
	Joins   bool // the trunk registers with the carrier and asks how it is
	Boxes   bool // the carrier has the voicemail of phones that are busy
	Tight   bool // calls to the carrier must have the relay, and are recorded
	// Rings are numbers at the carrier that the number of the second phone rings.
	Rings []string
	// Phones has the P-CSCF's phones go with its address
	// (cluster.recover_mobile_calls).
	Phones      bool
	Dual        bool   // one IPv4 and one IPv6 address for the same edge
	RestartPeer string // reciprocal member for a coordinated mobile restart
	// IPsec has the P-CSCF agree on security associations with those phones
	// that offer it (lossGround.protect), and Renews on new ones whenever they
	// register again (pcscf.ipsec.port_c_alt).
	IPsec, Renews bool
	// Policy is the policy server that the P-CSCF asks for bearers: "rx", "n5",
	// "mixed" for one for each of the first two phones, or none (lossGround.policy).
	Policy string
	// Emergency has the P-CSCF send emergency calls to the carrier, and Earlier has
	// it share its phones with other edges and not their calls, as the version before
	// did.
	Emergency, Earlier bool
	// Silence is how long a call may have no audio, if not as long as usual.
	Silence time.Duration
	// ReleaseOnly asks the watchdog to release the audio alone on timeout.
	ReleaseOnly bool
	// Lost is how long a node must be gone before the others go through its
	// calls, if not as long as usual (lostCallWait).
	Lost time.Duration
	// Patience is how long the address stays for calls that are being set up, if
	// not as long as usual (setupWait).
	Patience time.Duration
	// Crowd is how many phones the P-CSCF has registered in an earlier run.
	Crowd int
	// Hurry lets a phone send as much as it likes: no flood guard, and no limit
	// for a generator with thousands of phones at one address (groundCrowdIP).
	Hurry     bool
	LongDrill bool   // only the opt-in five-minute combined trial
	DrillGC   int    // optional per-process lab setting on the three drill nodes
	Plane     string // private test socket for the separate relay trial
}

// layOut configures a node as the setup tool does, with the ground's
// addresses.
func (s lossSpec) layOut(c *config.Config) {
	r := s.Role
	c.Data.Dir = s.Data
	if r.DrillGC != 0 {
		c.Performance.GOGC = r.DrillGC
	}
	c.Cluster.Heartbeat, c.Cluster.DeadAfter = config.D(s.Heartbeat), config.D(s.DeadAfter)
	c.Cluster.Listen, c.Cluster.Dir = s.IP+":24844", s.Dir
	if r.Guarded {
		c.Cluster.FloatingPermit = s.permitDir()
	}
	if s.Seed != "" {
		c.Cluster.Peers = []string{s.Seed}
	}
	facing := cmp.Or(r.Float, s.IP)
	if r.Float != "" {
		at := s.floats()
		c.Cluster.Floating = []config.FloatingAddress{{Address: at.Prefix.String(), Interface: at.Interface, Priority: s.Priority, Preempt: r.Preempt}}
	}
	c.Media.Builtin.Address, c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = facing, 32000, 31999+2*cmp.Or(r.Pairs, 200)
	if r.Plane != "" {
		c.Media.Builtin.Advertise = drillMediaIP
	}
	if r.Silence > 0 {
		c.Media.Builtin.Timeout = config.D(r.Silence)
	}
	if r.ReleaseOnly {
		c.Media.Builtin.TimeoutAction = "release"
	}
	c.Listeners = nil
	listen := func(name, ip string, port int) string {
		c.Listeners = append(c.Listeners, config.Listener{Name: name, Proto: "udp", Address: fmt.Sprintf("%s:%d", ip, port)})
		return name
	}
	if r.Hurry {
		c.SIPGuard.Enabled, c.SIPGuard.Trusted = new(bool), []string{groundCrowdIP + "/32"}
	}
	if r.Kind != "core" {
		c.PCSCF.Enabled, c.PCSCF.Listeners = true, []string{listen("pcscf", facing, 5060)}
		c.PCSCF.ICSCF, c.PCSCF.Media = "sip:"+c.Cluster.Pools.ICSCF, "builtin"
		c.Cluster.RecoverMobileCalls = r.Phones
		c.Cluster.MobileRestartPeer = r.RestartPeer
		r.asks(c, facing)
		if r.Emergency {
			c.PCSCF.Emergency = config.Emergency{Enabled: true, ECSCF: "sip:" + groundCarrier + ":5060"}
			c.SIPGuard.Trusted = append(c.SIPGuard.Trusted, groundCarrier+"/32") // a server of the network's own
		}
		if ip := &c.PCSCF.IPsec; r.IPsec {
			ip.Enabled, ip.Address, ip.PortC, ip.PortS, ip.SPIMin, ip.SPIMax = true, facing, 5100, 5101, 4096, 8192
			if r.Renews {
				ip.PortCAlt = 5102
			}
		}
		if r.Dual {
			s.dualEdge(c)
		}
	}
	if r.Kind != "edge" {
		c.ICSCF.Listeners, c.SCSCF.Listeners = []string{listen("icscf", s.IP, 4060)}, []string{listen("scscf", s.IP, 6060)}
		c.TAS.Enabled, c.TAS.Listeners, c.TAS.Media.Address = true, []string{listen("tas", s.IP, 7060)}, s.IP
		// A call to a phone out of reach is to fail, not to be answered by
		// a voicemail box.
		c.TAS.Voicemail.Enabled = new(bool)
	}
	if r.Trunk {
		c.SCSCF.Listeners, c.SCSCF.Media = append(c.SCSCF.Listeners, listen("trunk", facing, 5080)), "builtin"
		c.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: groundCarrier + ":5060", Transport: "udp",
			MaxCalls: r.Calls, Listener: "trunk", Username: groundTrunkUser, Password: groundTrunkPass, AnchorMedia: true, InboundIPs: []string{groundCarrier + "/32"}}}
		if r.Boxes {
			c.Routing.Voicemail = config.Voicemail{Enabled: true, URI: "sip:" + groundMailbox + "@" + groundCarrier + ":5060", Trunk: "carrier", On: []string{"busy"}}
		}
		if r.Tight {
			c.Routing.Trunks[0].RequireMediaRelay = true
			c.Media.Recording.Enabled = true
		}
		if r.Joins {
			tr := &c.Routing.Trunks[0]
			tr.Register, tr.RegExpires, tr.OptionsPing = true, 600, config.D(time.Second)
		}
		c.Routing.Rules = []config.Rule{{ID: "uk", Name: "UK", Enabled: true, Priority: 100, Action: "route", Trunks: []string{"carrier"},
			Match: config.Match{Direction: "originating", Prefixes: []string{"44"}}, Record: r.Tight}}
	}
}

// floats is where a node has its floating address.
func (s lossSpec) floats() failover.Address {
	if s.Role.Routed {
		return failover.Address{Prefix: netip.MustParsePrefix(s.Role.Float + "/32"), Interface: routedLink}
	}
	return failover.Address{Prefix: netip.MustParsePrefix(s.Role.Float + "/24"), Interface: s.Name}
}

// groundAsk is what the parent asks of a node: to end a call or to take no new
// ones, as an operator would from the console, or, with nothing set, only how it is.
type groundAsk struct {
	RestartCheck bool   `json:",omitempty"`
	CountsOnly   bool   `json:",omitempty"` // bounded drill polling while the parent also runs the phones
	End          string `json:",omitempty"` // the key of a leg of its own
	Drain        bool   `json:",omitempty"`
	Weigh        bool   `json:",omitempty"` // how much memory it uses
	All          bool   `json:",omitempty"` // every call that it has recorded, not the last ones
}

type groundStatus struct {
	PermitClear  bool      `json:",omitempty"` // no standing competing grant observed in the two-node trial
	RestartCheck *Check    `json:",omitempty"`
	Holds        bool      // its floating address is on its interface
	Holds6       bool      `json:",omitempty"` // the second address of a dual-stack edge
	Alive        []string  // the members it takes for alive, itself among them
	Phones       int       // the registrations its P-CSCF knows
	Protected    int       // those of them with IPsec
	Kept         int       // those it keeps for the holder of its floating address
	Until        time.Time // when the last registration that its P-CSCF knows runs out
	Served       int       // the registered contacts its S-CSCF knows
	Live, Recent []calls.Call
	Relays       int    // the media sessions it carries
	LocalPackets uint64 // delivered between two local anchors
	PeakKiB      int64  // Linux ru_maxrss
	Copies       int    // those it keeps for the holder of its floating address
	Held         int    // those of either kind that are on hold
	Sessions     int    // those in the cluster's records
	Legs         int    // the call legs of the P-CSCF that it keeps for that holder
	Shared       int    // the answered serving legs in the cluster's records
	// The phones' records that it has, how long ago it sent the last heartbeat
	// that each live member has answered, the memory in use (groundAsk.Weigh)
	// and the processor time so far.
	Records int
	Answer  map[string]time.Duration
	Heap    uint64
	CPU     time.Duration
	// What the caller and the callee answered (groundAsk.End), 0 for
	// nothing, and why nobody was asked.
	Answers [2]int
	Refused string
}

func groundChild(t *testing.T, s lossSpec, in *json.Decoder, out *json.Encoder) {
	if s.Role.Kind == "relay" {
		drillWorkerChild(t, s, in, out)
		return
	}
	if s.Role.Plane != "" && os.Getenv("HYPERION_SPLIT_SERIAL") == "1" {
		runtime.GOMAXPROCS(1)
	}
	kind := "core"
	if s.Role.Kind == "edge" {
		kind = "edge"
	}
	if s.Role.Patience > 0 {
		setupWait = s.Role.Patience
	}
	if s.Role.Lost > 0 {
		lostCallWait = s.Role.Lost
	}
	if s.Role.Earlier {
		nsCalls = cluster.InMemory + "nobody/"
	}
	if s.Role.Crowd > 0 {
		groundCrowd(t, filepath.Join(s.Data, "pcscf-ues.json"), s.Role.Crowd, s.Role.IPsec)
	}
	a := clusterNode(t, &fakeHSS{addr: s.Role.HSS}, s.Name, s.Role.Site, kind, 5060, nil, s.layOut)
	if s.Role.Plane != "" {
		syncDrillPlane(t, a, s)
	}
	if len(s.Role.Rings) > 0 {
		setServices(t, a, bobPhone, func(v *tas.Services) { v.Alerting.Members = s.Role.Rings })
	}
	for {
		var ask groundAsk
		if in.Decode(&ask) != nil {
			return
		}
		var st groundStatus
		if ask.End != "" {
			var err error
			if st.Answers[0], st.Answers[1], err = a.EndCall(ask.End, "trial"); err != nil {
				st.Refused = err.Error()
			}
		}
		if ask.Drain {
			if _, ok := a.SetMaintenance(true, a.Maintenance().Expected, "trial"); !ok {
				t.Error("the drain was refused")
			}
		}
		if s.Role.Float != "" {
			st.Holds = failover.Held(s.floats())
			if s.Role.Dual {
				st.Holds6 = failover.Held(s.floats6())
			}
		}
		st.Answer = map[string]time.Duration{}
		members := a.Cluster.Members()
		if s.Role.Guarded {
			st.PermitClear = !a.float.conflictsWithPermit(members)
		}
		for _, m := range members {
			if m.Self || m.State == "alive" {
				st.Alive = append(st.Alive, m.Name)
			}
			if m.State == "alive" && !m.Self {
				st.Answer[m.Name] = time.Since(m.Confirmed)
			}
		}
		if a.edge != nil {
			st.Records = a.Cluster.Count(a.edge.phones.ns)
		}
		var use syscall.Rusage
		lossCheck(t, syscall.Getrusage(syscall.RUSAGE_SELF, &use))
		st.CPU = time.Duration(use.Utime.Nano() + use.Stime.Nano())
		st.PeakKiB = use.Maxrss
		for _, pool := range a.relay.Load().Traffic() {
			st.LocalPackets += pool.LocalPackets
		}
		if ask.RestartCheck {
			for _, c := range a.Checks() {
				if c.ID == "mobile_restart" {
					st.RestartCheck = &c
				}
			}
		}
		if ask.Weigh {
			runtime.GC()
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			st.Heap = ms.HeapAlloc
		}
		if a.P != nil {
			st.Phones, st.Protected = a.P.Count()
			st.Kept, st.Legs = a.P.StandbyPhones(), a.P.StandbyLegs()
			if st.Phones < 100 {
				for _, u := range a.P.UEs("") {
					if u.Expires.After(st.Until) {
						st.Until = u.Expires
					}
				}
			}
		}
		if a.S != nil {
			_, st.Served, _ = a.S.Reg.Counts()
		}
		if ask.CountsOnly {
			// Count excludes deleted records. The poller never requests an
			// individual call, a recent record or the number on hold.
			st.Relays, st.Copies = a.relay.Load().RelayCounts()
			st.Sessions = a.Cluster.Count(NSMedia)
			st.Shared = a.Cluster.Count(NSDlg)
			lossCheck(t, out.Encode(st))
			continue
		}
		st.Live, st.Recent = a.Calls.Live(), a.Calls.Recent(map[bool]int{false: 32, true: 5000}[ask.All], "")
		for _, sess := range a.relay.Load().Sessions() {
			if sess.Standby {
				st.Copies++
			} else {
				st.Relays++
			}
			if sess.Held {
				st.Held++
			}
		}
		st.Sessions = a.Cluster.Count(NSMedia)
		for _, it := range a.Cluster.Items(NSDlg) {
			if !it.Del {
				st.Shared++
			}
		}
		lossCheck(t, out.Encode(st))
	}
}

// groundCrowd writes what a P-CSCF saves of phones: each has an address of its
// own, and all that a registration of a mobile phone leaves there. With IPsec the
// kernel has their associations, as after an earlier run of the P-CSCF.
func groundCrowd(t *testing.T, path string, phones int, secure bool) {
	f, err := os.Create(path)
	lossCheck(t, err)
	w := bufio.NewWriter(f)
	now := time.Now()
	var sec *ipsec.Manager
	if secure {
		sec, err = ipsec.NewManager(4096, 8192)
		lossCheck(t, err)
	}
	for i := range phones {
		imsi := fmt.Sprintf("0010102%08d", i)
		src := fmt.Sprintf("[2001:db8::%x:%x]:5060", i>>16, i&0xffff)
		var sa *ipsec.SA
		if secure {
			ue := netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})
			src = ue.String() + ":5060"
			sa = &ipsec.SA{UE: ue, PCSCF: netip.MustParseAddr(groundEdgeVIP), PortUC: 5060, PortUS: 5060, PortPC: 5100, PortPS: 5101, SPIUC: 1111, SPIUS: 2222, Alg: "hmac-sha-1-96", EAlg: "aes-cbc",
				IK: binary.BigEndian.AppendUint64(nil, rand.Uint64()), CK: binary.BigEndian.AppendUint64(nil, rand.Uint64())}
			sa.IK, sa.CK = append(sa.IK, sa.IK...), append(sa.CK, sa.CK...)
			sa.SPIPC, sa.SPIPS, err = sec.AllocSPIs()
			lossCheck(t, err)
			lossCheck(t, sec.Install(sa))
		}
		b, err := json.Marshal(map[string]any{"contact": "sip:" + imsi + "@" + src, "source": src, "proto": "UDP", "impi": imsi + "@" + testDomain,
			"impus":         []string{"sip:" + imsi + "@" + testDomain, fmt.Sprintf("tel:+4477102%05d", i), fmt.Sprintf("sip:+4477102%05d@%s", i, testDomain)},
			"service_route": []string{"<sip:orig@scscf." + testDomain + ":26060;lr>"}, "user_agent": "Hyperion-UE-Sim/1.0", "reg_subscription": true,
			"registered": now, "refreshed": now, "expires": now.Add(time.Hour), "association_until": now.Add(time.Hour), "ipsec": sa,
			"reg_dialog": map[string]string{"call_id": fmt.Sprintf("%016x%08x@%s", uint64(i)*0x9e3779b97f4a7c15, i, groundEdgeVIP), "tag": fmt.Sprintf("%016x", uint64(i)*0xbf58476d1ce4e5b9)}})
		lossCheck(t, err)
		_, _ = w.WriteString(map[bool]string{true: "[", false: ","}[i == 0])
		_, _ = w.Write(b)
	}
	_, _ = w.WriteString("]")
	lossCheck(t, w.Flush())
	lossCheck(t, f.Close())
}

func (n *lossNode) tell(t *testing.T, ask groundAsk) groundStatus {
	t.Helper()
	var st groundStatus
	lossCheck(t, n.ask.Encode(ask))
	lossCheck(t, n.reply.Decode(&st))
	return st
}

func (n *lossNode) look(t *testing.T) groundStatus {
	t.Helper()
	return n.tell(t, groundAsk{})
}

// answered counts the answered legs of a call that a node's function has, and
// recorded the records it has written of it.
func (s groundStatus) answered(function, callID string) int {
	return groundLegs(s.Live, function, callID, "answered")
}
func (s groundStatus) recorded(function, callID string) int {
	return groundLegs(s.Recent, function, callID, "ended")
}

func groundLegs(legs []calls.Call, function, callID, state string) (n int) {
	for _, c := range legs {
		if c.Function == function && c.CallID == callID && c.State == state {
			n++
		}
	}
	return n
}

// cutOff takes the node's port off the segment. The node goes on, but falls
// silent to the others without a word: none of its connections closes.
func (n *lossNode) cutOff(t *testing.T) {
	t.Helper()
	link, err := netlink.LinkByName(n.Name + "br")
	lossCheck(t, err)
	n.cutPort(t, link)
}

func (n *lossNode) cutPort(t *testing.T, link netlink.Link) time.Time {
	t.Helper()
	err := netlink.LinkSetDown(link)
	down := time.Now()
	lossCheck(t, err)
	t.Cleanup(func() { n.kill(t) }) // its goodbyes would reach nobody
	return down
}

type lossGround struct {
	bridge netlink.Link
	hss    *fakeHSS
	nodes  []*lossNode
	sec    *ipsec.Manager // the phones' ends of security associations (protect)
}

func newLossGround(t *testing.T) *lossGround { return newLossGroundFor(t, nil) }

// newLossGroundFor has subscribers beside the HSS's first three.
func newLossGroundFor(t *testing.T, subs map[string]string) *lossGround {
	t.Helper()
	g := &lossGround{bridge: lossBridge(t), hss: &fakeHSS{at: groundHSS + ":3868", subs: subs}}
	g.address(t, groundHSS)
	g.hss.start(t)
	return g
}

// address gives one of the parent's parties an address on the segment.
func (g *lossGround) address(t *testing.T, ip string) {
	t.Helper()
	addr, err := netlink.ParseAddr(ip + "/24")
	lossCheck(t, err)
	lossCheck(t, netlink.AddrAdd(g.bridge, addr))
}

// add starts a node. The first one leads the cluster that the others join.
func (g *lossGround) add(t *testing.T, name string, priority int, role groundRole) *lossNode {
	t.Helper()
	role.HSS = g.hss.addr
	n := &lossNode{lossSpec: lossSpec{Name: name, IP: fmt.Sprintf("192.0.2.%d", len(g.nodes)+1), Dir: t.TempDir(), Data: t.TempDir(),
		Priority: priority, Heartbeat: lossHeartbeat(), DeadAfter: lossDeadAfter(), Role: &role}}
	if role.Guarded {
		lossCheck(t, os.Mkdir(n.permitDir(), 0o700))
	}
	if len(g.nodes) > 0 {
		n.enrol(t, g.nodes[0])
		launchLossNode(t, g.bridge, n)
	} else {
		n.enrol(t, nil)
		launchLossNode(t, g.bridge, n)
		n.look(t) // it runs
	}
	g.nodes = append(g.nodes, n)
	return n
}

// ready waits until all nodes see each other and the floating address is at
// its holder.
func (g *lossGround) ready(t *testing.T, holder *lossNode) {
	t.Helper()
	t.Cleanup(func() {
		// Stopped all at once, as each may be busy dialling a node that is
		// gone. Their ports go too: a kernel that repeats what it had for
		// that node would keep its own for seconds.
		var stops sync.WaitGroup
		for _, n := range g.nodes {
			stops.Go(n.stop)
		}
		stops.Wait()
		for _, n := range g.nodes {
			if link, err := netlink.LinkByName(n.Name + "br"); err == nil {
				_ = netlink.LinkDel(link)
			}
		}
	})
	g.settled(t)
	eventuallyApp(t, "all nodes linked and the floating address taken", func() bool {
		for _, n := range g.nodes {
			if st := n.look(t); len(st.Alive) != len(g.nodes) || st.Holds != (n == holder) {
				return false
			}
		}
		return true
	})
}

// settled waits until every node would take a floating address over. One that
// has just started leaves it alone for dead_after, as another may hold it.
func (g *lossGround) settled(t *testing.T) {
	t.Helper()
	for _, n := range g.nodes {
		n.look(t) // it runs
	}
	time.Sleep(lossDeadAfter())
}

// lossMobile is a mobile phone: AKA, SIP over UDP and plain RTP. It answers
// every call at once.
type lossMobile struct {
	*ua.UA
	lossEnd
	number string
	calls  chan *sip.Message // the INVITEs to it, each call once
	acks   chan string       // the Call-ID of each
	// With IPsec (protect): the association as the phone sees it, and the ones
	// before it, how often it has agreed on one, what makes it start over in the
	// clear, and what makes it offer a new one over the one that it has.
	sa            *ipsec.SA
	earlier       []*ipsec.SA
	agreed        int
	attach, renew func()
	// What it was asked in a call that is up, and how it answers: with which codecs,
	// and whether it sends audio (watchCall).
	mu     sync.Mutex
	asked  []*sip.Message
	speaks phoneCodecs
	quiet  bool
	// withheld has its calls not show its number.
	withheld bool
}

// protect has a phone register with IPsec from now on. Its kernel is the
// parent's, which sends and takes nothing between the protected ports but ESP.
func (g *lossGround) protect(t *testing.T, p *lossMobile) {
	t.Helper()
	if g.sec == nil {
		var err error
		g.sec, err = ipsec.NewManager(20000, 30000)
		lossCheck(t, err)
	}
	me, edge := p.T.Local(), p.Cfg.PCSCF
	var offer ipsec.Mechanism
	next := func(port uint16) {
		spi := 10000*uint32(me.Addr().As16()[15]) + 10*uint32(p.agreed)
		offer = ipsec.Mechanism{Alg: "hmac-sha-1-96", EAlg: "aes-cbc", SPIC: spi + 1, SPIS: spi + 2, PortC: int(port), PortS: int(me.Port())}
		p.Cfg.SecAgree, p.Cfg.SecurityClient = true, offer.String()
	}
	forget := func() {
		for _, sa := range append(p.earlier, p.sa) {
			g.sec.Remove(sa)
		}
		p.sa, p.earlier = nil, nil
	}
	p.attach = func() {
		forget()
		next(me.Port())
		p.Cfg.PCSCF, p.Client, p.SecurityServer = edge, nil, ""
	}
	p.renew = func() { next(me.Port() + 2*uint16(p.agreed)) } // from another client port, as handsets do
	p.Cfg.Associate = func(server string, ck, ik []byte) error {
		picks := ipsec.ParseMechanisms([]string{server})
		if len(picks) != 1 {
			return fmt.Errorf("the P-CSCF agreed on %q", server)
		}
		theirs := picks[0]
		if offer.PortC != offer.PortS {
			tr, err := ua.Listen(netip.AddrPortFrom(me.Addr(), uint16(offer.PortC)).String())
			if err != nil {
				return err
			}
			t.Cleanup(tr.Close)
			p.Client = tr
		}
		if p.agreed++; p.sa != nil {
			p.earlier = append(p.earlier, p.sa)
		}
		p.sa = &ipsec.SA{UE: edge.Addr(), PCSCF: me.Addr(), PortUC: theirs.PortC, PortUS: theirs.PortS, SPIUC: theirs.SPIC, SPIUS: theirs.SPIS,
			PortPC: offer.PortC, PortPS: offer.PortS, SPIPC: offer.SPIC, SPIPS: offer.SPIS, Alg: theirs.Alg, EAlg: theirs.EAlg, IK: ik, CK: ck}
		return g.sec.Install(p.sa)
	}
	t.Cleanup(forget)
	p.attach()
}

// heardUpTo is the highest number of a packet that the phone has taken by one of
// its associations, and refused how many it has not, as they had been numbered
// before or were not sealed with its keys.
func (p *lossMobile) heardUpTo(t *testing.T, sa *ipsec.SA) (number, refused uint32) {
	t.Helper()
	for _, spi := range []uint32{sa.SPIPC, sa.SPIPS} {
		st, err := netlink.XfrmStateGet(&netlink.XfrmState{Dst: sa.PCSCF.AsSlice(), Proto: netlink.XFRM_PROTO_ESP, Spi: int(spi)})
		lossCheck(t, err)
		if st.Replay != nil {
			number = max(number, st.Replay.Seq)
		}
		refused += st.Statistics.Replay + st.Statistics.ReplayWindow + st.Statistics.Failed
	}
	return number, refused
}

// simPhone makes the signalling of a subscriber's phone, at an address of its
// own, behind the P-CSCF at another.
func (g *lossGround) simPhone(t *testing.T, imsi, at, pcscf string) *ua.UA {
	t.Helper()
	tr, err := ua.Listen(at)
	lossCheck(t, err)
	t.Cleanup(tr.Close)
	u, err := ua.New(tr, ua.Config{IMSI: imsi, Domain: testDomain, K: testK, OPc: testOPc, PCSCF: netip.MustParseAddrPort(net.JoinHostPort(pcscf, "5060"))})
	lossCheck(t, err)
	return u
}

// phone makes the phone of subscriber i of the HSS, 1 to 3, behind the P-CSCF
// at an address.
func (g *lossGround) phone(t *testing.T, i int, pcscf string) *lossMobile {
	t.Helper()
	ip := fmt.Sprintf("192.0.2.%d", 40+i)
	if pcscf == groundEdgeVIP6 {
		ip = g.phoneAddress6(t, i)
	} else {
		g.address(t, ip)
	}
	u := g.simPhone(t, fmt.Sprintf("00101000000000%d", i), net.JoinHostPort(ip, "5060"), pcscf)
	p := &lossMobile{UA: u, speaks: codecsUsual, lossEnd: newLossEnd(t, fmt.Sprintf("phone %d", i), ip, uint32(0xa0+i)),
		number: []string{alicePhone, bobPhone, carolPhone}[i-1], calls: make(chan *sip.Message, 64), acks: make(chan string, 64)}
	u.MediaPort = portOf(p.sock)
	var seen sync.Map
	u.SetOnInvite(func(_ *ua.Dialog, m *sip.Message) (int, []byte) {
		if _, again := seen.LoadOrStore(m.CallID(), true); again {
			return 0, nil // sent again on a busy host: the first answer stands
		}
		groundNote(p.calls, m)
		return 200, p.audio(codecsUsual, "sendrecv")
	})
	u.SetOnAck(func(m *sip.Message) { groundNote(p.acks, m.CallID()) })
	p.watchCall()
	return p
}

// call connects two phones.
func (p *lossMobile) call(t *testing.T, ctx context.Context, to *lossMobile) *ua.Dialog {
	t.Helper()
	var extra []sip.Header
	if p.withheld {
		extra = append(extra, sip.Header{Name: sip.HdrPrivacy, Value: "id"})
	}
	d, res, err := p.CallWith(ctx, "tel:+"+to.number, extra...)
	if err != nil {
		t.Fatalf("the call: %v %s", err, statusOf(res))
	}
	offer := groundNext(t, ctx, to.calls, "INVITE")
	if offer.CallID() != d.CallID {
		t.Fatal("another call reached the phone")
	}
	for groundNext(t, ctx, to.acks, "ACK") != d.CallID { // of an earlier call (groundTry)
	}
	p.through(t, res.Body, p.Cfg.PCSCF.Addr())
	to.through(t, offer.Body, to.Cfg.PCSCF.Addr())
	return d
}

// callCarrier connects a phone to the carrier.
func (p *lossMobile) callCarrier(t *testing.T, ctx context.Context, c *lossCarrier) *ua.Dialog {
	t.Helper()
	d, res, err := p.Call(ctx, "tel:+"+groundPSTN)
	if err != nil {
		t.Fatalf("the call to the carrier: %v %s", err, statusOf(res))
	}
	if id := groundNext(t, ctx, c.acks, "ACK"); id != d.CallID {
		t.Fatal("another call reached the carrier")
	}
	p.through(t, res.Body, p.Cfg.PCSCF.Addr())
	offer := c.last(sip.MethodInvite)
	c.through(t, offer.Body, offer.Recv.Src.Addr())
	return d
}

// hold puts a call on hold, and returns the answer.
func (p *lossMobile) hold(t *testing.T, ctx context.Context, d *ua.Dialog) *sip.Message {
	t.Helper()
	return p.reinvite(t, ctx, d, p.audio(codecsUsual, "sendonly"))
}

// reoffer sends a new offer in a call, sendrecv to take it back from hold, and
// acknowledges the answer that it returns.
func (p *lossMobile) reoffer(t *testing.T, ctx context.Context, d *ua.Dialog, dir string) *sip.Message {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := p.Send(ctx, d, sip.MethodInvite, "application/sdp", bytes.Replace(p.SDP(p.MediaPort), []byte("a=sendrecv"), []byte("a="+dir), 1))
	if err != nil {
		t.Logf("%s offers %s: %v", p.name, dir, err)
		return res
	}
	ack := lossBye(d)
	ack.Method = sip.MethodAck
	ack.Set(sip.HdrCSeq, fmt.Sprintf("%d ACK", d.CSeq))
	ack.Prepend(sip.HdrVia, sip.FormatVia("UDP", p.T.Local().Addr().String(), int(p.T.Local().Port()), sip.NewBranch(), true))
	lossCheck(t, p.T.Send(ack, p.Cfg.PCSCF))
	return res
}

func (p *lossMobile) bye(ctx context.Context, callID string) (*sip.Message, error) {
	d := p.Dialog(callID)
	if d == nil {
		return nil, fmt.Errorf("%s is not in the call any more", p.name)
	}
	return p.Hangup(ctx, d)
}

// groundNote keeps something a party got for groundNext or told. A trial that
// asks for neither must not hold the party up.
func groundNote[T any](to chan<- T, got T) {
	select {
	case to <- got:
	default:
	}
}

func groundNext[T any](t *testing.T, ctx context.Context, from <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-from:
		return v
	case <-ctx.Done():
		t.Fatalf("no %s arrived", what)
		panic("unreachable")
	}
}

// lossCarrier is a SIP peer beyond a trunk. It asks for credentials before it
// takes a call (407), and holds the requests in the call to its tags and
// sequence numbers, as a carrier does.
type lossCarrier struct {
	lossEnd
	tr      *ua.Transport
	mu      sync.Mutex
	got     []*sip.Message          // each request once, in order
	answers map[string]*sip.Message // by transaction, for a request sent again
	call    *ua.Dialog              // the call it took, as it sees it
	seq     uint32                  // the last sequence number in the call
	acks    chan string
	open    bool // it asks nobody for credentials
}

func (g *lossGround) carrier(t *testing.T) *lossCarrier {
	t.Helper()
	g.address(t, groundCarrier)
	tr, err := ua.Listen(groundCarrier + ":5060")
	lossCheck(t, err)
	t.Cleanup(tr.Close)
	c := &lossCarrier{lossEnd: newLossEnd(t, "carrier", groundCarrier, 0xca), tr: tr, answers: map[string]*sip.Message{}, acks: make(chan string, 64)}
	tr.SetHandler(func(m *sip.Message) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if m.Method == sip.MethodAck {
			c.got = append(c.got, m)
			if c.call != nil && m.ToTag() == c.call.LocalTag {
				groundNote(c.acks, m.CallID())
			}
			return
		}
		via, _ := m.TopVia()
		id := via.Branch() + "|" + m.Method
		r := c.answers[id]
		if r == nil {
			c.got = append(c.got, m)
			r = c.answer(m)
			c.answers[id] = r
		}
		_ = tr.Send(r, m.Recv.Src)
	})
	return c
}

func (c *lossCarrier) answer(m *sip.Message) *sip.Message {
	const nonce = "6f1c0a52"
	if m.Method == sip.MethodInvite && m.ToTag() == "" {
		h := sip.DigestHash("MD5")
		cred, err := sip.ParseAuth(m.Get(sip.HdrProxyAuthorization))
		if box, _ := sip.ParseURI(m.RequestURI); box.User == groundMailbox || c.open {
		} else if err != nil || cred.Get("nonce") != nonce || cred.Get("username") != groundTrunkUser ||
			cred.Get("response") != sip.DigestResponse(h, sip.DigestHA1(h, groundTrunkUser, "carrier.example", groundTrunkPass),
				m.Method, cred.Get("uri"), nonce, cred.Get("nc"), cred.Get("cnonce"), cred.Get("qop"), nil) {
			r := sip.NewResponse(m, 407, "Proxy Authentication Required", "challenge")
			r.Set(sip.HdrProxyAuthenticate, `Digest realm="carrier.example", nonce="`+nonce+`", algorithm=MD5, qop="auth"`)
			return r
		}
		r := c.accept(m, "sendrecv")
		for _, v := range m.GetAll(sip.HdrRecordRoute) {
			r.Add(sip.HdrRecordRoute, v)
		}
		c.call = &ua.Dialog{CallID: m.CallID(), LocalTag: "carrier", RemoteTag: m.FromTag(), Local: r.Get(sip.HdrTo), Remote: m.Get(sip.HdrFrom),
			RouteSet: m.Values(sip.HdrRecordRoute), Ended: make(chan struct{})}
		if a, err := sip.ParseAddr(m.First(sip.HdrContact)); err == nil {
			c.call.Target = a.URI.String()
		}
		c.seq, _, _ = m.CSeq()
		return r
	}
	if m.ToTag() == "" {
		r := sip.NewResponse(m, 200, "OK", "carrier")
		if v := m.Get(sip.HdrExpires); v != "" {
			r.Set(sip.HdrExpires, v)
		}
		return r
	}
	d := c.call
	if d == nil || m.CallID() != d.CallID || m.FromTag() != d.RemoteTag || m.ToTag() != d.LocalTag {
		return sip.NewResponse(m, 481, "Call/Transaction Does Not Exist", "carrier")
	}
	n, _, _ := m.CSeq()
	if n <= c.seq {
		return sip.NewResponse(m, 500, "Out of order", "")
	}
	switch c.seq = n; m.Method {
	case sip.MethodInvite:
		if bytes.Contains(m.Body, []byte("a=sendonly")) {
			return c.accept(m, "recvonly") // a hold
		}
		return c.accept(m, "sendrecv")
	case sip.MethodBye:
		groundNote(c.byes, m.CallID())
	}
	return sip.NewResponse(m, 200, "OK", "")
}

// accept answers an offer.
func (c *lossCarrier) accept(m *sip.Message, dir string) *sip.Message {
	r := sip.NewResponse(m, 200, "OK", "carrier")
	r.Add(sip.HdrContact, "<sip:carrier@"+c.tr.Local().String()+">")
	r.SetBody("application/sdp", []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %[1]s\r\ns=-\r\nc=IN IP4 %[1]s\r\nt=0 0\r\nm=audio %[2]d RTP/AVP 8\r\na=ptime:20\r\na=%[3]s\r\n",
		groundCarrier, portOf(c.sock), dir)))
	return r
}

// last is the last request of a method that the carrier got.
func (c *lossCarrier) last(method string) *sip.Message {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range slices.Backward(c.got) {
		if m.Method == method {
			return m
		}
	}
	return nil
}

// acknowledged reports whether the carrier has got an ACK for its answer to the
// last INVITE: with another number it is none, and a carrier repeats its answer
// until it gives the call up (RFC 3261 §13.3.1.4).
func (c *lossCarrier) acknowledged() bool {
	inv, ack := c.last(sip.MethodInvite), c.last(sip.MethodAck)
	n, _, _ := inv.CSeq()
	got, _, ok := ack.CSeq()
	return ok && got == n
}

// joined is what the carrier has got outside calls so far: where from, and for
// how long it was to register the trunk.
func (c *lossCarrier) joined() (out []joinedBy) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range c.got {
		if m.Method == sip.MethodRegister || m.Method == sip.MethodOptions && m.ToTag() == "" {
			out = append(out, joinedBy{m.Method, m.Recv.Src.Addr().String(), m.CallID(), m.Expires(), m.First(sip.HdrContact)})
		}
	}
	return out
}

type joinedBy struct {
	method, from, callID string
	expires              int
	contact              string
}

// bye goes along the route that the call came by.
func (c *lossCarrier) bye(ctx context.Context, _ string) (*sip.Message, error) {
	c.mu.Lock()
	d := c.call
	c.mu.Unlock()
	a, err := sip.ParseAddr(d.RouteSet[0])
	if err != nil {
		return nil, err
	}
	ip, _ := a.URI.IP()
	return c.tr.Do(ctx, lossBye(d), netip.AddrPortFrom(ip, uint16(a.URI.PortOrDefault())), nil)
}

// lossEnd is one end of a call, a phone or the carrier, with its audio.
type lossEnd struct {
	name string
	sock *net.UDPConn
	ssrc uint32
	to   netip.AddrPort // the relay port the network gave this end
	byes chan string    // the Call-ID of each BYE it got
}

func newLossEnd(t *testing.T, name, ip string, ssrc uint32) lossEnd {
	t.Helper()
	sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip)})
	lossCheck(t, err)
	t.Cleanup(func() { sock.Close() })
	return lossEnd{name: name, sock: sock, ssrc: ssrc, byes: make(chan string, 64)}
}

// told reports whether this end has heard that a call is over. If it has not,
// it gets a second to hear of it.
func (e *lossEnd) told() bool {
	select {
	case <-e.byes:
		return true
	case <-time.After(time.Second):
		return false
	}
}

// through takes from an SDP where this end sends its audio. It must be to the
// relay: on a path around it the audio would survive anything.
func (e *lossEnd) through(t *testing.T, sdp []byte, relay netip.Addr) {
	t.Helper()
	if e.to = sdpTarget(t, sdp); e.to.Addr() != relay {
		t.Fatalf("%s sends its audio to %v, not to the relay at %v", e.name, e.to, relay)
	}
}

const lossTalkMax = 3000 // packets each way: a minute

// lossTalk is the audio of a call. Each end sends a numbered packet every
// 20 ms and notes when each of the other's arrives.
type lossTalk struct {
	ends [2]*lossEnd
	// One writer publishes both attempts (including any errors) by
	// advancing sent. The receiver may report a packet before Write returns.
	sent   atomic.Int64
	tried  [2][lossTalkMax]int64 // indexed by sender
	failed [2][lossTalkMax]bool
	came   [2][lossTalkMax]atomic.Int64 // indexed by receiver
	start  time.Time
	cut    int64                     // monotonic stamp at markLoss, or the start in a control run
	wrong  [2]atomic.Pointer[string] // the first thing an end heard that it should not have
	lost   int                       // the first packet sent after the loss
	quit   chan struct{}
	done   sync.WaitGroup
}

func startLossTalk(a, b *lossEnd) *lossTalk {
	k := &lossTalk{ends: [2]*lossEnd{a, b}, quit: make(chan struct{}), start: time.Now(), cut: 1}
	for side, e := range k.ends {
		_ = e.sock.SetReadDeadline(time.Time{}) // an earlier talk's end
		k.done.Go(func() { k.hear(side) })
	}
	k.done.Go(func() {
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for i := range lossTalkMax {
			select {
			case <-k.quit:
				return
			case <-tick.C:
			}
			for side, e := range k.ends {
				wire := lossPacket(e.ssrc, i)
				k.tried[side][i] = k.stamp(time.Now())
				n, err := e.sock.WriteToUDPAddrPort(wire, e.to)
				k.failed[side][i] = err != nil || n != len(wire)
			}
			k.sent.Store(int64(i + 1))
		}
	})
	return k
}

func (k *lossTalk) hear(side int) {
	me, peer := k.ends[side], k.ends[1-side]
	first := binary.BigEndian.Uint16(lossPacket(0, 0)[2:4])
	buf := make([]byte, 2048)
	for {
		n, from, err := me.sock.ReadFromUDPAddrPort(buf)
		now := k.stamp(time.Now())
		if err != nil {
			return
		}
		i := lossTalkMax
		if n >= 4 {
			i = int(binary.BigEndian.Uint16(buf[2:4]) - first)
		}
		var wrong string
		switch {
		case from != me.to:
			wrong = fmt.Sprintf("audio from %v, not from %v", from, me.to)
		case i >= lossTalkMax || !bytes.Equal(buf[:n], lossPacket(peer.ssrc, i)):
			wrong = fmt.Sprintf("a packet of %d bytes that is none of the other end's", n)
		case !k.came[side][i].CompareAndSwap(0, now):
			wrong = fmt.Sprintf("packet %d twice", i)
		default:
			continue
		}
		k.wrong[side].CompareAndSwap(nil, &wrong)
	}
}

// heard counts the packets from number from on that an end has heard.
func (k *lossTalk) heard(side, from int) (n int) {
	for i := from; i < int(k.sent.Load()); i++ {
		if k.came[side][i].Load() != 0 {
			n++
		}
	}
	return n
}

// stamp keeps sends, receives and the cut on one monotonic clock. Zero
// is reserved for an absent packet. Age includes both the path and any
// wait in the receiving socket before the simulated phone reads it.
func (k *lossTalk) stamp(at time.Time) int64 { return 1 + int64(at.Sub(k.start)) }

const (
	lossFreshAge = 60 * time.Millisecond
	lossFreshRun = 5
)

// lossSpeech concerns one receiver from the cut (or a later requested
// sequence) onwards. A failed write is already missing in AUDIO, but is
// not a packet successfully sent and never received here.
type lossSpeech struct {
	fresh, late, missing, writeErrors, invalid int
	maxAge, maxSendGap, firstFresh             time.Duration
	run, lastFresh                             int
}

// speech samples a published prefix. During a trial, a missing packet may
// still be in flight. The final report is made after both receivers stop.
func (k *lossTalk) speech(side, from, total int, now int64) (s lossSpeech) {
	if side < 0 || side >= len(k.ends) || from < 0 || total < 0 || total > lossTalkMax || k.cut <= 0 || now < k.cut {
		s.invalid++
		return
	}
	sender := 1 - side
	var latest int64
	pending := false
	for i := from; i < total; i++ {
		tx, rx := k.tried[sender][i], k.came[side][i].Load()
		if tx <= 0 || tx > now || rx != 0 && rx < tx || i > 0 && tx < k.tried[sender][i-1] {
			s.invalid++
			s.run = 0
			continue
		}
		// The cut can fall between the two writes in a single tick.
		if tx < k.cut {
			continue
		}
		if i > 0 && k.tried[sender][i-1] > 0 {
			s.maxSendGap = max(s.maxSendGap, time.Duration(tx-k.tried[sender][i-1]))
		}
		if k.failed[sender][i] {
			s.writeErrors++
			if rx != 0 {
				s.invalid++
			}
			s.run = 0
			continue
		}
		if rx == 0 || rx > now {
			s.missing++
			// An outstanding tail must not make a steady path wait
			// forever for the sender to stop. A hole inside a run
			// still breaks it, as does an overdue trailing packet.
			pending = true
			if time.Duration(now-tx) > lossFreshAge {
				s.run = 0
			}
			continue
		}
		age := time.Duration(rx - tx)
		s.maxAge = max(s.maxAge, age)
		if age > lossFreshAge {
			s.late++
			s.run = 0
			continue
		}
		if pending {
			s.run = 0
			pending = false
		}
		if elapsed := time.Duration(rx - k.cut); s.fresh == 0 || elapsed < s.firstFresh {
			s.firstFresh = elapsed // earliest arrival, even after reordering
		}
		s.fresh++
		s.lastFresh = i
		s.run++
		latest = max(latest, rx)
	}
	if time.Duration(now-latest) > lossFreshAge {
		s.run = 0
	}
	return
}

func (s lossSpeech) ready(n int) bool {
	return n > 0 && s.invalid == 0 && s.fresh >= n && s.run >= min(n, lossFreshRun)
}

// freshGap is measured after the receivers stop. Count from the cut,
// including the final interval up to the stop request. Exclude the
// subsequent socket drain and anything sent before the cut. Receive
// order may differ from sequence order.
func (k *lossTalk) freshGap(side, total int, stopped int64) time.Duration {
	times := []int64{k.cut, stopped}
	for i := k.lost; i < total; i++ {
		tx, rx := k.tried[1-side][i], k.came[side][i].Load()
		if tx >= k.cut && !k.failed[1-side][i] && rx >= tx && rx <= stopped && time.Duration(rx-tx) <= lossFreshAge {
			times = append(times, rx)
		}
	}
	slices.Sort(times)
	var longest time.Duration
	for i := 1; i < len(times); i++ {
		longest = max(longest, time.Duration(times[i]-times[i-1]))
	}
	return longest
}

// both waits for n on-time packets each way and a short fresh run at
// both ends. A backlog arriving all at once cannot finish the trial.
func (k *lossTalk) both(from, n int, within time.Duration) bool {
	return k.bothAfter(from, n, from, within)
}

func (s lossSpeech) readyAfter(n, tailFrom int) bool {
	return s.ready(n) && s.lastFresh >= tailFrom+min(n, lossFreshRun)-1
}

func (k *lossTalk) bothAfter(from, n, tailFrom int, within time.Duration) bool {
	for until := time.Now().Add(within); time.Now().Before(until); time.Sleep(10 * time.Millisecond) {
		total := int(k.sent.Load())
		now := k.stamp(time.Now())
		if k.speech(0, from, total, now).readyAfter(n, tailFrom) && k.speech(1, from, total, now).readyAfter(n, tailFrom) {
			return true
		}
	}
	return false
}

// lose notes that what carries the audio is lost now, and returns the time.
// It waits for a random moment between two packets: a trial that always killed
// a node just after one would find that nothing is lost.
func (k *lossTalk) lose() time.Time {
	time.Sleep(rand.N(20 * time.Millisecond))
	return k.markLoss()
}

func (k *lossTalk) markLoss() time.Time {
	k.lost = int(k.sent.Load())
	at := time.Now()
	k.cut = k.stamp(at)
	return at
}

// The trial can also defer this to stop the sender and both receivers if
// an observation fails before end. Only the trial goroutine calls stop.
func (k *lossTalk) stop(linger time.Duration) {
	select {
	case <-k.quit:
		return
	default:
		close(k.quit)
	}
	for _, e := range k.ends {
		_ = e.sock.SetReadDeadline(time.Now().Add(linger))
	}
	k.done.Wait()
}

// end goes on until both ends have heard a second of audio sent after the
// loss, and stops them. It reports whether they did, and logs how the loss
// sounded to each: how many packets never arrived, and the longest time
// without one from the loss on, which has a budget.
func (k *lossTalk) end(t *testing.T, budget time.Duration) bool {
	t.Helper()
	// A graceful drain can serve the entire one-second sample before
	// the standby takes over. Require fresh speech after the action
	// completes, skipping a pair that may already be in flight.
	tailFrom := k.lost
	if k.cut > 1 {
		tailFrom = int(k.sent.Load()) + 1
	}
	back := k.bothAfter(k.lost, 50, tailFrom, budget+10*time.Second)
	stopped := k.stamp(time.Now())
	k.stop(150 * time.Millisecond)
	total := int(k.sent.Load())
	observed := k.stamp(time.Now())
	if !back {
		t.Errorf("did not recover 50 fresh packets each way with a final run of %d", lossFreshRun)
	}
	for side, e := range k.ends {
		heard := k.heard(side, 0)
		before := heard - k.heard(side, k.lost)
		at := []int64{stopped} // when packets arrived, until then
		for i := range total {
			if ns := k.came[side][i].Load(); ns != 0 {
				at = append(at, ns)
			}
		}
		slices.Sort(at)
		var silence time.Duration
		for i := max(before, 1); i < len(at); i++ {
			silence = max(silence, time.Duration(at[i]-at[i-1]))
		}
		t.Logf("AUDIO %s: %s heard %d/%d, missing=%d, longest interval=%v, missing before the loss=%d of %d", t.Name(), e.name,
			heard, total, total-heard, silence.Round(time.Millisecond), k.lost-before, k.lost)
		s := k.speech(side, k.lost, total, observed)
		gap := k.freshGap(side, total, stopped)
		first := "none"
		if s.fresh > 0 {
			first = s.firstFresh.String()
		}
		since := "start"
		if k.cut > 1 {
			since = "cut"
		}
		t.Logf("SPEECH %s: %s to %s, from %s, fresh=%d, late_over_60ms=%d, sent_not_received=%d, write_errors=%d, invalid=%d, max_age=%v, max_send_gap=%v, first_fresh=%s, fresh_gap=%v",
			t.Name(), k.ends[1-side].name, e.name, since, s.fresh, s.late, s.missing, s.writeErrors, s.invalid, s.maxAge, s.maxSendGap, first, gap)
		if gap > budget {
			t.Errorf("%s received no fresh speech for %v, budget %v", e.name, gap, budget)
		}
		if s.invalid != 0 {
			t.Errorf("%s had %d inconsistent packet timings", e.name, s.invalid)
		}
		if silence > budget {
			t.Errorf("%s heard nothing for %v, budget %v", e.name, silence, budget)
		}
		if k.lost-before > 2 { // those on their way at the loss
			t.Errorf("%s missed %d packets while nothing was lost", e.name, k.lost-before)
		}
		if w := k.wrong[side].Load(); w != nil {
			t.Errorf("%s heard %s", e.name, *w)
		}
	}
	return back
}

// hear reports whether two ends hear each other now.
func hear(t *testing.T, a, b *lossEnd) bool {
	t.Helper()
	k := startLossTalk(a, b)
	ok := k.both(0, 25, 5*time.Second)
	close(k.quit)
	for _, e := range k.ends {
		_ = e.sock.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	}
	k.done.Wait()
	for side, e := range k.ends {
		if w := k.wrong[side].Load(); w != nil {
			t.Errorf("%s heard %s", e.name, *w)
		}
	}
	return ok
}

// lossFinding is something a trial looks at: what it sees when nothing is
// lost, what it sees today after the loss, and the step of the plan for
// mobile calls (mobile-design.md) that is to change that. The step changes it
// here.
type lossFinding struct{ what, unharmed, today, step string }

type lossFindings []lossFinding

// with is the table with other values for one of its lines.
func (f lossFindings) with(what, unharmed, today string) lossFindings {
	out := slices.Clone(f)
	for i := range out {
		if out[i].what == what {
			out[i].unharmed, out[i].today = unharmed, today
		}
	}
	return out
}

// see holds what a trial saw to the table. What takes a moment to settle is
// given as a func() any, and looked at until it is as expected, for two
// seconds at most. The lines all have one form, so that repeated trials can
// be counted.
func (f lossFindings) see(t *testing.T, lost bool, what string, saw any) {
	t.Helper()
	i := slices.IndexFunc(f, func(x lossFinding) bool { return x.what == what })
	if i < 0 {
		t.Fatalf("%q is not in the table", what)
	}
	want, why := f[i].unharmed, "nothing was lost"
	if lost {
		want, why = f[i].today, cmp.Or(f[i].step, "it stays so")
	}
	got := fmt.Sprint(saw)
	if look, ok := saw.(func() any); ok {
		got = fmt.Sprint(look())
		for until := time.Now().Add(2 * time.Second); got != want && time.Now().Before(until); got = fmt.Sprint(look()) {
			time.Sleep(20 * time.Millisecond)
		}
	}
	t.Logf("SEEN %s: %s: %s", t.Name(), what, got)
	if got != want {
		t.Errorf("%s: %s, want %s (%s)", what, got, want, why)
	}
}

// groundLose loses the holder of a floating address while two ends talk: it
// is killed, stopped, cut off, drained, loses IPv6, or nothing happens to it
// (how is empty). It returns the
// node that has the address then, and what holds the rest of what the trial
// sees to the table. With no spare the node lost has no floating address.
func groundLose(t *testing.T, how string, holder, spare *lossNode, a, b *lossEnd, findings lossFindings) (now *lossNode, see func(what string, saw any)) {
	t.Helper()
	pairedCut := how == "cut off" && holder.Role != nil && holder.Role.Dual && holder.Role.Phones && spare != nil
	var down time.Time
	talk := startLossTalk(a, b)
	if pairedCut {
		defer talk.stop(0)
	}
	if !talk.both(0, 50, 10*time.Second) {
		t.Fatal("no audio before the loss")
	}
	at, budget := talk.lose(), 2*time.Second
	switch now = spare; how {
	case "killed":
		holder.kill(t)
	case "stopped":
		// Ordinary call draining leaves the phone addresses where they are.
		// Only the subsequent clean stop hands them to the standby.
		holder.tell(t, groundAsk{Drain: true})
		if st := holder.look(t); !st.Holds || !st.Holds6 || st.Phones != 2 {
			t.Fatalf("draining edge lost its phone addresses or registrations: %+v", st)
		}
		holder.stop()
		eventuallyApp(t, "the address at the next node", func() bool { return spare.look(t).Holds })
	case "IPv6 removed":
		now = holder
		holder.loseIPv6(t)
	case "cut off":
		if pairedCut {
			at, down = holder.cutPair(t, spare, talk)
		} else {
			holder.cutOff(t)
		}
		budget += lossDeadAfter() // only its silence tells
	case "drained":
		holder.tell(t, groundAsk{Drain: true})
		eventuallyApp(t, "the address at the next node", func() bool { return spare.look(t).Holds })
	default:
		now = holder
	}
	back := talk.end(t, budget)
	if pairedCut {
		spare.checkPairCut(t, at, down)
	}
	if now != holder && spare != nil {
		t.Logf("takeover: %s", spare.takeover(t, holder.Name, at))
	}
	see = func(what string, saw any) {
		t.Helper()
		findings.see(t, how != "", what, saw)
	}
	see("the audio goes on, on the same ports", back)
	return now, see
}

// lossParty is who can hang up: a phone or the carrier.
type lossParty interface {
	bye(ctx context.Context, callID string) (*sip.Message, error)
}

// groundHangUp has one party hang up, and says what its BYE got within ten
// seconds and whether the other end was told.
func groundHangUp(t *testing.T, ctx context.Context, callID string, from lossParty, far *lossEnd) (status string, told bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := from.bye(ctx, callID)
	if err != nil {
		t.Logf("BYE: %v", err)
	}
	return statusOf(res), far.told()
}
