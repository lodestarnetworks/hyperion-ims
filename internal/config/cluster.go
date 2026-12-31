package config

import (
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Cluster joins this node to other Hyperion IMS nodes, at this site and
// others, so they act as one IMS (docs/CLUSTER.md): registrations, SIP
// accounts, subscriber services, voicemail and bans are shared, every
// core can serve every subscriber, and pools let one S-CSCF (or I-CSCF)
// name reach the nearest live node.
type Cluster struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	// Listen is the address for links from other nodes (TLS), such as
	// "10.0.1.2:7946"; Advertise is how they reach it when different.
	Listen    string `yaml:"listen" json:"listen"`
	Advertise string `yaml:"advertise,omitempty" json:"advertise"`
	// Peers are other nodes' cluster addresses to start from; the rest are
	// learnt.
	Peers []string `yaml:"peers,omitempty" json:"peers"`
	// SIPListeners restricts the SIP sockets advertised to other cluster
	// members. Without a list all function listeners are advertised.
	SIPListeners []string `yaml:"sip_listeners,omitempty" json:"sip_listeners,omitempty"`
	// Dir holds the node's certificates and replicated state
	// (default <data.dir>/cluster).
	Dir string `yaml:"dir,omitempty" json:"dir"`
	// Pools are host names that resolve to every live node running a
	// function, this node and its site first. Give every core's
	// scscf.name the S-CSCF pool name (and the HSS sees one S-CSCF).
	Pools ClusterPools `yaml:"pools" json:"pools"`
	// Share lists configuration sections kept the same on every node:
	// a change made on one node is applied on the others.
	Share []string `yaml:"share" json:"share"`
	// Heartbeat and DeadAfter set how quickly a silent node is taken out
	// of the pools.
	Heartbeat Duration `yaml:"heartbeat" json:"heartbeat"`
	DeadAfter Duration `yaml:"dead_after" json:"dead_after"`
	// FailoverTimeout is how long a request to a pool waits for a first
	// answer before trying the next node.
	FailoverTimeout Duration `yaml:"failover_timeout" json:"failover_timeout"`
	// Tombstones is how long deletions are remembered (a node away for
	// longer must be resynchronised).
	Tombstones Duration `yaml:"tombstones" json:"tombstones"`
	// Floating addresses move to a standby node when the node holding
	// them fails: configure the same addresses on each node of the group,
	// with a priority each. Put SIP listeners and the media relay on them,
	// and the calls' media carries on at the standby.
	Floating []FloatingAddress `yaml:"floating,omitempty" json:"floating"`
	// FloatingPermit pins one address or mobile pair to an explicit local
	// process grant. The external controller must exclude the former owner.
	FloatingPermit string `yaml:"floating_permit,omitempty" json:"floating_permit,omitempty"`
	// RecoverAccountDialogs permits release of verified, locally anchored
	// UDP account calls on the new holder of the same floating address.
	RecoverAccountDialogs bool `yaml:"recover_account_dialogs,omitempty" json:"recover_account_dialogs,omitempty"`
	// RecoverCarrierHangups permits a BYE on a confirmed call from a SIP
	// account to a carrier after the shared floating address changes hands.
	RecoverCarrierHangups bool `yaml:"recover_carrier_hangups,omitempty" json:"recover_carrier_hangups,omitempty"`
	// RecoverCharging lets the core that takes a charged call over go on with
	// its credit session (Ro) and its accounting (Rf). Set it on every core
	// or on none, once all of them run a version that has it.
	RecoverCharging bool `yaml:"recover_charging,omitempty" json:"recover_charging,omitempty"`
	// RecoverMobileCalls hands the phones of a P-CSCF and their calls to the
	// node that takes its floating address or IPv4/IPv6 pair over. Set it
	// on every node that lists the address or pair, or on none.
	RecoverMobileCalls bool `yaml:"recover_mobile_calls,omitempty" json:"recover_mobile_calls,omitempty"`
	// MobileRestartPeer enables coordinated restart for a pair of mobile
	// edges. Each names the other by node.name. Leave empty to disable it.
	MobileRestartPeer string `yaml:"mobile_restart_peer,omitempty" json:"mobile_restart_peer,omitempty"`
	// MobileHandoverWait bounds how long a planned stop waits for another
	// edge to catch up. Leave it unset for the original eight seconds.
	// Raise the service stop timeout first (docs/CLUSTER.md).
	MobileHandoverWait Duration `yaml:"mobile_handover_wait,omitempty" json:"mobile_handover_wait,omitzero"`
	// ShadowReplicas models one primary and up to three replicas at
	// distinct sites. Zero disables the comparison. No state moves.
	ShadowReplicas int `yaml:"shadow_replicas,omitempty" json:"shadow_replicas,omitempty"`
	// Quorum: on, a node holds floating addresses only while it sees a
	// majority of the cluster (so a node cut off gives them up); auto (the
	// default) turns it on with three or more nodes.
	Quorum string `yaml:"quorum,omitempty" json:"quorum"`
}

const (
	defaultHandoverWait = 8 * time.Second
	maxHandoverWait     = 2 * time.Minute
)

// HandoverWait keeps the implicit default out of saved files so older
// nodes can still read them when this option has never been set.
func (cl *Cluster) HandoverWait() time.Duration {
	if cl.MobileHandoverWait.Duration == 0 {
		return defaultHandoverWait
	}
	return cl.MobileHandoverWait.Duration
}

// FloatingAddress is a floating address as one node takes it.
type FloatingAddress struct {
	Address   string `yaml:"address" json:"address"`     // with its prefix length, as on the interface: 203.0.113.10/24
	Interface string `yaml:"interface" json:"interface"` // where it goes: eth0
	Priority  int    `yaml:"priority" json:"priority"`   // 1-255 (default 100): the higher is preferred
	Preempt   bool   `yaml:"preempt,omitempty" json:"preempt"`
}

// ClusterPools names the pools.
type ClusterPools struct {
	SCSCF    string `yaml:"scscf,omitempty" json:"scscf"`
	ICSCF    string `yaml:"icscf,omitempty" json:"icscf"`
	TAS      string `yaml:"tas,omitempty" json:"tas"`
	Accounts string `yaml:"accounts,omitempty" json:"accounts"`
}

// ByHost maps each pool host name to its function.
func (p ClusterPools) ByHost() map[string]string {
	m := map[string]string{}
	for fn, h := range map[string]string{"scscf": p.SCSCF, "icscf": p.ICSCF, "tas": p.TAS, "accounts": p.Accounts} {
		if h != "" {
			m[lowerHost(h)] = fn
		}
	}
	return m
}

func lowerHost(h string) string {
	b := []byte(h)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// Shareable lists the sections a cluster may keep the same everywhere.
var Shareable = []string{"routing", "emergency", "sip_guard", "tas", "ims", "timers", "trace", "security.api_keys"}

// ClusterDir is where the cluster's files live.
func (c *Config) ClusterDir() string {
	if c.Cluster.Dir != "" {
		return c.Cluster.Dir
	}
	return filepath.Join(c.Data.Dir, "cluster")
}

func (c *Config) applyClusterDefaults() {
	cl := &c.Cluster
	if cl.Heartbeat.Duration == 0 {
		cl.Heartbeat = D(time.Second)
	}
	if cl.DeadAfter.Duration == 0 {
		cl.DeadAfter = D(5 * cl.Heartbeat.Duration)
	}
	if cl.FailoverTimeout.Duration == 0 {
		cl.FailoverTimeout = D(4 * time.Second)
	}
	if cl.Tombstones.Duration == 0 {
		cl.Tombstones = D(7 * 24 * time.Hour)
	}
	if cl.Share == nil {
		cl.Share = []string{"routing", "emergency", "sip_guard"}
	}
	if cl.Quorum == "" {
		cl.Quorum = "auto"
	}
	for i := range cl.Floating {
		if cl.Floating[i].Priority == 0 {
			cl.Floating[i].Priority = 100
		}
	}
}

var nodeNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func (c *Config) validateCluster(add func(string, ...any)) {
	cl := c.Cluster
	if wait := cl.HandoverWait(); wait < defaultHandoverWait || wait > maxHandoverWait {
		add("cluster.mobile_handover_wait must be zero (default) or between %s and %s", defaultHandoverWait, maxHandoverWait)
	}
	if cl.ShadowReplicas < 0 || cl.ShadowReplicas > 3 {
		add("cluster.shadow_replicas must be 0 (disabled) or 1-3")
	}
	if cl.RecoverAccountDialogs || cl.RecoverCarrierHangups {
		local := cl.Enabled && cl.Quorum != "off" && c.SCSCF.Enabled && c.Accounts.Enabled
		account, carrier := false, false
		for _, p := range cl.FloatingPrefixes() {
			ip := p.Addr()
			if !ip.IsGlobalUnicast() || !c.udpListenerAt(c.Accounts.Listeners, ip) {
				continue
			}
			account = true
			if cl.RecoverCarrierHangups && c.udpListenerAt(c.SCSCF.Listeners, ip) && c.carrierRelayAt(ip) {
				carrier = true
				break
			}
		}
		if cl.RecoverAccountDialogs {
			if !local || c.Accounts.Media != "builtin" {
				add("cluster.recover_account_dialogs requires cluster quorum, local S-CSCF and enabled accounts with built-in media")
			}
			if !account {
				add("cluster.recover_account_dialogs needs a UDP account listener bound to a floating address")
			}
		}
		if cl.RecoverCarrierHangups {
			if !local || c.SCSCF.Media != "builtin" || c.Accounts.Media != "none" && c.Accounts.Media != "builtin" {
				add("cluster.recover_carrier_hangups requires cluster quorum, a local S-CSCF with built-in media and enabled accounts with media none or builtin")
			}
			if !carrier {
				add("cluster.recover_carrier_hangups needs UDP account and S-CSCF listeners and the built-in relay on the same floating address")
			}
		}
	}
	if cl.RecoverCharging && (!cl.Enabled || cl.Quorum == "off" || !c.SCSCF.Enabled) {
		add("cluster.recover_charging requires cluster quorum and a local S-CSCF")
	}
	if cl.RecoverMobileCalls {
		if _, _, why := c.EdgeAddresses(); why != "" {
			add("cluster.recover_mobile_calls: %s", why)
		}
	}
	if dir := cl.FloatingPermit; dir != "" {
		if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" || strings.ContainsRune(dir, 0) {
			add("cluster.floating_permit requires a clean absolute path to a dedicated local directory")
		}
		_, mate, why := c.EdgeAddresses()
		pair := cl.RecoverMobileCalls && why == "" && mate.IsValid() && len(cl.Floating) == 2
		if !cl.Enabled || cl.Quorum == "off" || len(cl.Floating) != 1 && !pair {
			add("cluster.floating_permit requires cluster quorum and one floating address or one mobile address pair")
		}
		if cl.MobileRestartPeer != "" {
			add("cluster.floating_permit cannot be combined with cluster.mobile_restart_peer")
		}
	}
	if peer := cl.MobileRestartPeer; peer != "" {
		if !cl.RecoverMobileCalls {
			add("cluster.mobile_restart_peer requires cluster.recover_mobile_calls")
		}
		if !nodeNameRe.MatchString(peer) {
			add("cluster.mobile_restart_peer %q: use the other edge's node.name (lower-case letters, digits and '-')", peer)
		} else if peer == c.Node.Name {
			add("cluster.mobile_restart_peer must differ from this node's name")
		}
	}
	if !cl.Enabled {
		return
	}
	if !nodeNameRe.MatchString(c.Node.Name) {
		add("node.name %q: a cluster node's name uses lower-case letters, digits and '-'", c.Node.Name)
	}
	if c.Node.Site == "" {
		add("node.site is required in a cluster (nodes prefer others at their own site)")
	}
	host, _, err := net.SplitHostPort(cl.Listen)
	if err != nil {
		add("cluster.listen %q: want host:port", cl.Listen)
	} else if (host == "" || host == "0.0.0.0" || host == "::") && cl.Advertise == "" {
		add("cluster.advertise is required when cluster.listen is on every address")
	}
	if cl.Advertise != "" {
		if _, _, err := net.SplitHostPort(cl.Advertise); err != nil {
			add("cluster.advertise %q: want host:port", cl.Advertise)
		}
	}
	for _, p := range cl.Peers {
		if _, _, err := net.SplitHostPort(p); err != nil {
			add("cluster.peers: %q is not host:port", p)
		}
	}
	for _, name := range cl.SIPListeners {
		if _, ok := c.ListenerByName(name); !ok {
			add("cluster.sip_listeners: unknown listener %q", name)
		}
	}
	for _, s := range cl.Share {
		if !slices.Contains(Shareable, s) {
			add("cluster.share: %q cannot be shared (choose from %v)", s, Shareable)
		}
	}
	if cl.Heartbeat.Duration < 0 {
		add("cluster.heartbeat cannot be negative")
	}
	if cl.DeadAfter.Duration < 2*cl.Heartbeat.Duration {
		add("cluster.dead_after must be at least two heartbeats")
	}
	if cl.FailoverTimeout.Duration < 500*time.Millisecond {
		add("cluster.failover_timeout below 500ms would fail over from nodes that are only slow")
	}
	if !slices.Contains([]string{"auto", "on", "off"}, cl.Quorum) {
		add("cluster.quorum must be auto, on or off")
	}
	seen := map[netip.Addr]bool{}
	for _, f := range cl.Floating {
		p, err := netip.ParsePrefix(f.Address)
		switch {
		case err != nil:
			add("cluster.floating: %q is not an address with its prefix length (203.0.113.10/24)", f.Address)
		case seen[p.Addr()]:
			add("cluster.floating: %s is listed twice", p.Addr())
		case f.Interface == "":
			add("cluster.floating %s: give the interface it goes on", f.Address)
		case f.Priority < 1 || f.Priority > 255:
			add("cluster.floating %s: priority must be 1-255", f.Address)
		}
		if err == nil {
			seen[p.Addr()] = true
		}
	}
}

// PermitRestartRequired keeps an external grant bound to the same process,
// node and address set for its whole lifetime.
func (c *Config) PermitRestartRequired(next *Config) bool {
	a, b := c.Cluster, next.Cluster
	return a.FloatingPermit != b.FloatingPermit || a.FloatingPermit != "" &&
		(c.Node.Name != next.Node.Name || c.Node.Site != next.Node.Site || c.Data.Dir != next.Data.Dir || c.ClusterDir() != next.ClusterDir() ||
			a.Heartbeat != b.Heartbeat || a.DeadAfter != b.DeadAfter || a.Enabled != b.Enabled ||
			a.Quorum != b.Quorum || !slices.Equal(a.Floating, b.Floating))
}

// AccountRecoveryRestartRequired reports a change to the release hooks and
// cluster subscriptions installed when the member starts.
func (cl Cluster) AccountRecoveryRestartRequired(next Cluster) bool {
	return cl.RecoverAccountDialogs != next.RecoverAccountDialogs || cl.RecoverCarrierHangups != next.RecoverCarrierHangups
}

func (c *Config) udpListenerAt(names []string, ip netip.Addr) bool {
	for _, name := range names {
		l, ok := c.ListenerByName(name)
		if !ok || l.Proto != "udp" && l.Proto != "UDP" {
			continue
		}
		if ap, err := netip.ParseAddrPort(l.Address); err == nil && ap.Port() != 0 && ap.Addr() == ip {
			return true
		}
	}
	return false
}

// Both sides of the carrier relay and any separate account relay have
// to move with the signalling address. Missing names use the default bind.
func (c *Config) carrierRelayAt(ip netip.Addr) bool {
	b := c.Media.Builtin
	on := func(name string) bool {
		address := b.Address
		for _, f := range b.Interfaces {
			if f.Name == name {
				address = f.Address
				break
			}
		}
		addr, err := netip.ParseAddr(address)
		return err == nil && addr == ip
	}
	return on("core") && on("external") && (c.Accounts.Media != "builtin" || on(c.Accounts.MediaInterface))
}

// EdgeAddress returns the primary address of the P-CSCF. Use EdgeAddresses
// for operations that move or check the addresses themselves.
func (c *Config) EdgeAddress() (at netip.Addr, why string) {
	at, _, why = c.EdgeAddresses()
	return at, why
}

// EdgeAddresses identifies one mobile handover group from the listeners.
// A single address is always primary. For a pair IPv4 is primary and IPv6
// its companion, independent of the order of listeners and floating entries.
// The IPsec ports and the relay must follow the same election.
func (c *Config) EdgeAddresses() (primary, companion netip.Addr, why string) {
	cl := c.Cluster
	if !cl.Enabled || cl.Quorum == "off" || !c.PCSCF.Enabled {
		return primary, companion, "it requires cluster quorum and a local P-CSCF"
	}
	floating := make(map[netip.Addr]FloatingAddress)
	for _, f := range cl.Floating {
		if p, err := netip.ParsePrefix(f.Address); err == nil {
			floating[p.Addr()] = f
		}
	}
	var v4, v6 netip.Addr
	for _, name := range c.PCSCF.Listeners {
		l, _ := c.ListenerByName(name)
		ap, err := netip.ParseAddrPort(l.Address)
		if err != nil {
			return primary, companion, "P-CSCF listener " + name + " has no address"
		}
		ip := ap.Addr().Unmap()
		at := &v4
		if ip.Is6() {
			at = &v6
		}
		if at.IsValid() && ip != *at {
			return primary, companion, fmt.Sprintf("P-CSCF listener %s is on %s and the rest of the P-CSCF on %s: use one floating address per family", name, ip, *at)
		}
		if _, ok := floating[ip]; !ok || ip.IsUnspecified() {
			return primary, companion, fmt.Sprintf("P-CSCF listener %s is on %s, which is not a floating address of this node (cluster.floating): it would stay behind", name, ip)
		}
		*at = ip
	}
	if v4.IsValid() && v6.IsValid() {
		a, b := floating[v4], floating[v6]
		if a.Priority != b.Priority || a.Preempt != b.Preempt {
			return primary, companion, "the IPv4 and IPv6 addresses need the same priority and preempt setting in cluster.floating"
		}
	} else if !v4.IsValid() && !v6.IsValid() {
		return primary, companion, "the P-CSCF has no listener"
	}
	if why = c.edgeServices(v4, v6); why != "" {
		return primary, companion, why
	}
	if !v4.IsValid() {
		return v6, companion, ""
	}
	return v4, v6, ""
}

// edgeServices checks the addresses used by the protected listeners and
// relay. Neither of them can add another address to the handover.
func (c *Config) edgeServices(v4, v6 netip.Addr) string {
	dual := v4.IsValid() && v6.IsValid()
	if c.PCSCF.IPsec.Enabled {
		var has4, has6 bool
		ipsec := c.PCSCF.IPsec
		for _, side := range ipsec.Sides() {
			if side.Address == "" && len(ipsec.Addresses) == 0 {
				continue // the first listener's address
			}
			ip, err := netip.ParseAddr(side.Address)
			if err != nil {
				return "give the IPsec address as an IP address"
			}
			switch ip.Unmap() {
			case v4:
				has4 = true
			case v6:
				has6 = true
			default:
				return fmt.Sprintf("the IPsec address is on %s instead of a P-CSCF floating address (pcscf.ipsec.addresses)", side.Address)
			}
		}
		if dual && (!has4 || !has6) {
			return "list both P-CSCF floating addresses in pcscf.ipsec.addresses, each with its own SPI range"
		}
	}
	switch c.PCSCF.Media {
	case "builtin":
		relay := map[string]string{"access": c.Media.Builtin.Address, "core": c.Media.Builtin.Address}
		for _, f := range c.Media.Builtin.Interfaces {
			relay[f.Name] = f.Address
		}
		sides := []string{"access", "core"}
		if dual {
			sides = append(sides, "access6")
		} else if access6, ok := relay["access6"]; ok && v6.IsValid() {
			relay["access"] = access6
		}
		for _, side := range sides {
			ip, err := netip.ParseAddr(relay[side])
			if err != nil {
				return "the " + side + " side of the media relay has no address"
			}
			ip = ip.Unmap()
			if ip != v4 && ip != v6 {
				return fmt.Sprintf("the %s side of the media relay is on %s instead of a P-CSCF floating address", side, ip)
			}
			if dual && (side == "access" && ip != v4 || side == "access6" && ip != v6) {
				return "the access side of the media relay must use the IPv4 floating address and access6 the IPv6 floating address"
			}
		}
	case "rtpengine":
		return "the audio must go through the built-in relay (pcscf.media: builtin): what a call has at rtpengine is not handed over"
	}
	if c.PCSCF.Rx.N5Recovery {
		return "it cannot be used together with pcscf.rx.n5_recovery: a node that comes back would release the bearers of calls that another one has taken over"
	}
	return ""
}

// EdgeMoves reports changes to mobile recovery, its floating addresses or
// its coordinated restart peer. These are settled when a node starts.
func (c *Config) EdgeMoves(to *Config) bool {
	if c.Cluster.RecoverMobileCalls != to.Cluster.RecoverMobileCalls || c.Cluster.MobileRestartPeer != to.Cluster.MobileRestartPeer {
		return true
	}
	from, oldCompanion, _ := c.EdgeAddresses()
	at, companion, _ := to.EdgeAddresses()
	return c.Cluster.RecoverMobileCalls && (from != at || oldCompanion != companion)
}

// FloatingPrefixes are the floating addresses, parsed.
func (cl Cluster) FloatingPrefixes() []netip.Prefix {
	var out []netip.Prefix
	for _, f := range cl.Floating {
		if p, err := netip.ParsePrefix(f.Address); err == nil {
			out = append(out, p)
		}
	}
	return out
}
