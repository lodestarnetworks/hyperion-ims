package config

import (
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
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
	// Quorum: on, a node holds floating addresses only while it sees a
	// majority of the cluster (so a node cut off gives them up); auto (the
	// default) turns it on with three or more nodes.
	Quorum string `yaml:"quorum,omitempty" json:"quorum"`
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
