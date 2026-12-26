package app

import (
	"encoding/json"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/statefile"
)

// applyCore tells the SIP engine which addresses belong to the network's
// own signalling nodes (proxy.Engine.FromCore), whose markers and identity
// headers the functions believe.
func (a *App) applyCore(cfg *config.Config) {
	var ifaces []netip.Addr
	if anyUnspecified(cfg) {
		if addrs, err := net.InterfaceAddrs(); err == nil {
			for _, x := range addrs {
				if n, ok := x.(*net.IPNet); ok {
					if ip, ok := netip.AddrFromSlice(n.IP); ok {
						ifaces = append(ifaces, ip.Unmap())
					}
				}
			}
		}
	}
	coreMu.Lock()
	defer coreMu.Unlock()
	addrs, earlier := a.clusterSourcesLocked(cfg)
	if cfg.Cluster.Enabled && a.Cluster == nil {
		// Starting: the other nodes have not been heard from yet.
		if len(earlier) > 0 {
			a.Log.Info("SIP from the other cluster nodes counts as core from the start, from the addresses they had when last heard from",
				"nodes", earlier)
		} else {
			a.Log.Info("no other cluster node is known from an earlier run: SIP from each counts as core once it is heard from (sip_guard.trusted can list their SIP addresses from the start)")
		}
	}
	a.Engine.SetCore(corePrefixes(cfg, addrs, ifaces))
}

// corePrefixes lists the core addresses: this node's listener addresses
// (and, when a listener is bound to an unspecified address, every interface
// address), the other cluster nodes, and sip_guard.trusted, which names the
// edge and core nodes of a split installation. Unlike the flood guard's
// trusted set it leaves out trunks and advertised (public NAT) addresses:
// a carrier is not part of the core.
func corePrefixes(cfg *config.Config, cluster, ifaces []netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	add := func(s string) {
		if p, err := config.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	for _, s := range cfg.SIPGuard.Trusted {
		add(s)
	}
	for _, l := range cfg.Listeners {
		if ap, err := netip.ParseAddrPort(l.Address); err == nil && !ap.Addr().IsUnspecified() {
			add(ap.Addr().String())
		}
	}
	for _, ip := range ifaces {
		add(ip.String())
	}
	for _, ip := range cluster {
		add(ip.String())
	}
	for _, p := range cfg.Cluster.Peers {
		if host, _, err := net.SplitHostPort(p); err == nil {
			add(host)
		}
	}
	return out
}

// The other cluster nodes' addresses come from the cluster as each node is
// heard from: at a start, none is, and a node's SIP requests would not be
// the core's until its link was up (only its gossip address is known, from
// cluster.peers and members.json). So the addresses each node was last
// heard from with, its gossip address and those of its SIP listeners, are
// kept beside members.json, and stand for the node until it is heard from
// in this run. A node the cluster no longer lists is left out.

// coreSourcesFile holds, in the cluster directory, the addresses of the
// other nodes, by name.
const coreSourcesFile = "core-sources.json"

type coreSources struct {
	Nodes map[string][]string `json:"nodes"`
}

// coreMu serialises the core addresses' updates, and with them the file.
var coreMu sync.Mutex

// coreWatchEvery is how often the cluster's addresses are compared with
// the core set (watchCore).
const coreWatchEvery = 2 * time.Second

// knownClusterAddrs lists the other cluster nodes' addresses: those the
// cluster has, and those of the nodes not heard from in this run as they
// were when last heard from.
func (a *App) knownClusterAddrs(cfg *config.Config) []netip.Addr {
	coreMu.Lock()
	defer coreMu.Unlock()
	addrs, _ := a.clusterSourcesLocked(cfg)
	return addrs
}

// clusterSourcesLocked is knownClusterAddrs, which also keeps the file in
// step with the cluster; earlier lists the nodes it took from the file.
// The caller holds coreMu.
func (a *App) clusterSourcesLocked(cfg *config.Config) (addrs []netip.Addr, earlier map[string][]string) {
	addrs = a.clusterAddrs()
	if !cfg.Cluster.Enabled {
		return addrs, nil
	}
	path := filepath.Join(cfg.ClusterDir(), coreSourcesFile)
	saved := a.readCoreSources(path)
	now := saved
	if cl := a.Cluster; cl == nil {
		earlier = saved
	} else {
		now, earlier = map[string][]string{}, map[string][]string{}
		for _, m := range cl.Members() {
			if m.Name == cl.Name() {
				continue
			}
			if heard := !m.Started.IsZero() || len(m.SIP) > 0; heard {
				if list := memberAddrs(m); len(list) > 0 {
					now[m.Name] = list
				}
			} else if list, ok := saved[m.Name]; ok {
				now[m.Name], earlier[m.Name] = list, list
			}
		}
		if !maps.EqualFunc(now, saved, slices.Equal[[]string]) {
			b, _ := json.Marshal(coreSources{Nodes: now})
			if err := statefile.Replace(path, b); err != nil {
				a.Log.Warn("cluster nodes' addresses not saved: after a restart, SIP from a node counts as core only once it is heard from", "file", path, "err", err)
			} else {
				a.Log.Info("cluster nodes' SIP addresses counted as core", "nodes", now)
			}
		}
	}
	seen := map[netip.Addr]bool{}
	for _, ip := range addrs {
		seen[ip] = true
	}
	for _, list := range now {
		for _, s := range list {
			if ip, err := netip.ParseAddr(s); err == nil && !seen[ip] {
				seen[ip] = true
				addrs = append(addrs, ip)
			}
		}
	}
	return addrs, earlier
}

// memberAddrs lists a node's gossip address and the addresses of its SIP
// listeners ("udp:10.0.0.3:5060"), sorted and once each.
func memberAddrs(m cluster.Member) []string {
	var out []string
	add := func(hp string) {
		ap, err := netip.ParseAddrPort(hp)
		if err != nil || ap.Addr().IsUnspecified() {
			return
		}
		if s := ap.Addr().Unmap().String(); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	add(m.Addr)
	for _, list := range m.SIP {
		for _, s := range list {
			if _, hp, ok := strings.Cut(s, ":"); ok {
				add(hp)
			}
		}
	}
	slices.Sort(out)
	return out
}

// readCoreSources reads the file of the other nodes' addresses: only
// addresses, never prefixes. A missing file holds none.
func (a *App) readCoreSources(path string) map[string][]string {
	b, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			a.Log.Warn("cluster nodes' addresses not read", "file", path, "err", err)
		}
		return map[string][]string{}
	}
	var cs coreSources
	if err := json.Unmarshal(b, &cs); err != nil {
		a.Log.Warn("cluster nodes' addresses unreadable; they are learnt again", "file", path, "err", err)
		return map[string][]string{}
	}
	out := map[string][]string{}
	for name, list := range cs.Nodes {
		var ok []string
		for _, s := range list {
			if ip, err := netip.ParseAddr(s); err == nil && !ip.IsUnspecified() {
				ok = append(ok, ip.Unmap().String())
			}
		}
		if len(ok) > 0 {
			out[name] = ok
		}
	}
	return out
}

// watchCore keeps the core addresses in step with the cluster: once as it
// starts, and then whenever the nodes' addresses change, including when a
// node comes back with other SIP listeners and no change of state that
// onMember would see.
func (a *App) watchCore(cl *cluster.Cluster) {
	a.applyGuard(a.Env.Cfg())
	safe.Go(a.Log, "core addresses", func() {
		sorted := func() []netip.Addr {
			list := a.clusterAddrs()
			slices.SortFunc(list, netip.Addr.Compare)
			return list
		}
		last := sorted()
		t := time.NewTicker(coreWatchEvery)
		defer t.Stop()
		for {
			select {
			case <-cl.Done():
				return
			case <-t.C:
			}
			if cur := sorted(); !slices.Equal(cur, last) {
				last = cur
				a.applyGuard(a.Env.Cfg())
			}
		}
	})
}
