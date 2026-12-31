package app

// Joining the cluster: what this node publishes about itself, how pool
// names resolve, and the replication of each kind of state.
//
//	reg   S-CSCF registrations (every core can serve every subscriber)
//	acct  SIP accounts made by hand or through the API (database-synced
//	      accounts are read by every node from the database)
//	bind  where each desk phone is registered (calls go to that node)
//	svc   subscribers' service settings
//	vmm   voicemail message details; vma their recordings; vmg greetings
//	ban   addresses the flood guard banned
//	cfg   shared configuration sections (see the api package)
//	smsq  texts waiting for handsets, sealed with a key from the cluster's
//	      secret; smsd what became of them; smsw handsets to try again
//	mem/phones/ADDRESS, mem/calls/ADDRESS  the phones of an edge and their
//	      calls, sealed, for the nodes that stand by for its address
//	      (edgephones.go); never on disk

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/rf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/scscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/smsc"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// Replicated namespaces.
const (
	NSCarrierHangup = "acctrunk" // sealed release state for an outbound account call
	NSAccountDialog = "accdlg"   // sealed release state for a pair of verified SIP account legs
	NSReg           = "reg"
	NSAcct          = "acct"
	NSBind          = "bind"
	NSSvc           = "svc"
	NSVMM           = "vmm"
	NSVMA           = "vma"
	NSVMG           = "vmg"
	NSBan           = "ban"
	NSCfg           = "cfg"
	NSBusy          = "busy" // subscribers' calls in progress, by node
	NSCC            = "cc"   // call completion requests
	NSFax           = "fax"  // fax records (box|id)
	NSFaxD          = "faxd" // fax documents (box|id)
	NSDlg           = "dlg"  // answered S-CSCF call legs, so another core can carry them on
	NSSMS           = "smsq" // messages waiting for handsets, sealed (id)
	NSSMSD          = "smsd" // what became of them, for a day (id; no text, no numbers)
	NSSMSW          = "smsw" // handsets that can take messages again (number)
)

// smsAdoptAfter is how long an SMS server must have been gone before
// another one takes over the messages it held: longer than a restart.
var smsAdoptAfter = 20 * time.Second

// startCluster joins the cluster when cluster.enabled.
func (a *App) startCluster(cfg *config.Config) error {
	if !cfg.Cluster.Enabled {
		return nil
	}
	cl, err := cluster.New(cluster.Options{Dir: cfg.ClusterDir(), Node: cfg.Node.Name, Site: cfg.Node.Site,
		Listen: cfg.Cluster.Listen, Advertise: cfg.Cluster.Advertise, Peers: cfg.Cluster.Peers,
		Heartbeat: cfg.Cluster.Heartbeat.Duration, DeadAfter: cfg.Cluster.DeadAfter.Duration,
		ShadowReplicas: cfg.Cluster.ShadowReplicas,
		Tombstones:     cfg.Cluster.Tombstones.Duration, Version: Version, Log: a.Log})
	if err != nil {
		return err
	}
	a.Cluster = cl
	if sec := cl.Secret(); len(sec) > 0 {
		a.Env.SetSecret(sec)
		a.Engine.Hider.Store(proxy.NewHider(sec))
	} else {
		a.Log.Warn("the cluster has no shared secret: calls to desk phones at other nodes will be refused")
	}
	roles, sipAddrs := a.clusterRoles(cfg)
	wants := clusterWants(roles)
	if a.float != nil && len(a.float.addrs) > 0 {
		wants = append(wants, NSMedia)
		if cfg.Cluster.RecoverAccountDialogs && a.A != nil {
			wants = append(wants, NSAccountDialog)
		}
		if cfg.Cluster.RecoverCarrierHangups && a.A != nil {
			wants = append(wants, NSCarrierHangup)
		}
	}
	if a.edge != nil {
		wants = append(wants, a.edge.phones.ns, a.edge.calls.ns)
		a.edge.start(cl)
		cl.SetSPIs(edgeSPIs(cfg))
	}
	cl.SetLocal(roles, sipAddrs, wants, cfg.HTTP.Listen)
	// This build's P-CSCF vouches for its handsets' transfers; a TAS lets
	// a subscriber registered only through an older node's, which does
	// not, transfer without the proof (tas.TAS.SetOlderPCSCF).
	cl.SetTransferProof(true)
	if a.T != nil {
		a.T.SetOlderPCSCF(func(path string) bool { return olderPCSCF(cl.Members(), path) })
	}
	cl.SetStats(a.clusterStats)
	// Read the adoption interval once. Callbacks and the ticker can outlive
	// the caller of Close and must never consult a later startup's settings.
	adoptAfter := smsAdoptAfter
	cl.OnMember = func(m cluster.Member, prev string) { a.onMember(m, prev, adoptAfter) }
	cl.OnCertificate = func(exp time.Time) {
		a.Env.Emit("cluster.certificate", "cluster", cl.Name(), "Cluster certificate renewed, valid until "+exp.Format("2 Jan 2006"), nil)
	}
	a.Engine.FailoverTimeout.Store(int64(cfg.Cluster.FailoverTimeout.Duration))
	// A node that falls silent is missed after dead_after, and its addresses go
	// to the next one then.
	a.Engine.KeepAcks(cfg.Cluster.DeadAfter.Duration + 2*ackMargin)
	a.Res.SetPools(a.resolvePool)
	a.replicateRegistrations(cl)
	if err := a.replicateAccounts(cl); err != nil {
		return fmt.Errorf("restore fixed accounts: %w", err)
	}
	a.replicateTAS(cl)
	a.replicateBans(cl)
	a.replicateDialogs(cl, cfg)
	if cfg.Cluster.RecoverAccountDialogs || cfg.Cluster.RecoverCarrierHangups {
		if err := a.replicateAccountReleases(cl, cfg.Cluster); err != nil {
			return err
		}
	}
	a.replicateSMS(cl, adoptAfter)
	if a.float != nil && a.float.permit != nil {
		if err := a.float.permit.open(); err != nil {
			return fmt.Errorf("opening cluster.floating_permit: %w", err)
		}
	}
	a.startFailover(cl, cfg)
	a.shareExits(cl)
	a.watchGone(cl)
	if err := cl.Start(); err != nil {
		if a.float != nil && a.float.permit != nil {
			a.stopFailover()
		}
		return err
	}
	a.watchCore(cl)
	a.Env.Emit("cluster.start", "cluster", cl.Name(), fmt.Sprintf("Joined cluster %s as %s (site %s)", cl.ClusterName(), cl.Name(), cl.Site()), nil)
	return nil
}

// clusterRoles lists the functions this node runs and their SIP addresses
// ("udp:10.0.0.1:6060").
func (a *App) clusterRoles(cfg *config.Config) ([]string, map[string][]string) {
	addrs := map[string][]string{}
	a.mu.Lock()
	names := make([]string, 0, len(a.listeners))
	for n := range a.listeners {
		if len(cfg.Cluster.SIPListeners) > 0 && !slices.Contains(cfg.Cluster.SIPListeners, n) {
			continue
		}
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		ol := a.listeners[n]
		if ol.fn == "" || ol.l == nil {
			continue
		}
		hp := sip.HostPort(ol.l.Host(), ol.l.Port())
		addrs[ol.fn] = append(addrs[ol.fn], strings.ToLower(ol.l.Cfg.Proto)+":"+hp)
	}
	a.mu.Unlock()
	var roles []string
	for fn, on := range map[string]bool{"pcscf": cfg.PCSCF.Enabled, "icscf": cfg.ICSCF.Enabled, "scscf": cfg.SCSCF.Enabled,
		"tas": cfg.TAS.Enabled, "accounts": cfg.Accounts.Enabled, "sms": cfg.SMS.Enabled} {
		if on {
			roles = append(roles, fn)
		}
	}
	sort.Strings(roles)
	return roles, addrs
}

// olderPCSCF reports whether path, the first Path entry of a handset's
// registration, which the P-CSCF the handset registered through wrote
// (its core listener's URI), is a P-CSCF of another node of the cluster
// that gives no proof of its handsets' transfers, as nodes built before
// the proof do (cluster.Member.TransferProof): by the transport, address
// and port the node advertises for its P-CSCF (clusterRoles), as heard
// from the node itself. This node's P-CSCF, one of a node that gives the
// proof or has left, and one no node advertises are not; neither is one
// that two nodes advertise, unless neither gives the proof.
func olderPCSCF(members []cluster.Member, path string) bool {
	a, err := sip.ParseAddr(path)
	if err != nil || a.URI.Scheme != "sip" || a.URI.Host == "" {
		return false
	}
	proto := a.URI.Transport()
	if proto == "" {
		proto = "udp"
	}
	want := proto + ":" + sip.HostPort(a.URI.HostAddr(), a.URI.PortOrDefault())
	older := false
	for _, m := range members {
		if !slices.ContainsFunc(m.SIP["pcscf"], func(s string) bool { return strings.EqualFold(s, want) }) {
			continue
		}
		if m.Self || m.TransferProof || m.State == "left" {
			return false
		}
		older = true
	}
	return older
}

func clusterWants(roles []string) []string {
	w := []string{NSBan, NSCfg}
	if slices.Contains(roles, "scscf") {
		w = append(w, NSReg, NSDlg)
	}
	if slices.Contains(roles, "accounts") {
		w = append(w, NSAcct, NSBind)
	}
	if slices.Contains(roles, "tas") {
		w = append(w, NSSvc, NSVMM, NSVMA, NSVMG, NSBusy, NSCC, NSFax, NSFaxD)
	}
	if slices.Contains(roles, "sms") {
		w = append(w, NSSMS, NSSMSD, NSSMSW)
	}
	return w
}

func (a *App) clusterStats() map[string]int64 {
	st := map[string]int64{"uptime_s": int64(time.Since(a.Started).Seconds())}
	if a.S != nil {
		regs, contacts, _ := a.S.Reg.Counts()
		st["registrations"], st["contacts"] = int64(regs), int64(contacts)
	}
	st["calls"] = int64(a.Calls.LiveCount())
	if a.A != nil {
		_, phones := a.A.Counts()
		st["phones"] = int64(phones)
	}
	if a.P != nil {
		ues, _ := a.P.Count()
		st["ues"] = int64(ues)
	}
	if a.edge != nil {
		st["standby_phones"] = int64(a.P.StandbyPhones())
	}
	return st
}

func (a *App) onMember(m cluster.Member, prev string, adoptAfter time.Duration) {
	msg := ""
	switch m.State {
	case "alive":
		msg = fmt.Sprintf("Node %s (%s) is up", m.Name, m.Site)
	case "dead":
		msg = fmt.Sprintf("Node %s (%s) stopped answering", m.Name, m.Site)
	case "left":
		msg = fmt.Sprintf("Node %s (%s) left", m.Name, m.Site)
	default:
		return
	}
	a.Env.Emit("cluster.member", "cluster", m.Name, msg, map[string]any{"site": m.Site, "state": m.State, "was": prev})
	if a.T != nil && m.State != "alive" {
		// Its calls ended with it; its call completion requests move on.
		a.T.BusyDropNode(m.Name)
	}
	if a.SMS != nil && m.State != "alive" {
		// The messages it held for handsets are delivered from elsewhere
		// if it stays away.
		time.AfterFunc(adoptAfter, a.adoptSMS)
	}
	// Cluster nodes are never banned by the flood guard.
	a.applyGuard(a.Env.Cfg())
}

// clusterAddrs lists the IP addresses of the other nodes.
func (a *App) clusterAddrs() []netip.Addr {
	cl := a.Cluster
	if cl == nil {
		return nil
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	add := func(hp string) {
		if ap, err := netip.ParseAddrPort(hp); err == nil && !seen[ap.Addr()] {
			seen[ap.Addr()] = true
			out = append(out, ap.Addr())
		}
	}
	for _, m := range cl.Members() {
		add(m.Addr)
		for _, list := range m.SIP {
			for _, s := range list {
				if _, hp, ok := strings.Cut(s, ":"); ok {
					add(hp)
				}
			}
		}
	}
	return out
}

// resolvePool turns a pool name into the live nodes' addresses, best
// first.
func (a *App) resolvePool(host string, port int, proto, key string) ([]transport.Target, bool) {
	cl := a.Cluster
	if cl == nil {
		return nil, false
	}
	fn, ok := a.Env.Cfg().Cluster.Pools.ByHost()[host]
	if !ok {
		return nil, false
	}
	var exact, other []transport.Target
	for _, s := range cl.SIPPool(fn, key) {
		p, hp, ok := strings.Cut(s, ":")
		if !ok {
			continue
		}
		ap, err := netip.ParseAddrPort(hp)
		if err != nil {
			continue
		}
		t := transport.Target{Proto: strings.ToUpper(p), Addr: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}
		if strings.EqualFold(p, proto) {
			exact = append(exact, t)
		} else {
			other = append(other, t)
		}
	}
	if len(exact) > 0 {
		return exact, true
	}
	return other, len(other) > 0
}

// memberURI is a SIP URI for a function on a node.
func memberURI(m cluster.Member, fn string) string {
	list := m.SIP[fn]
	if len(list) == 0 {
		return ""
	}
	best := list[0]
	for _, s := range list {
		if strings.HasPrefix(s, "udp:") {
			best = s
			break
		}
	}
	p, hp, _ := strings.Cut(best, ":")
	u := "sip:" + hp
	if p != "udp" {
		u += ";transport=" + p
	}
	return u
}

// ---------------------------------------------------------------- registrations

func (a *App) replicateRegistrations(cl *cluster.Cluster) {
	if a.S == nil {
		return
	}
	reg := a.S.Reg
	now := time.Now()
	// What the cluster knows wins over this node's snapshot; records only
	// the snapshot has are published.
	for _, it := range cl.Items(NSReg) {
		if it.Del {
			reg.RemoveRemote(it.Key)
			continue
		}
		if it.Expired(now) {
			continue
		}
		var r registrar.Record
		if json.Unmarshal(it.Data, &r) == nil {
			reg.ApplyRemote(&r)
		}
	}
	publish := func(k string) {
		cl.Update(NSReg, k, func() (any, time.Time, bool) {
			r, ok := reg.Export(k)
			if !ok {
				return nil, time.Time{}, false
			}
			var exp time.Time
			if e := r.Expiry(); !e.IsZero() {
				exp = e.Add(2 * time.Minute) // still known when it expires (for its owner)
			}
			return r, exp, true
		})
	}
	for _, r := range reg.All() {
		if _, ok := cl.Get(NSReg, registrar.Key(r)); !ok {
			publish(registrar.Key(r))
		}
	}
	_ = reg.TakeChanges()
	cl.Handle(NSReg, func(it cluster.Item) {
		if it.Del {
			reg.RemoveRemote(it.Key)
			return
		}
		var r registrar.Record
		if err := json.Unmarshal(it.Data, &r); err == nil {
			reg.ApplyRemote(&r)
		}
	})
	// A change may already have been taken by the background publisher
	// when shutdown starts. Wait for that batch, then export the last keys.
	var publishMu sync.Mutex
	flush := func() {
		publishMu.Lock()
		defer publishMu.Unlock()
		for _, k := range reg.TakeChanges() {
			publish(k)
		}
	}
	a.flushRegistrations = flush
	go func() {
		for {
			select {
			case <-cl.Done():
				return
			case <-reg.Changed():
				flush()
			}
		}
	}()
	// The node that last wrote a record acts when it expires (NOTIFY,
	// SAR); if that node is down, one other node does.
	a.S.ActsFor = func(rec *registrar.Record) bool {
		k := registrar.Key(rec)
		origin := ""
		if it, ok := cl.Get(NSReg, k); ok {
			origin = it.Node
		}
		return cl.IsOwner("scscf", k, origin)
	}
}

// ---------------------------------------------------------------- SMS

type smsWake struct {
	SMMA bool `json:"smma,omitempty"`
}

type smsReport struct {
	Number string `json:"number"`
	RP     []byte `json:"rp"`
}

// replicateSMS holds the SMS server's queue together with the cluster's
// other SMS servers (smsc.Share): sealed copies of waiting messages, the
// take-over of a stopped node's messages, wake-ups and delivery reports
// across nodes.
func (a *App) replicateSMS(cl *cluster.Cluster, adoptAfter time.Duration) {
	if a.SMS == nil {
		return
	}
	secret := cl.Secret()
	if len(secret) == 0 {
		a.Log.Warn("the cluster has no shared secret: the SMS queue stays on this node only")
		return
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("hyperion-ims sms queue v1"))
	err := a.SMS.ShareQueue(smsc.Share{
		Self: cl.Name(),
		Put: func(id string, sealed []byte, expires time.Time) {
			_, _ = cl.Put(NSSMS, id, sealed, expires.Add(time.Hour))
		},
		Delete: func(id string) { cl.Delete(NSSMS, id) },
		State: func(id string) (string, bool, bool) {
			it, ok := cl.Get(NSSMS, id)
			return it.Node, it.Del, ok
		},
		Done: func(s smsc.Summary) { _, _ = cl.Put(NSSMSD, s.ID, s, s.Updated.Add(24*time.Hour)) },
		Wake: func(number string, smma bool) {
			_, _ = cl.Put(NSSMSW, number, smsWake{SMMA: smma}, time.Now().Add(time.Minute))
		},
		Report: func(number string, rp []byte) bool {
			for _, m := range cl.Pool("sms", number) {
				if m.Name == cl.Name() {
					continue
				}
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				var took bool
				err := cl.Call(ctx, m.Name, "sms.report", smsReport{Number: number, RP: rp}, &took)
				cancel()
				if err == nil && took {
					return true
				}
			}
			return false
		},
	}, mac.Sum(nil))
	if err != nil {
		a.Log.Error("the SMS queue cannot be shared", "err", err)
		return
	}
	cl.HandleRPC("sms.report", func(ctx context.Context, from string, body json.RawMessage) (any, error) {
		var r smsReport
		if err := json.Unmarshal(body, &r); err != nil {
			return false, err
		}
		return a.SMS.Reported(r.Number, r.RP), nil
	})
	cl.Handle(NSSMS, func(it cluster.Item) {
		// Another node finished the message, or holds it now: a copy
		// this node kept from before it stopped is dropped.
		if it.Del || cl.Alive(it.Node) {
			a.SMS.Release(it.Key)
		}
	})
	cl.Handle(NSSMSD, func(it cluster.Item) {
		var s smsc.Summary
		if !it.Del && json.Unmarshal(it.Data, &s) == nil && s.ID != "" {
			a.SMS.Finished(s)
		}
	})
	cl.Handle(NSSMSW, func(it cluster.Item) {
		var w smsWake
		if !it.Del && json.Unmarshal(it.Data, &w) == nil {
			a.SMS.Woken(it.Key, w.SMMA)
		}
	})
	// Messages of nodes that were already gone when this one started, and
	// any a take-over missed.
	go func() {
		tick := time.NewTicker(adoptAfter)
		defer tick.Stop()
		for {
			select {
			case <-cl.Done():
				return
			case <-tick.C:
				a.adoptSMS()
			}
		}
	}()
}

// adoptSMS takes over the waiting messages of SMS servers that stopped:
// each goes to one live node, the same one whoever works it out.
func (a *App) adoptSMS() {
	cl := a.Cluster
	if cl == nil || a.SMS == nil {
		return
	}
	now := time.Now()
	for _, it := range cl.Items(NSSMS) {
		if it.Del || it.Expired(now) || it.Node == cl.Name() || cl.Alive(it.Node) || !cl.IsOwner("sms", it.Key, it.Node) {
			continue
		}
		var sealed []byte
		if json.Unmarshal(it.Data, &sealed) != nil {
			continue
		}
		if err := a.SMS.Adopt(sealed); err != nil {
			a.Log.Warn("a waiting SMS of a stopped node could not be taken over", "err", err)
		}
	}
}

// ---------------------------------------------------------------- SIP accounts

// accountItems splits replicated account items into the accounts to store
// and the names to remove; invalid counts those that are not accounts.
func accountItems(items []cluster.Item) (upserts []accounts.User, deleted []string, invalid int) {
	for _, it := range items {
		if it.Del {
			deleted = append(deleted, it.Key)
			continue
		}
		var u accounts.User
		if json.Unmarshal(it.Data, &u) != nil || u.Username != it.Key {
			invalid++
			continue
		}
		upserts = append(upserts, u)
	}
	return upserts, deleted, invalid
}

func (a *App) replicateAccounts(cl *cluster.Cluster) error {
	if a.A == nil {
		return nil
	}
	users := a.A.Users
	// Do not rewrite the full account directory once for every replicated
	// item on restart. Synced identities stay authoritative on this node.
	upserts, deleted, invalid := accountItems(cl.Items(NSAcct))
	skipped, err := users.ApplyReplicated(upserts, deleted)
	if err != nil {
		return err
	}
	if skipped+invalid > 0 {
		a.Log.Warn("invalid or conflicting replicated account records", "count", skipped+invalid)
	}
	pubUser := func(name string) {
		if u, ok := users.Get(name); ok && u.Source == accounts.SourceSync {
			return
		}
		cl.Update(NSAcct, name, func() (any, time.Time, bool) {
			u, ok := users.Get(name)
			if !ok || u.Source == accounts.SourceSync {
				return nil, time.Time{}, false
			}
			return u, time.Time{}, true
		})
	}
	for _, u := range users.List() {
		if u.Source == accounts.SourceSync {
			continue
		}
		if _, ok := cl.Get(NSAcct, u.Username); !ok {
			pubUser(u.Username)
		}
	}
	users.OnChange = pubUser
	// A batch of accounts from another node is applied in one rewrite of
	// the account directory, not one rewrite (and sync) per account.
	cl.HandleBatch(NSAcct, func(items []cluster.Item) {
		upserts, deleted, invalid := accountItems(items)
		skipped, err := users.ApplyReplicated(upserts, deleted)
		if err != nil {
			a.Log.Warn("replicated accounts not stored", "count", len(items), "err", err)
		}
		if skipped+invalid > 0 {
			a.Log.Warn("invalid or conflicting replicated account records", "count", skipped+invalid)
		}
	})
	// Where phones are registered.
	self := cl.Name()
	bindKey := func(node, user string) string { return node + "|" + user }
	applyBind := func(it cluster.Item) {
		node, user, ok := strings.Cut(it.Key, "|")
		// A binding can arrive via another member during anti-entropy.
		// The original writer, not the forwarding node, owns this key.
		if !ok || node == "" || node == self || node != it.Node || user == "" {
			return
		}
		if it.Del {
			a.A.SetRemote(node, user, nil)
			return
		}
		var bs []accounts.Binding
		if json.Unmarshal(it.Data, &bs) != nil {
			return
		}
		for i := range bs {
			if bs[i].User != user {
				return
			}
		}
		a.A.SetRemote(node, user, bs)
	}
	now := time.Now()
	for _, it := range cl.Items(NSBind) {
		if !it.Expired(now) {
			applyBind(it)
		}
	}
	pubBind := func(user string) {
		cl.Update(NSBind, bindKey(self, user), func() (any, time.Time, bool) {
			bs := a.A.Bindings(user)
			if len(bs) == 0 {
				return nil, time.Time{}, false
			}
			var exp time.Time
			for _, b := range bs {
				if b.Expires.After(exp) {
					exp = b.Expires
				}
			}
			return bs, exp, true
		})
	}
	seen := map[string]bool{}
	// A restarted registrar owns its former cluster entries, including phones
	// whose stream connection no longer exists. Withdraw those locally.
	for _, it := range cl.Items(NSBind) {
		node, user, ok := strings.Cut(it.Key, "|")
		if ok && node == self && !it.Del && !it.Expired(now) {
			seen[user] = true
			pubBind(user)
		}
	}
	for _, b := range a.A.Bindings("") {
		if !seen[b.User] {
			seen[b.User] = true
			pubBind(b.User)
		}
	}
	a.A.OnBindings = pubBind
	cl.Handle(NSBind, applyBind)
	a.A.PeerURI = func(node string) string {
		if m, ok := cl.Member(node); ok && node != self && m.State == "alive" {
			return memberURI(m, "accounts")
		}
		return ""
	}
	// Route to a remote registrar only when there is no eligible local
	// phone. The selected registrar will fork to other eligible peers.
	route := func(number string) string {
		u, ok := users.ByNumber(number)
		if !ok || !u.Enabled {
			return ""
		}
		local, peers := a.A.CallTargets(u.Username)
		if len(local) == 0 && len(peers) != 0 {
			return peers[0]
		}
		return ""
	}
	a.Env.AccountRoute.Store(&route)
	return nil
}

// ---------------------------------------------------------------- application server

func vmKey(box, id string) string { return box + "|" + id }

func (a *App) replicateTAS(cl *cluster.Cluster) {
	if a.T == nil {
		return
	}
	st, boxes := a.T.Store, a.T.Boxes
	applySvc := func(it cluster.Item) {
		if it.Del {
			_ = st.DeleteReplicated(it.Key)
			return
		}
		var v tas.Services
		if json.Unmarshal(it.Data, &v) == nil {
			_ = st.SetReplicated(it.Key, v)
		}
	}
	applyVMA := func(it cluster.Item) {
		box, id, ok := strings.Cut(it.Key, "|")
		if !ok {
			return
		}
		if it.Del {
			_ = boxes.PutRawFile(box, id, nil)
			return
		}
		var b []byte
		if json.Unmarshal(it.Data, &b) == nil {
			_ = boxes.PutRawFile(box, id, b)
		}
	}
	applyVMM := func(it cluster.Item) {
		box, id, ok := strings.Cut(it.Key, "|")
		if !ok {
			return
		}
		if it.Del {
			_ = boxes.DeleteReplicated(box, id)
			return
		}
		var m tas.Message
		if json.Unmarshal(it.Data, &m) == nil {
			_ = boxes.PutReplicated(box, m)
		}
	}
	applyVMG := func(it cluster.Item) {
		if it.Del {
			_ = boxes.PutRawFile(it.Key, "", nil)
			return
		}
		var b []byte
		if json.Unmarshal(it.Data, &b) == nil {
			_ = boxes.PutRawFile(it.Key, "", b)
		}
	}
	// Recordings before the messages that refer to them.
	for _, ns := range []string{NSSvc, NSVMA, NSVMM, NSVMG} {
		for _, it := range cl.Items(ns) {
			switch ns {
			case NSSvc:
				applySvc(it)
			case NSVMA:
				applyVMA(it)
			case NSVMM:
				applyVMM(it)
			case NSVMG:
				applyVMG(it)
			}
		}
	}
	pubSvc := func(key string) {
		cl.Update(NSSvc, key, func() (any, time.Time, bool) {
			v, ok := st.Export(key)
			return v, time.Time{}, ok
		})
	}
	pubMsg := func(box, id string) {
		k := vmKey(box, id)
		if _, ok := cl.Get(NSVMA, k); !ok {
			if b, err := boxes.RawFile(box, id); err == nil {
				_, _ = cl.Put(NSVMA, k, b, time.Time{})
			}
		}
		cl.Update(NSVMM, k, func() (any, time.Time, bool) {
			m, ok := boxes.Message(box, id)
			return m, time.Time{}, ok
		})
	}
	pubGreeting := func(box string) {
		cl.Update(NSVMG, box, func() (any, time.Time, bool) {
			b, err := boxes.RawFile(box, "")
			return b, time.Time{}, err == nil
		})
	}
	for _, k := range st.Keys() {
		if _, ok := cl.Get(NSSvc, k); !ok {
			pubSvc(k)
		}
	}
	for box := range boxes.Boxes() {
		for _, m := range boxes.List(box) {
			if _, ok := cl.Get(NSVMM, vmKey(box, m.ID)); !ok {
				pubMsg(box, m.ID)
			}
		}
		if _, ok := cl.Get(NSVMG, box); !ok {
			if _, err := boxes.RawFile(box, ""); err == nil {
				pubGreeting(box)
			}
		}
	}
	st.OnLocal = pubSvc
	boxes.OnLocal = func(kind, box, id string) {
		switch kind {
		case "message":
			pubMsg(box, id)
		case "deleted":
			cl.Delete(NSVMM, vmKey(box, id))
			cl.Delete(NSVMA, vmKey(box, id))
		case "greeting":
			pubGreeting(box)
		}
	}
	cl.Handle(NSSvc, applySvc)
	cl.Handle(NSVMA, applyVMA)
	cl.Handle(NSVMM, applyVMM)
	cl.Handle(NSVMG, applyVMG)

	// Subscribers' calls in progress (busy, call waiting and call
	// completion see calls through every node) and call completion
	// requests (acted on by one node).
	self := cl.Name()
	t := a.T
	applyBusy := func(it cluster.Item) {
		if it.Node == self {
			return
		}
		var key string
		_ = json.Unmarshal(it.Data, &key)
		t.BusyRemote(it.Key, key, it.Node, !it.Del && cl.Alive(it.Node) && (it.Exp == 0 || time.Now().UnixNano() < it.Exp))
	}
	applyCC := func(it cluster.Item) {
		if it.Del {
			t.ApplyCC(it.Key, nil)
			return
		}
		var r tas.CCRequest
		if json.Unmarshal(it.Data, &r) == nil {
			t.ApplyCC(it.Key, &r)
		}
	}
	for _, it := range cl.Items(NSBusy) {
		applyBusy(it)
	}
	for _, it := range cl.Items(NSCC) {
		applyCC(it)
	}
	for id, key := range t.ShareBusy(func(id, key string, started bool) {
		if started {
			_, _ = cl.Put(NSBusy, id, key, time.Now().Add(6*time.Hour))
		} else {
			cl.Delete(NSBusy, id)
		}
	}) {
		_, _ = cl.Put(NSBusy, id, key, time.Now().Add(6*time.Hour))
	}
	for _, r := range t.CCRequests("") {
		if _, ok := cl.Get(NSCC, r.ID); !ok {
			_, _ = cl.Put(NSCC, r.ID, r, time.Time{})
		}
	}
	t.OnCC = func(id string, r *tas.CCRequest) {
		if r == nil {
			cl.Delete(NSCC, id)
			return
		}
		_, _ = cl.Put(NSCC, id, r, time.Time{})
	}
	t.CCOwner = func(id, node string) bool { return cl.IsOwner("tas", id, node) }
	cl.Handle(NSBusy, applyBusy)
	cl.Handle(NSCC, applyCC)

	// Fax boxes: documents before the records that refer to them.
	faxes := t.Faxes
	applyFaxDoc := func(it cluster.Item) {
		box, id, ok := strings.Cut(it.Key, "|")
		if !ok {
			return
		}
		if it.Del {
			_ = faxes.PutRawTIFF(box, id, nil)
			return
		}
		var b []byte
		if json.Unmarshal(it.Data, &b) == nil {
			_ = faxes.PutRawTIFF(box, id, b)
		}
	}
	applyFax := func(it cluster.Item) {
		box, id, ok := strings.Cut(it.Key, "|")
		if !ok {
			return
		}
		if it.Del {
			_ = faxes.DeleteReplicated(box, id)
			return
		}
		var r tas.FaxRecord
		if json.Unmarshal(it.Data, &r) == nil {
			_ = faxes.PutReplicated(box, r)
		}
	}
	for _, it := range cl.Items(NSFaxD) {
		applyFaxDoc(it)
	}
	for _, it := range cl.Items(NSFax) {
		applyFax(it)
	}
	pubFax := func(box, id string) {
		k := vmKey(box, id)
		if _, ok := cl.Get(NSFaxD, k); !ok {
			if b, err := faxes.RawTIFF(box, id); err == nil {
				_, _ = cl.Put(NSFaxD, k, b, time.Time{})
			}
		}
		cl.Update(NSFax, k, func() (any, time.Time, bool) {
			r, ok := faxes.Get(box, id)
			return r, time.Time{}, ok
		})
	}
	for _, box := range faxes.Boxes() {
		for _, r := range faxes.List(box) {
			if _, ok := cl.Get(NSFax, vmKey(box, r.ID)); !ok {
				pubFax(box, r.ID)
			}
		}
	}
	faxes.OnLocal = func(kind, box, id string) {
		switch kind {
		case "fax":
			pubFax(box, id)
		case "deleted":
			cl.Delete(NSFax, vmKey(box, id))
			cl.Delete(NSFaxD, vmKey(box, id))
		}
	}
	t.FaxOwner = func(id, node string) bool { return cl.IsOwner("tas", id, node) }
	cl.Handle(NSFaxD, applyFaxDoc)
	cl.Handle(NSFax, applyFax)
}

// ---------------------------------------------------------------- bans

type clusterBan struct {
	Until  time.Time `json:"until"`
	Reason string    `json:"reason"`
}

func (a *App) replicateBans(cl *cluster.Cluster) {
	apply := func(it cluster.Item) {
		ip, err := netip.ParseAddr(it.Key)
		g := a.Engine.Guard.Load()
		if err != nil || g == nil {
			return
		}
		if it.Del {
			g.Unban(ip)
			return
		}
		var b clusterBan
		if json.Unmarshal(it.Data, &b) == nil {
			g.BanUntil(ip, b.Until, b.Reason+" at "+it.Node)
		}
	}
	now := time.Now()
	for _, it := range cl.Items(NSBan) {
		if !it.Expired(now) {
			apply(it)
		}
	}
	cl.Handle(NSBan, apply)
}

// clusterBanned publishes a ban made here.
func (a *App) clusterBanned(ip netip.Addr, until time.Time, reason string) {
	if cl := a.Cluster; cl != nil {
		go func() { _, _ = cl.Put(NSBan, ip.String(), clusterBan{Until: until, Reason: reason}, until) }()
	}
}

// ClusterUnbanned publishes a ban lifted here.
func (a *App) ClusterUnbanned(ip netip.Addr) {
	if g := a.Engine.Guard.Load(); g != nil {
		ip = g.Sender(ip).Addr() // the name clusterBanned published it under
	}
	if cl := a.Cluster; cl != nil {
		cl.Delete(NSBan, ip.String())
	}
}

// ---------------------------------------------------------------- calls in progress

// dialogRecord is an answered S-CSCF call leg as the cluster keeps it.
type dialogRecord struct {
	Call  calls.Call      `json:"call"`
	Trunk *scscf.TrunkLeg `json:"trunk,omitempty"`
	// Dialog is what the leg's owner needs to end the call. Nodes of earlier
	// versions neither write nor read it.
	Dialog *proxy.DialogState `json:"dialog,omitempty"`
	// Answers are the tags of its answers when several phones have given one.
	Answers []string `json:"answers,omitempty"`
	// Credit and Accounting are its charging sessions, for a node that takes
	// the leg over (cluster.recover_charging).
	Credit     *scscf.CreditState `json:"credit,omitempty"`
	Accounting *rf.Session        `json:"accounting,omitempty"`
	// Started is when the process that owns the leg started: one that has
	// started again since does not have it any more (servingdialog.go).
	Started time.Time `json:"started,omitzero"`
	// Ending is how the leg ended at a node that carried it along, for its
	// owner to record.
	Ending *legEnding `json:"ending,omitempty"`
}

// replicateDialogs keeps calls going when a core fails: the S-CSCF (and
// TAS) record-route with their pool's name towards the network's own
// elements, so a call's later requests reach any live core, and each
// answered call leg is shared, so the core that receives them can carry
// the call on (trunk header translation) and close its record.
func (a *App) replicateDialogs(cl *cluster.Cluster, cfg *config.Config) {
	pool := func(name, poolHost string) string {
		if poolHost == "" {
			return ""
		}
		u, err := sip.ParseURI(name)
		if err != nil {
			return ""
		}
		return sip.HostPort(poolHost, u.PortOrDefault())
	}
	if a.S != nil && a.S.Node != nil {
		a.S.Node.SetPoolRR(pool(cfg.SCSCF.Name, cfg.Cluster.Pools.SCSCF))
	}
	if a.T != nil && a.T.Node != nil {
		a.T.Node.SetPoolRR(pool(cfg.TAS.Name, cfg.Cluster.Pools.TAS))
	}
	if a.S == nil {
		return
	}
	me, _ := cl.Member(cl.Name())
	started := me.Started
	if u, err := sip.ParseURI(cfg.SCSCF.Name); err == nil {
		a.S.OwnURI = ownURI(me, "scscf", u.PortOrDefault(), func(ip netip.Addr) bool { return a.float != nil && a.float.candidate(ip) })
	}
	prevAnswer := a.Calls.OnAnswer
	a.Calls.OnAnswer = func(c calls.Call) {
		if prevAnswer != nil {
			prevAnswer(c)
		}
		if c.Function != "scscf" {
			return
		}
		if c.Trunk != "" && a.float != nil && !c.Emergency {
			// The answer goes on to the caller when the other nodes are being
			// told. If this one fails then, the next holder of the trunk's
			// address has to know the call as the carrier does, and where the
			// carrier wants the audio.
			a.publishServingLeg(cl, c, started)
			a.mediaChanged(c.Key, false)
			cl.Flush(NSDlg, tellWait)
			return
		}
		a.legs.later(func() { a.publishServingLeg(cl, c, started) })
	}
	prevEnd := a.Calls.OnEnd
	a.Calls.OnEnd = func(c calls.Call) {
		if prevEnd != nil {
			prevEnd(c)
		}
		if c.Function == "scscf" {
			// Before anything else: a node that stopped just now would leave a
			// leg behind at whoever has it as well.
			a.legs.recorded(c)
		}
	}
	a.S.StoppedTAS = func(u *sip.URI) bool { return stoppedFunction(cl.Members(), "tas", u) }
	a.shareServingLegs(cl, started)
}

// stoppedFunction reports whether a URI is where a function of a member that
// has stopped listened, as that member advertised it, and where none of a
// member that goes on does.
func stoppedFunction(members []cluster.Member, fn string, u *sip.URI) bool {
	if u.Scheme != "sip" || u.Host == "" {
		return false
	}
	proto := u.Transport()
	if proto == "" {
		proto = "udp"
	}
	at := proto + ":" + sip.HostPort(u.HostAddr(), u.PortOrDefault())
	stopped := false
	for _, m := range members {
		if slices.ContainsFunc(m.SIP[fn], func(s string) bool { return strings.EqualFold(s, at) }) {
			if m.Self || standing(m) {
				return false
			}
			stopped = true
		}
	}
	return stopped
}

// End and answer callbacks may run out of order. Identify the original
// live leg even after a replacement has reused its key.
func sameServingLeg(a, b calls.Call) bool {
	return calls.SameServingLeg(&a, &b)
}

// publishServingLeg shares a leg this node owns as it is now, unless the leg
// has ended or its key is another's since.
func (a *App) publishServingLeg(cl *cluster.Cluster, c calls.Call, started time.Time) {
	cl.Publish(NSDlg, c.Key, func() (any, time.Time, bool) {
		leg, ok := scscf.Share(a.Calls, c.Key, a.sharesCharging())
		if !ok || leg.Call.State != "answered" || leg.Call.Guest != "" || !sameServingLeg(leg.Call, c) {
			return nil, time.Time{}, false
		}
		rec := dialogRecord{Call: leg.Call, Trunk: leg.Trunk, Dialog: leg.Dialog, Answers: leg.Answers, Credit: leg.Credit, Started: started}
		if a.Rf != nil && a.sharesCharging() {
			rec.Accounting = a.Rf.SessionFor(c)
		}
		return rec, time.Now().Add(legRecordLife), true
	})
}

func withdrawServingLeg(cl *cluster.Cluster, c calls.Call) {
	cl.DeleteMatching(NSDlg, c.Key, func(it cluster.Item) bool {
		var rec dialogRecord
		return json.Unmarshal(it.Data, &rec) == nil && sameServingLeg(rec.Call, c)
	})
}
