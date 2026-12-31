// Package app assembles Hyperion IMS from its configuration and applies
// configuration changes to the running process: listeners are reconciled,
// Diameter identities and peers are rebuilt when they change, and everything
// else takes effect on the next request.
package app

import (
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"lodestarnetworks.co.uk/hyperion-ims/internal/turn"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/icscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/pcscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/rf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/scscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sh"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/smsc"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/trace"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// Version is set at build time.
var Version = "1.0.0-dev"

// App is a running Hyperion IMS.
type App struct {
	Log    *slog.Logger
	Env    *core.Env
	TM     *transport.Manager
	TL     *txn.Layer
	Res    *proxy.Resolver
	Engine *proxy.Engine
	Trace  *trace.Buffer
	Events *events.Bus
	Calls  *calls.Table
	IPsec  *ipsec.Manager

	maintenance maintenanceState

	certMu sync.Mutex
	certs  map[string]*heldCert // listeners' TLS certificates, by files

	P *pcscf.PCSCF
	I *icscf.ICSCF
	S *scscf.SCSCF
	T *tas.TAS
	A *accounts.Accounts
	// SMS is the SMS application server (nil when off).
	SMS *smsc.SMSC

	ovOnce sync.Once // overload control's metrics
	// Cluster is this node's membership of a cluster (nil when alone).
	Cluster            *cluster.Cluster
	flushRegistrations func()
	// Rf reports answered calls to a CDF (offline charging).
	Rf *rf.Accounting

	Versions *Versions
	Started  time.Time

	mu        sync.Mutex
	listeners map[string]*openListener // by config name
	dia       map[string]*diaNode      // by function
	relayCfg  string                   // what the relay and
	engineCfg string                   // the rtpengine client were made with
	relay     atomic.Pointer[media.Relay]
	float     *floating    // floating addresses (failover.go)
	edge      *edgePhones  // the phones that go with one of them (edgephones.go)
	legs      *servingLegs // whose the answered legs of a cluster are (servingdialog.go)
	unlinked  []func()     // OnUnlinked
	turnCfg   string
	TURN      atomic.Pointer[turn.Server]

	carrierReleases *accountReleases
	// mediaEvery is how often the media watchdog looks for dead calls.
	mediaEvery time.Duration
	closeOnce  sync.Once
	stopping   atomic.Pointer[time.Time] // when Stopping was called
	// gone has watchGone look at the other nodes again (lookGone).
	gone chan struct{}
}

type openListener struct {
	cfg config.Listener
	l   *transport.Listener
	fn  string
}

type diaNode struct {
	sig  string
	node *d.Node
}

// New builds the application (nothing listens until Start).
func New(cfg *config.Config, log *slog.Logger) (*App, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	a := &App{Log: log, listeners: map[string]*openListener{}, dia: map[string]*diaNode{}, Started: time.Now(), gone: make(chan struct{}, 1)}
	// Codec libraries are looked for (once) where the configuration says
	// (an empty list keeps directories set before, such as by tests).
	codec.SetAMRWBRate(cfg.Media.Builtin.AMRWBRate)
	configureMRF(cfg)
	if len(cfg.Media.Builtin.CodecDirs) > 0 {
		codec.SetLibraryDirs(cfg.Media.Builtin.CodecDirs)
	}
	if err := codec.LoadPlugins(cfg.Media.Builtin.CodecPlugins); err != nil {
		log.Error("codec plug-in not loaded", "err", err)
	}
	if cfg.Cluster.Enabled && len(cfg.Cluster.Floating) > 0 {
		// Before anything binds: sockets on floating addresses bind freely.
		a.float = newFloating(cfg)
	}
	a.TM = transport.NewManager(log)
	if a.float != nil {
		if pair := a.float.pair; pair.primary.IsValid() {
			a.TM.GuardMobilePair(pair.primary, pair.companion.Prefix.Addr())
		}
		a.placeListeners() // elsewhere until this node is elected: nothing is sent from them before
	}
	a.TL = txn.NewLayer(a.TM, log)
	a.TL.Peer = a.peerNode
	a.Res = proxy.NewResolver()
	a.Engine = proxy.NewEngine(a.TL, a.TM, a.Res, log)
	a.Engine.Keeps = a.keepsCall
	a.Engine.OfEmergency = a.ofEmergency
	a.Events = events.NewBus(4000)
	a.Calls = calls.NewTable(5000, filepath.Join(cfg.Data.Dir, "cdr"))
	a.Calls.LoadRecent()
	a.Trace = trace.NewBuffer(cfg.Trace.Buffer, config.SMSPrivacyRequired())
	a.Env = core.NewEnv(cfg, log, a.Engine, a.Events, a.Calls)
	a.maintenanceMetrics()
	if a.float != nil {
		a.TL.StillTakes = a.stillTakes
	}
	a.Calls.OnEnd = func(c calls.Call) {
		if c.State == "ended" {
			a.Env.M.Reg.Series.Add("call.answered", 1)
		} else {
			a.Env.M.Reg.Series.Add("call.failed", 1)
		}
	}
	server := "Hyperion IMS " + Version
	a.TL.ServerHeader.Store(&server)
	var err error
	a.IPsec, err = ipsec.NewManager(cfg.PCSCF.IPsec.SPIMin, cfg.PCSCF.IPsec.SPIMax)
	if err != nil && cfg.PCSCF.IPsec.Enabled {
		log.Warn("IPsec unavailable (netlink)", "err", err)
	}
	a.Versions = NewVersions(filepath.Join(cfg.Data.Dir, "config"))
	// Topology hiding seals with a key of this process (a cluster's nodes
	// share theirs, see startCluster).
	hk := make([]byte, 32)
	_, _ = crand.Read(hk)
	a.Engine.Hider.Store(proxy.NewHider(hk))
	return a, nil
}

// Start opens everything.
func (a *App) Start(ctx context.Context) error {
	cfg := a.Env.Cfg()
	a.tune(cfg)
	if err := a.buildFunctions(cfg); err != nil {
		return err
	}
	if err := a.beginMobileRestart(cfg); err != nil {
		return fmt.Errorf("mobile restart receipt: %w", err)
	}
	if err := a.apply(cfg, true); err != nil {
		return err
	}
	if a.S != nil {
		a.S.Start(a.snapshotPath())
	}
	if a.P != nil {
		a.P.Start(filepath.Join(cfg.Data.Dir, "pcscf-ues.json"))
	}
	if a.T != nil {
		if err := a.T.Start(); err != nil {
			return err
		}
	}
	if a.SMS != nil {
		a.SMS.Start()
	}
	if a.A != nil {
		a.A.Start()
	}
	if err := a.startCluster(cfg); err != nil {
		return fmt.Errorf("cluster: %w", err)
	}
	go a.sampler(ctx)
	go a.sweeper(ctx)
	go a.recoverRecordings(ctx)
	go a.mediaWatch(ctx)
	a.Env.Emit("system.start", "system", cfg.Node.Name, "Hyperion IMS "+Version+" started", nil)
	return nil
}

func (a *App) snapshotPath() string {
	return filepath.Join(a.Env.Cfg().Data.Dir, "registrations.json")
}

func (a *App) tune(cfg *config.Config) {
	if cfg.Performance.GOGC > 0 || cfg.Performance.GOGC == -1 {
		debug.SetGCPercent(cfg.Performance.GOGC) // -1: only at the memory limit
	}
	if cfg.Performance.MemLimitMB > 0 {
		debug.SetMemoryLimit(int64(cfg.Performance.MemLimitMB) << 20)
	}
}

// buildFunctions creates the Diameter nodes and CSCF objects once.
func (a *App) buildFunctions(cfg *config.Config) error {
	if cfg.SCSCF.Enabled {
		n := a.diameterNode("scscf", cfg, cfg.SCSCF.Diameter, []string{"Cx", "Ro", "4", "Rf", "3"})
		a.S = scscf.New(a.Env, n)
		n.Advertise(rf.App)
		a.Rf = &rf.Accounting{Client: &rf.Client{Node: n}, Log: a.Log,
			Settings: func() rf.Settings {
				off := a.Env.Cfg().SCSCF.Charging.Offline
				return rf.Settings{Enabled: off.Enabled, Legs: off.Legs, Interim: off.Interim.Duration,
					DestRealm: off.CDFRealm, DestHost: off.CDFHost}
			},
			Done: func(kind, result string) { a.Env.M.Rf.With(kind, result).Inc() }}
		a.Calls.ReserveAnswer = a.Rf.ReserveAnswer
		prevEnd := a.Calls.OnEnd
		a.Calls.OnEnd = func(c calls.Call) {
			if prevEnd != nil {
				prevEnd(c)
			}
			a.Rf.Ended(c)
		}
		a.S.Node = a.Engine.NewNode(a.S, scscf.NodeConfig(cfg))
		a.startDiameter("scscf", cfg, cfg.SCSCF.Diameter, n)
	}
	if cfg.ICSCF.Enabled {
		n := a.diameterNode("icscf", cfg, cfg.ICSCF.Diameter, []string{"Cx"})
		a.I = icscf.New(a.Env, n)
		a.I.Node = a.Engine.NewNode(a.I, icscf.NodeConfig(cfg))
		a.startDiameter("icscf", cfg, cfg.ICSCF.Diameter, n)
	}
	if cfg.PCSCF.Enabled {
		n := a.diameterNode("pcscf", cfg, cfg.PCSCF.Diameter, []string{"Rx"})
		a.P = pcscf.New(a.Env, n, a.IPsec)
		if a.P.N5 != nil {
			if err := a.P.N5.RecoveryError(); err != nil {
				return fmt.Errorf("N5 recovery: %w", err)
			}
		}
		if cfg.Cluster.RecoverMobileCalls {
			if err := a.shareEdge(cfg); err != nil {
				return err
			}
		}
		a.P.Node = a.Engine.NewNode(a.P, pcscf.NodeConfig(cfg))
		a.startDiameter("pcscf", cfg, cfg.PCSCF.Diameter, n)
	}
	if cfg.TAS.Enabled {
		t, err := tas.New(a.Env)
		if err != nil {
			return fmt.Errorf("application server: %w", err)
		}
		a.T = t
		a.T.Node = a.Engine.NewNode(a.T, tas.NodeConfig(cfg))
		a.T.UtBackend = a.utBackend()
		if u := cfg.TAS.Ut; u.TLSListen != "" {
			held, err := a.certificate(u.TLSCert, u.TLSKey, u.NAFHost)
			if err != nil {
				return fmt.Errorf("Ut NAF certificate: %w", err)
			}
			a.T.UtBackend.Certificate = held.cert.Load
		}
		if cfg.TAS.Sh.Enabled {
			n := a.diameterNode("tas", cfg, cfg.TAS.Diameter, []string{"Sh"})
			n.Advertise(d.AppSpec{ID: d.AppSh, Vendor: d.Vendor3GPP})
			a.T.Sh = &sh.Client{Node: n, DestRealm: cfg.TAS.Sh.HSSRealm, DestHost: cfg.TAS.Sh.HSSHost}
			a.startDiameter("tas", cfg, cfg.TAS.Diameter, n)
		}
	}
	if cfg.SMS.Enabled {
		s, err := smsc.New(a.Env)
		if err != nil {
			return fmt.Errorf("SMS server: %w", err)
		}
		a.SMS = s
		a.SMS.Node = a.Engine.NewNode(a.SMS, smsc.NodeConfig(cfg))
		if a.T != nil {
			a.T.TextNotice = a.SMS.Notice
		}
	}
	if cfg.Accounts.Enabled {
		acc, err := accounts.New(a.Env, cfg.Data.Dir)
		if err != nil {
			return fmt.Errorf("SIP accounts: %w", err)
		}
		a.A = acc
		a.A.Node = a.Engine.NewNode(a.A, accounts.NodeConfig(cfg))
		a.Env.SetAccounts(a.A)
	}
	return nil
}

func peerApps(p config.DiameterPeer) []string { return p.Applications }

func wants(p config.DiameterPeer, apps []string) bool {
	if len(p.Applications) == 0 {
		return true
	}
	for _, x := range p.Applications {
		for _, y := range apps {
			if strings.EqualFold(x, y) {
				return true
			}
		}
	}
	return false
}

func diaSignature(cfg *config.Config, id config.DiameterIdentity, apps []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s|%s|%s|%s|%s|%v", id.OriginHost, id.OriginRealm, id.Listen, cfg.Diameter.WatchdogInterval, cfg.Diameter.RequestTimeout,
		cfg.Diameter.AllowUnknownPeers)
	for _, p := range cfg.Diameter.Peers {
		if wants(p, apps) {
			fmt.Fprintf(&b, "|%s,%s,%s,%s,%v,%v", p.Host, p.Realm, p.Address, p.Transport, p.Applications, p.Sources)
		}
	}
	return b.String()
}

// diameterNode builds a Diameter node for one function.
func (a *App) diameterNode(fn string, cfg *config.Config, id config.DiameterIdentity, apps []string) *d.Node {
	var peers []d.PeerConfig
	routes := map[string][]string{}
	var all []string
	for _, p := range cfg.Diameter.Peers {
		if !wants(p, apps) {
			continue
		}
		tr := strings.ToLower(p.Transport)
		if tr == "" {
			tr = "tcp"
		}
		peers = append(peers, d.PeerConfig{Host: p.Host, Realm: p.Realm, Address: p.Address, Transport: tr, Connect: p.Address != "",
			Apps: peerApps(p), Sources: peerSources(p)})
		if p.Realm != "" {
			routes[strings.ToLower(p.Realm)] = append(routes[strings.ToLower(p.Realm)], p.Host)
		}
		all = append(all, p.Host)
	}
	var rts []d.Route
	keys := make([]string, 0, len(routes))
	for k := range routes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		rts = append(rts, d.Route{Realm: k, Peers: routes[k]})
	}
	if len(all) > 0 {
		rts = append(rts, d.Route{Realm: "*", Peers: all})
	}
	n := d.NewNode(d.Config{OriginHost: id.OriginHost, OriginRealm: id.OriginRealm, ProductName: "Hyperion IMS",
		VendorID: d.Vendor3GPP, WatchdogInterval: cfg.Diameter.WatchdogInterval.Duration, RequestTimeout: cfg.Diameter.RequestTimeout.Duration,
		AllowUnknownPeers: cfg.Diameter.AllowUnknownPeers, Peers: peers, Routes: rts, Logger: a.Log.With("function", fn),
		SessionsGoOn: fn == "pcscf" && cfg.Cluster.RecoverMobileCalls,
		ServesRealm:  func(string) bool { return true }})
	n.SetHooks(d.Hooks{OnPeerState: func(p *d.Peer) {
		a.Env.Emit("diameter.peer", fn, p.Host(), "Diameter peer "+p.Host()+" is "+p.State().String(), nil)
	}})
	a.dia[fn] = &diaNode{sig: diaSignature(cfg, id, apps), node: n}
	return n
}

func (a *App) startDiameter(fn string, cfg *config.Config, id config.DiameterIdentity, n *d.Node) {
	if id.Listen != "" {
		for _, l := range strings.Split(id.Listen, ",") {
			tr, addr, ok := strings.Cut(strings.TrimSpace(l), "://")
			if !ok {
				tr, addr = "tcp", l
			}
			if _, err := n.Listen(tr, addr, (*tls.Config)(nil)); err != nil {
				a.Log.Warn("Diameter listener failed", "function", fn, "addr", l, "err", err)
			}
		}
	}
	n.Start()
}

// EndCall cuts off an answered call at an operator's request: the function
// owning the leg sends BYE to both parties. It waits briefly for their
// answers (0: none yet).
func (a *App) EndCall(key, user string) (caller, callee int, err error) {
	rel := core.Release{Reason: `SIP;cause=200;text="Call ended by the operator"`, Text: "Ended by operator " + user, By: "operator"}
	ok := false
	switch fn, _, _ := strings.Cut(key, "|"); fn {
	case "scscf":
		if a.S != nil {
			caller, callee, ok = a.S.EndCall(key, rel, 4*time.Second)
		}
	case "pcscf":
		if a.P != nil {
			caller, callee, ok = a.P.EndCall(key, rel, 4*time.Second)
		}
	}
	if !ok {
		return 0, 0, errors.New("no answered call with that key")
	}
	a.Env.Emit("call.ended", strings.SplitN(key, "|", 2)[0], key, "Call ended by operator "+user, map[string]any{"caller_answer": caller, "callee_answer": callee})
	return caller, callee, nil
}

// DiameterNodes returns the Diameter node of each function.
func (a *App) DiameterNodes() map[string]*d.Node {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[string]*d.Node{}
	for k, v := range a.dia {
		out[k] = v.node
	}
	return out
}

// Apply switches to a new configuration. It returns notes about changes
// that need a restart.
// heldCert is a listener's certificate, replaced when its files change.
type heldCert struct {
	certFile, keyFile string
	host              string // DNS identity required by a GBA NAF, if set
	cert              atomic.Pointer[tls.Certificate]
	leaf              string // serial and expiry, for the log
}

func describeCert(c *tls.Certificate) string {
	if len(c.Certificate) == 0 {
		return ""
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return ""
	}
	return leaf.SerialNumber.Text(16) + " until " + leaf.NotAfter.UTC().Format("2006-01-02")
}

// certificate loads a certificate and key and keeps them for reloading.
func (h *heldCert) load() (tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(h.certFile, h.keyFile)
	if err == nil && h.host != "" {
		var leaf *x509.Certificate
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err == nil {
			err = leaf.VerifyHostname(h.host)
		}
	}
	return cert, err
}

func (a *App) certificate(certFile, keyFile, host string) (*heldCert, error) {
	candidate := &heldCert{certFile: certFile, keyFile: keyFile, host: host}
	cert, err := candidate.load()
	if err != nil {
		return nil, err
	}
	a.certMu.Lock()
	defer a.certMu.Unlock()
	if a.certs == nil {
		a.certs = map[string]*heldCert{}
	}
	key := certFile + "|" + keyFile + "|" + host
	h := a.certs[key]
	if h == nil {
		h = candidate
		a.certs[key] = h
	}
	h.cert.Store(&cert)
	h.leaf = describeCert(&cert)
	return h, nil
}

// ReloadCertificates reads every listener's certificate again (after a
// renewal): new connections get the new one. A pair that does not load
// keeps the one in use.
func (a *App) ReloadCertificates() {
	a.certMu.Lock()
	defer a.certMu.Unlock()
	for _, h := range a.certs {
		cert, err := h.load()
		if err != nil {
			a.Log.Warn("TLS certificate not reloaded: the one in use stays", "file", h.certFile, "err", err)
			a.Env.Emit("system.tls", "system", h.certFile, "TLS certificate could not be reloaded: "+err.Error(), nil)
			continue
		}
		if leaf := describeCert(&cert); leaf != h.leaf {
			h.cert.Store(&cert)
			a.Log.Info("TLS certificate reloaded", "file", h.certFile, "was", h.leaf, "now", leaf)
			a.Env.Emit("system.tls", "system", h.certFile, "TLS certificate reloaded (serial "+leaf+")", nil)
			h.leaf = leaf
		}
	}
}

func (a *App) Apply(cfg *config.Config) ([]string, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if a.Env.Cfg().PermitRestartRequired(cfg) {
		return nil, errors.New("changing cluster.floating_permit or its node, quorum or addresses requires a restart")
	}
	if a.Env.Cfg().Cluster.AccountRecoveryRestartRequired(cfg.Cluster) {
		return nil, errors.New("changing account dialog recovery requires draining and restarting the cluster member")
	}
	if old := a.Env.Cfg(); old.Cluster.MobileRestartPeer != "" && (old.Data.Dir != cfg.Data.Dir || old.Node.Name != cfg.Node.Name || old.ClusterDir() != cfg.ClusterDir()) {
		return nil, errors.New("changing a mobile restart member or its data directories requires a restart")
	}
	if a.Env.Cfg().EdgeMoves(cfg) {
		return nil, errors.New("changing cluster.recover_mobile_calls, cluster.mobile_restart_peer, or the address of a P-CSCF that has it, requires restarting the cluster member")
	}
	if old := a.Env.Cfg(); old.PCSCF.Rx.N5Recovery && old.Data.Dir != cfg.Data.Dir {
		return nil, errors.New("changing the N5 recovery directory requires draining and restarting the P-CSCF")
	}
	if a.Env.Cfg().PCSCF.Rx.PolicyRestartRequired(cfg.PCSCF.Rx) {
		return nil, errors.New("changing mixed policy mode, access pools or peers requires draining and restarting the P-CSCF")
	}
	a.ReloadCertificates()
	codec.SetAMRWBRate(cfg.Media.Builtin.AMRWBRate)
	configureMRF(cfg)
	var notes []string
	old := a.Env.Cfg()
	if old.PCSCF.Enabled != cfg.PCSCF.Enabled || old.ICSCF.Enabled != cfg.ICSCF.Enabled || old.SCSCF.Enabled != cfg.SCSCF.Enabled {
		notes = append(notes, "Enabling or disabling a CSCF takes effect after a restart")
	}
	if old.Accounts.Enabled != cfg.Accounts.Enabled {
		notes = append(notes, "Enabling or disabling SIP accounts takes effect after a restart")
	}
	if prev, next := old.TAS.Rating, cfg.TAS.Rating; prev.MaxAuthorizing != next.MaxAuthorizing || prev.CompletionWorkers != next.CompletionWorkers || prev.MaxOutstanding != next.MaxOutstanding || prev.DurableCompletion != next.DurableCompletion || prev.TrackGrants != next.TrackGrants {
		notes = append(notes, "Rating worker limits and durable completion settings take effect after a restart")
	}
	if old.TAS.Enabled != cfg.TAS.Enabled {
		notes = append(notes, "Enabling or disabling the application server takes effect after a restart")
	}
	if old.TAS.Ut.Listen != cfg.TAS.Ut.Listen || old.TAS.Ut.TLSListen != cfg.TAS.Ut.TLSListen ||
		old.TAS.Ut.TLSCert != cfg.TAS.Ut.TLSCert || old.TAS.Ut.TLSKey != cfg.TAS.Ut.TLSKey ||
		old.TAS.Ut.NAFHost != cfg.TAS.Ut.NAFHost {
		notes = append(notes, "Ut listener address, NAF identity and certificate paths take effect after a restart")
	}
	if old.SMS.Enabled != cfg.SMS.Enabled {
		notes = append(notes, "Enabling or disabling the SMS server takes effect after a restart")
	}
	if old.SMS.HTTP.Listen != cfg.SMS.HTTP.Listen || old.SMS.Queue.KeyFile != cfg.SMS.Queue.KeyFile {
		notes = append(notes, "The SMS server's HTTP address and queue key take effect after a restart")
	}
	a.tune(cfg)
	if err := a.apply(cfg, false); err != nil {
		return notes, err
	}
	a.Env.Emit("config.apply", "system", "", "Configuration applied", nil)
	return notes, nil
}

func (a *App) apply(cfg *config.Config, first bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.Env.SetConfig(cfg)
	a.applyGuard(cfg)
	a.applyTransport(cfg)
	a.TL.SetTimers(txn.Timers{T1: cfg.Timers.T1.Duration, T2: cfg.Timers.T2.Duration, T4: cfg.Timers.T4.Duration, NoResponse: cfg.Timers.NoResponse.Duration,
		Linger: cfg.Timers.Linger.Duration})
	if cfg.Trace.Enabled {
		// What a banned address sends is dropped unread, and is not kept
		// in the trace either: a scanner must not push the calls out of it.
		a.TM.SetTrace(func(out bool, proto string, local, remote netip.AddrPort, data []byte) {
			if g := a.Engine.Guard.Load(); g != nil && !out && g.Banned(remote.Addr()) {
				return
			}
			a.Trace.Capture(out, proto, local, remote, data)
		})
	} else {
		a.TM.SetTrace(nil)
	}
	a.Trace.SetSMSBodies(cfg.Trace.SMSBodies)
	if err := a.Trace.SetHEP(cfg.Trace.HEP, cfg.Trace.HEPID); err != nil {
		a.Log.Warn("HEP export disabled", "err", err)
	}
	if err := a.reconcileListeners(cfg); err != nil && first {
		return err
	}
	a.Res.SetHosts(a.hosts(cfg))
	a.reconcileMedia(cfg)
	a.reconcileMediaPolicy(cfg)
	a.reconcileTURN(cfg)
	if !first {
		a.reconcileDiameter(cfg)
	}
	if a.S != nil {
		a.S.Node.SetConfig(scscf.NodeConfig(cfg))
		a.S.Reconfigure(cfg)
	}
	if a.I != nil {
		a.I.Node.SetConfig(icscf.NodeConfig(cfg))
		a.I.Reconfigure(cfg)
	}
	if a.P != nil {
		a.P.Node.SetConfig(pcscf.NodeConfig(cfg))
		a.P.Reconfigure(cfg)
	}
	if a.T != nil {
		a.T.Node.SetConfig(tas.NodeConfig(cfg))
		a.T.Reconfigure(cfg)
	}
	if a.SMS != nil {
		a.SMS.Node.SetConfig(smsc.NodeConfig(cfg))
		a.SMS.Reconfigure(cfg)
	}
	if a.A != nil {
		a.A.Node.SetConfig(accounts.NodeConfig(cfg))
	}
	return nil
}

// reconcileDiameter rebuilds a function's Diameter node when its identity
// or peers changed.
func (a *App) reconcileDiameter(cfg *config.Config) {
	type fnDef struct {
		name string
		id   config.DiameterIdentity
		apps []string
	}
	for _, f := range []fnDef{{"scscf", cfg.SCSCF.Diameter, []string{"Cx", "Ro", "4", "Rf", "3"}}, {"icscf", cfg.ICSCF.Diameter, []string{"Cx"}},
		{"pcscf", cfg.PCSCF.Diameter, []string{"Rx"}}} {
		cur := a.dia[f.name]
		if cur == nil || cur.sig == diaSignature(cfg, f.id, f.apps) {
			continue
		}
		oldNode := cur.node
		n := a.diameterNode(f.name, cfg, f.id, f.apps)
		switch f.name {
		case "scscf":
			a.S.Dia, a.S.Cx.Node, a.S.Ro.Node = n, n, n
			n.Advertise(d.AppSpec{ID: d.AppCreditControl})
			n.Advertise(rf.App)
			if a.Rf != nil {
				a.Rf.SetNode(n)
			}
			reinstallSCSCF(a.S, n)
		case "icscf":
			a.I.Dia, a.I.Cx.Node = n, n
			n.Advertise(d.AppSpec{ID: d.AppCx, Vendor: d.Vendor3GPP})
		case "pcscf":
			a.P.SetDiameter(n)
			reinstallPCSCF(a.P, n)
			if a.edge != nil && a.Cluster != nil {
				a.edge.nameAtPolicy(a.Cluster)
			}
		}
		// The new node listens on the addresses the old one holds.
		oldNode.CloseListeners()
		a.startDiameter(f.name, cfg, f.id, n)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			oldNode.Close(ctx)
		}()
		a.Env.Emit("diameter.rebuild", f.name, f.id.OriginHost, "Diameter identity or peers changed; reconnecting", nil)
	}
}

// listenerFunction maps a configured listener to the function using it.
func listenerFunction(cfg *config.Config, name string) string {
	for _, x := range cfg.PCSCF.Listeners {
		if x == name && cfg.PCSCF.Enabled {
			return "pcscf"
		}
	}
	for _, x := range cfg.ICSCF.Listeners {
		if x == name && cfg.ICSCF.Enabled {
			return "icscf"
		}
	}
	for _, x := range cfg.SCSCF.Listeners {
		if x == name && cfg.SCSCF.Enabled {
			return "scscf"
		}
	}
	for _, x := range cfg.TAS.Listeners {
		if x == name && cfg.TAS.Enabled {
			return "tas"
		}
	}
	for _, x := range cfg.Accounts.Listeners {
		if x == name && cfg.Accounts.Enabled {
			return "accounts"
		}
	}
	for _, x := range cfg.SMS.Listeners {
		if x == name && cfg.SMS.Enabled {
			return "sms"
		}
	}
	return ""
}

func (a *App) nodeFor(fn string) *proxy.Node {
	switch fn {
	case "pcscf":
		if a.P != nil {
			return a.P.Node
		}
	case "icscf":
		if a.I != nil {
			return a.I.Node
		}
	case "scscf":
		if a.S != nil {
			return a.S.Node
		}
	case "tas":
		if a.T != nil {
			return a.T.Node
		}
	case "accounts":
		if a.A != nil {
			return a.A.Node
		}
	case "sms":
		if a.SMS != nil {
			return a.SMS.Node
		}
	}
	return nil
}

// reconcileListeners opens, keeps or closes sockets to match the config.
func (a *App) reconcileListeners(cfg *config.Config) error {
	want := map[string]config.Listener{}
	for _, l := range cfg.Listeners {
		if fn := listenerFunction(cfg, l.Name); fn != "" {
			want[l.Name] = l
		}
	}
	// IPsec protected ports belong to the P-CSCF: a server and a client
	// port (UDP and TCP) on each UE-facing address.
	if cfg.PCSCF.Enabled && cfg.PCSCF.IPsec.Enabled {
		multi := len(cfg.PCSCF.IPsec.Addresses) > 0
		for i, ent := range cfg.PCSCF.IPsec.Sides() {
			addr := ent.Address
			if addr == "" {
				for _, n := range cfg.PCSCF.Listeners {
					if l, ok := cfg.ListenerByName(n); ok {
						addr = strings.Split(l.Address, ":")[0]
						if ap, err := netip.ParseAddrPort(l.Address); err == nil {
							addr = ap.Addr().String()
						}
						break
					}
				}
			}
			ip, err := netip.ParseAddr(addr)
			if err != nil {
				continue
			}
			suffix := ""
			if multi {
				suffix = "-" + strconv.Itoa(i)
			}
			for _, side := range []struct {
				tag  string
				port int
			}{{"ps", ent.PortS}, {"pc", ent.PortC}, {"pc", ent.PortCAlt}} {
				if side.port == 0 {
					continue
				}
				for _, proto := range []string{"udp", "tcp"} {
					name := "pcscf-ipsec-" + side.tag + "-" + proto + suffix
					if side.port == ent.PortCAlt {
						name += "-alt"
					}
					want[name] = config.Listener{Name: name, Proto: proto, Address: netip.AddrPortFrom(ip, uint16(side.port)).String()}
				}
			}
		}
	}
	var firstErr error
	for name, ol := range a.listeners {
		w, ok := want[name]
		if !ok || w != ol.cfg || listenerFunction(cfg, name) != ol.fn && !strings.HasPrefix(name, "pcscf-ipsec-") {
			a.TM.CloseListener(ol.l)
			delete(a.listeners, name)
		}
	}
	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		if _, ok := a.listeners[name]; ok {
			continue
		}
		lc := want[name]
		fn := listenerFunction(cfg, name)
		if strings.HasPrefix(name, "pcscf-ipsec-") {
			fn = "pcscf"
		}
		node := a.nodeFor(fn)
		if node == nil {
			continue
		}
		ap, err := netip.ParseAddrPort(lc.Address)
		if err != nil {
			continue
		}
		workers := lc.Workers
		if workers == 0 {
			workers = cfg.Performance.UDPWorkers
		}
		if workers == 0 {
			workers = defaultWorkers()
		}
		tcfg := transport.ListenerConfig{Name: name, Proto: strings.ToUpper(lc.Proto), Addr: ap, Advertise: lc.Advertise, Workers: workers,
			DSCP: lc.DSCP, DialFromPort: lc.DialFromPort || strings.HasPrefix(name, "pcscf-ipsec-pc-")}
		if strings.HasPrefix(name, "pcscf-ipsec-") {
			tcfg.Answers = a.P.AcceptAnswer
			if tcfg.Proto == "UDP" {
				tcfg.ReplyToSource = a.P.MatchesSecurityAssociation
			}
		}
		if lc.TLSCert != "" {
			held, err := a.certificate(lc.TLSCert, lc.TLSKey, "")
			if err != nil {
				a.Log.Warn("TLS certificate not loaded", "listener", name, "err", err)
				continue
			}
			// The certificate in use is looked up for each connection, so
			// a renewed one is served after a reload, with no restart.
			tcfg.TLS = &tls.Config{MinVersion: tls.VersionTLS12,
				GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return held.cert.Load(), nil }}
		}
		handler := node.Handler()
		if strings.HasPrefix(name, "pcscf-ipsec-") {
			next := handler
			handler = func(m *sip.Message) {
				if a.P.AcceptProtected(m) {
					next(m)
				}
			}
		}
		if fn == "accounts" && a.S != nil {
			retail, carrier := handler, a.S.Node.Handler()
			handler = func(m *sip.Message) {
				if m.Recv != nil && a.S.CarrierOnListener(name, m.Recv.Src) {
					carrier(m)
					return
				}
				retail(m)
			}
		}
		handler = a.answerProbes(name, handler)
		l, err := a.TM.Listen(tcfg, handler)
		if err != nil {
			a.Log.Error("listener failed", "listener", name, "err", err)
			a.Env.Emit("system.listener", fn, name, "Listener "+name+" failed: "+err.Error(), nil)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		a.listeners[name] = &openListener{cfg: lc, l: l, fn: fn}
	}
	byFn := map[string][]*transport.Listener{}
	prot := map[string]map[string][]*transport.Listener{"ps": {}, "pc": {}}
	for name, ol := range a.listeners {
		byFn[ol.fn] = append(byFn[ol.fn], ol.l)
		if strings.HasPrefix(name, "pcscf-ipsec-") {
			parts := strings.Split(name, "-")
			proto := strings.ToUpper(parts[3])
			prot[parts[2]][proto] = append(prot[parts[2]][proto], ol.l)
		}
	}
	for fn, ls := range byFn {
		sort.Slice(ls, func(i, j int) bool {
			// Configured listeners first (in config order), protected last.
			return listenerRank(cfg, ls[i].Cfg.Name) < listenerRank(cfg, ls[j].Cfg.Name)
		})
		if node := a.nodeFor(fn); node != nil {
			node.SetListeners(ls)
		}
	}
	if a.P != nil {
		a.P.SetProtected(prot["ps"], prot["pc"])
	}
	return firstErr
}

func listenerRank(cfg *config.Config, name string) int {
	for i, l := range cfg.Listeners {
		if l.Name == name {
			return i
		}
	}
	return 1000
}

func defaultWorkers() int {
	n := runtimeNumCPU()
	if n > 8 {
		n = 8
	}
	if n < 1 {
		n = 1
	}
	return n
}

// hosts merges the configured host table with names that must reach the
// co-located functions (the S-CSCF name, the home domain for the I-CSCF).
func (a *App) hosts(cfg *config.Config) []proxy.HostEntry {
	var out []proxy.HostEntry
	have := map[string]bool{}
	for _, h := range cfg.Hosts {
		out = append(out, proxy.HostEntry{Host: h.Host, Addresses: h.Addresses})
		have[strings.ToLower(h.Host)] = true
	}
	addLocal := func(host string, l *transport.Listener) {
		host = strings.ToLower(host)
		if host == "" || have[host] || l == nil {
			return
		}
		if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			return
		}
		have[host] = true
		ip := l.Cfg.Addr.Addr().Unmap()
		if ip.IsUnspecified() {
			ip = netip.MustParseAddr("127.0.0.1")
		}
		out = append(out, proxy.HostEntry{Host: host, Addresses: []string{strings.ToLower(l.Cfg.Proto) + ":" + netip.AddrPortFrom(ip, l.Cfg.Addr.Port()).String()}})
	}
	if a.S != nil {
		if u, err := sip.ParseURI(cfg.SCSCF.Name); err == nil {
			addLocal(u.Host, firstUDP(a.S.Node.Listeners()))
		}
	}
	if a.T != nil {
		if u, err := sip.ParseURI(cfg.TAS.Name); err == nil {
			addLocal(u.Host, firstUDP(a.T.Node.Listeners()))
		}
	}
	if a.SMS != nil {
		if u, err := sip.ParseURI(cfg.SMS.Name); err == nil {
			addLocal(u.Host, firstUDP(a.SMS.Node.Listeners()))
		}
	}
	if a.A != nil {
		if u, err := sip.ParseURI(cfg.Accounts.Name); err == nil {
			addLocal(u.Host, firstUDP(a.A.Node.Listeners()))
		}
	}
	if a.I != nil {
		addLocal(cfg.IMS.Domain, firstUDP(a.I.Node.Listeners()))
		for _, d := range cfg.IMS.ExtraDomains {
			addLocal(d, firstUDP(a.I.Node.Listeners()))
		}
	}
	return out
}

func firstUDP(ls []*transport.Listener) *transport.Listener {
	for _, l := range ls {
		if l.Cfg.Proto == "UDP" {
			return l
		}
	}
	if len(ls) > 0 {
		return ls[0]
	}
	return nil
}

// reconcileMedia (re)creates the media anchors. The relay is kept unless a
// setting has changed that it is made with: calls that are up stay with the one
// they began on, and another one would know nothing of them when a floating
// address moves.
func (a *App) reconcileMedia(cfg *config.Config) {
	b := cfg.Media.Builtin
	if r := a.relay.Load(); r != nil {
		r.SetTimeouts(b.Timeout.Duration, b.HoldTimeout.Duration)
		a.relayAudio(r, b)
		a.recordingsEnded("Recording", r.SetRecording(cfg.RecordingDir(), cfg.Media.Recording.Rate))
		a.recordingsEnded("Recording of every call", r.SetRecordAll(cfg.Media.Recording.All))
	}
	// In-kernel forwarding is attached (or moved, or detached) without
	// touching the relay.
	if err := media.SetKernel(b.KernelInterfaces); err != nil {
		a.Log.Warn("in-kernel media forwarding unavailable; media stays in Hyperion", "interfaces", b.KernelInterfaces, "err", err)
		a.Env.Emit("media.kernel", "media", strings.Join(b.KernelInterfaces, ","), "In-kernel forwarding unavailable: "+err.Error(), nil)
	} else if len(b.KernelInterfaces) > 0 {
		a.Log.Info("in-kernel media forwarding on", "interfaces", b.KernelInterfaces)
	}
	// The other settings change on the running relay, or are read for each call or
	// at the start. Only values may be compared: after every save a pointer is
	// another one.
	sig := fmt.Sprintf("%q|%q|%+v|%d|%d|%d", b.Address, b.Advertise, b.Interfaces, b.PortMin, b.PortMax, b.DSCP)
	engine := fmt.Sprintf("%+v", cfg.Media.RTPEngine)
	another := sig != a.relayCfg
	if !another && engine == a.engineCfg {
		return
	}
	anchors := map[string]media.Anchor{}
	maps.Copy(anchors, a.Env.Anchors())
	var before *media.Relay
	if another {
		a.relayCfg, before = sig, a.relay.Swap(nil)
		delete(anchors, "builtin")
	}
	if another && b.Address != "" {
		var ifaces []media.Interface
		add := func(name, addr, adv string, lo, hi int) bool {
			bind, err := netip.ParseAddr(addr)
			if err != nil {
				a.Log.Warn("media relay address invalid", "interface", name, "address", addr)
				return false
			}
			advertise, _ := netip.ParseAddr(adv)
			ifaces = append(ifaces, media.Interface{Name: name, Bind: bind, Advertise: advertise, PortMin: lo, PortMax: hi, DSCP: b.DSCP})
			return true
		}
		ok := add("", b.Address, b.Advertise, 0, 0)
		for _, f := range b.Interfaces {
			ok = add(f.Name, f.Address, f.Advertise, f.PortMin, f.PortMax) && ok
		}
		if ok {
			r, err := media.NewRelay(ifaces, b.PortMin, b.PortMax, b.Timeout.Duration, b.HoldTimeout.Duration)
			if err != nil {
				a.Log.Warn("built-in media relay not started", "err", err)
			} else {
				if cfg.Cluster.RecoverMobileCalls {
					if v4, v6, _ := cfg.EdgeAddresses(); v6.IsValid() {
						r.SetMobilePair(v4, v6)
					}
				}
				r.OnChange, r.OnAgreed, r.OnUnrecorded, r.Node = a.mediaChanged, a.mediaAgreed, a.callNotRecorded, cfg.Node.Name
				a.relayAudio(r, b)
				if before != nil {
					r.ShareRecordings(before)
				}
				r.SetRecording(cfg.RecordingDir(), cfg.Media.Recording.Rate)
				r.SetRecordAll(cfg.Media.Recording.All)
				a.relay.Store(r)
				anchors["builtin"] = r
			}
		}
	}
	if engine != a.engineCfg {
		a.engineCfg = engine
		delete(anchors, "rtpengine")
	}
	if r := cfg.Media.RTPEngine; r.Address != "" && anchors["rtpengine"] == nil {
		e, err := media.NewRTPEngine(r.Address, r.Timeout.Duration, r.Flags)
		if err != nil {
			a.engineCfg = "" // the next save tries again
			a.Log.Warn("rtpengine not reachable", "err", err)
		} else {
			anchors["rtpengine"] = e
		}
	}
	a.Env.SetAnchors(anchors)
}

// recordingsEnded says that n recordings have ended because somebody has switched
// off what they were made for.
func (a *App) recordingsEnded(what string, n int) {
	if n == 0 {
		return
	}
	a.Log.Info(what+" switched off: the recordings that were running have ended", "recordings", n)
	a.Env.Emit("call.recording", "media", "", fmt.Sprintf("%s was switched off: %d recordings that were running have ended, with what was said until then", what, n), nil)
}

// OnUnlinked has Close call f once nothing comes from the cluster any more, and
// wait for it: what other nodes have asked for is finished before the rest goes.
func (a *App) OnUnlinked(f func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.unlinked = append(a.unlinked, f)
}

// Stopping notes that this process has been told to stop. Close follows, when the
// console has finished: what that takes comes off what Close may take (awaitNext).
func (a *App) Stopping() {
	now := time.Now()
	a.stopping.Store(&now)
}

// Close stops the application gracefully.
func (a *App) Close() { a.closeOnce.Do(a.close) }

func (a *App) close() {
	a.Env.Emit("system.stop", "system", "", "Hyperion IMS stopping", nil)
	a.awaitNext()
	if t := a.TURN.Swap(nil); t != nil {
		t.Close()
	}
	a.endSetups()
	// Floating addresses go first, then the cluster: other nodes take over
	// at once rather than after missed heartbeats.
	a.stopFailover()
	a.finishEdgeCalls()
	if a.Cluster != nil {
		if a.flushRegistrations != nil {
			a.flushRegistrations()
		}
		a.leaveCalls()
		a.Cluster.Stop()
		a.mu.Lock()
		unlinked := a.unlinked
		a.mu.Unlock()
		for _, f := range unlinked {
			f()
		}
	}
	a.closeSetupLegs()
	if a.T != nil {
		a.T.Close()
	}
	if a.SMS != nil {
		a.SMS.Close()
	}
	if a.A != nil {
		a.A.Close()
	}
	if a.S != nil {
		a.S.Stop(a.snapshotPath())
	}
	if a.P != nil {
		a.P.Stop(filepath.Join(a.Env.Cfg().Data.Dir, "pcscf-ues.json"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for _, dn := range a.DiameterNodes() {
		wg.Add(1)
		go func(n *d.Node) { defer wg.Done(); n.Close(ctx) }(dn)
	}
	wg.Wait()
	a.TM.Close()
	// Closing the sockets joins transport readers, but a BYE already
	// accepted by the transaction layer can still be on the work queue.
	// Let it end its own call before closing the record writer. Never
	// invent an end for a call another node may still be carrying.
	until := time.Now().Add(250 * time.Millisecond)
	for a.Calls.LiveCount() > 0 && a.TL.Handling() {
		if time.Now().After(until) {
			a.Log.Warn("SIP handlers still active at call record shutdown", "live_legs", a.Calls.LiveCount())
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	a.Calls.Close()
	if r := a.relay.Load(); r != nil {
		if left := r.StopRecordings(recordingsWait); left > 0 {
			a.Log.Warn("the disk is too slow to complete all recordings now: the next start does it", "files", left)
		}
	}
}

// recordingsWait bounds how long a stop waits for the files of calls that are
// being recorded. Each takes a moment, unless the disk does not answer.
const recordingsWait = 3 * time.Second

// leaveCalls leaves to the other cores what still comes for this node's S-CSCF
// and for its application server: once the cluster has stopped, this node can no
// longer tell them of a call that ends here. A request that gets no answer is sent
// to another core as soon as this node has said goodbye, or past its application
// server, and this node's own P-CSCF turns to another at once. Hang-ups that have
// been taken already are finished first.
func (a *App) leaveCalls() {
	if a.S == nil || a.S.Node == nil || len(a.Cluster.Pool("scscf", "")) < 2 {
		return
	}
	a.Cluster.Leave()
	a.S.Node.Leave()
	if a.T != nil && a.T.Node != nil {
		// The next core goes past this node's application server when it hears of the
		// goodbye. A hang-up that is on its way there would reach the other party twice.
		a.T.Node.Leave()
	}
	for until := time.Now().Add(100 * time.Millisecond); a.TL.Handling() && time.Now().Before(until); {
		time.Sleep(2 * time.Millisecond)
	}
	a.legs.flush()
}

// sampler feeds per-minute message counts into the console history.
func (a *App) sampler(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	var lastRx, lastTx uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.Calls.Flush()
			rx, tx := a.TM.Stats.RxMessages.Load(), a.TM.Stats.TxMessages.Load()
			a.Env.M.Reg.Series.Add("sip.rx", int64(rx-lastRx))
			a.Env.M.Reg.Series.Add("sip.tx", int64(tx-lastTx))
			lastRx, lastTx = rx, tx
		}
	}
}

// sweeper removes calls that never ended (lost BYE) and idle media.
func (a *App) sweeper(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if a.P == nil || a.P.MayEndCalls() {
				if n := a.Calls.Sweep(12*time.Hour, 10*time.Minute); n > 0 {
					a.Log.Info("stale calls removed", "count", n)
				}
			}
			if n := a.Calls.Prune(a.Env.Cfg().Data.CDRRetentionDays); n > 0 {
				a.Log.Info("old call record files removed", "files", n)
			}
			if g := a.Engine.Guard.Load(); g != nil {
				g.Sweep(10 * time.Minute)
			}
			a.expireRecordings()
		}
	}
}

// expireRecordings has the retention do its work, whether recording is on or not:
// what was recorded before it was switched off must not stay for good.
func (a *App) expireRecordings() {
	cfg := a.Env.Cfg()
	if n := media.ExpireRecordings(cfg.RecordingStore(), cfg.Media.Recording.RetentionDays); n > 0 {
		a.Log.Info("old recordings removed", "files", n)
	}
}

// recoverRecordings completes what an earlier run of the service has left of its
// recordings when it crashed, and then once an hour what could not be completed
// at the time. That, too, does not depend on whether recording is on.
func (a *App) recoverRecordings(ctx context.Context) {
	defer safe.Recover(a.Log, "recordings left unfinished")
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		a.expireRecordings() // what goes now need not be completed first
		cfg := a.Env.Cfg()
		node := cfg.Node.Name
		if cfg.Media.Recording.Dir == "" {
			node = "" // a service has its data directory to itself
		}
		n, err := media.RecoverRecordings(cfg.RecordingStore(), cfg.Media.Recording.Rate, node)
		if n > 0 {
			a.Log.Info("recordings completed that had been left unfinished", "files", n)
		}
		if err != nil {
			a.Log.Warn("recordings left unfinished", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// The watchdog owns this map. Workers only close their completion channel.
// Keep a claim for the whole current sweep and until both BYEs finish, so
// another anchoring cannot initiate a second release on a later tick.
type mediaReleases map[string]chan struct{}

func (pending mediaReleases) reap() {
	for id, done := range pending {
		select {
		case <-done:
			delete(pending, id)
		default:
		}
	}
}

func (pending mediaReleases) start(q media.Quiet, end func(media.Quiet)) {
	id := q.Key
	if _, tail, ok := strings.Cut(q.Key, "|"); ok {
		if i := strings.LastIndexByte(tail, '|'); i > 0 {
			id = tail[:i] // calls.Key permits a '|' inside the Call-ID
		}
	}
	if pending[id] != nil {
		return
	}
	done := make(chan struct{})
	pending[id] = done
	go func() {
		defer close(done)
		end(q)
	}()
}

// mediaWatch ends calls whose media stopped (no RTP or RTCP either way for
// media.builtin.timeout, or hold_timeout on hold): a handset that lost
// coverage leaves a call nobody can hear, which would otherwise run (and
// be charged) until someone hangs up. Calls still ringing are left alone.
func (a *App) mediaWatch(ctx context.Context) {
	every := a.mediaEvery
	if every <= 0 {
		every = 5 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	pending := make(mediaReleases)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		pending.reap()
		r := a.relay.Load()
		if r == nil {
			continue
		}
		settings := a.Env.Cfg()
		cfg := settings.Media.Builtin
		answeredAt := func(key string) time.Time { at, _ := a.Calls.AnsweredAt(key); return at }
		quiet := r.Idle(time.Now(), answeredAt)
		if limit := cfg.Timeout.Duration; a.P != nil && limit > 0 && cfg.TimeoutAction != "release" {
			for _, key := range a.P.MuteLegs(limit) {
				quiet = append(quiet, media.Quiet{Key: key})
			}
		}
		var members []cluster.Member
		if len(quiet) != 0 && cfg.TimeoutAction == "release" && a.Cluster != nil && a.float != nil {
			members = a.Cluster.Members()
		}
		for _, q := range quiet {
			leg, live := a.Calls.Snapshot(q.Key)
			at := leg.Answered
			switch {
			case live && at.IsZero():
				// Still being set up: no media before the answer is normal.
			case members != nil && !leg.Emergency && a.audioInDoubt(q, at, members, &settings.Cluster):
				// Check before orphan cleanup too. Without phone recovery a
				// promoted relay has no local SIP leg and MayEnd has no peer view.
				q.DeferIdle()
			case !live:
				// Left behind by a leg that has gone, or come from another node
				// without one. The call may have several, and one of them says it.
				says := r.HasParts(q.Key)
				st, released := r.ReleaseIdle(q, time.Now(), at)
				if !released {
					continue
				}
				parts := st.RecordingParts
				if len(parts) == 0 && st.Recording != "" { // nobody was heard before it came here
					parts = []media.RecordingPart{{Node: r.Node, File: st.Recording}}
				}
				if says && len(parts) > 0 {
					a.recordingWithoutCall(q.Key, parts)
				}
			case strings.HasPrefix(q.Key, "pcscf|") && a.P != nil && !a.P.MayEnd(q.Key):
				// Another node may have the call by now, with its audio.
			case cfg.TimeoutAction == "release":
				if _, released := r.ReleaseIdle(q, time.Now(), at); released {
					a.Log.Info("media released after silence", "call", q.Key)
				}
			default:
				pending.start(q, a.endDeadCall)
			}
		}
	}
}

// audioInDoubt checks a floating phone relay against this sweep's membership.
// A copy with no local leg dates from its creation, not from promotion:
// it can belong to a call already up when the two nodes lost contact.
func (a *App) audioInDoubt(q media.Quiet, answered time.Time, members []cluster.Member, cfg *config.Cluster) bool {
	addr, created := q.Floating()
	if !strings.HasPrefix(q.Key, "pcscf|") || !addr.IsValid() || !a.float.candidate(addr) {
		return false
	}
	if answered.IsZero() {
		answered = created
	}
	return !a.float.holds(addr) || !a.Cluster.ClaimsStand() || peerMayHave(addr, members, cfg, answered)
}

// endDeadCall ends a call whose media stopped, with BYE to both parties
// from the function that anchors it.
func (a *App) endDeadCall(q media.Quiet) {
	cfg := a.Env.Cfg().Media.Builtin
	limit := cfg.Timeout.Duration
	if q.Held {
		limit = cfg.HoldTimeout.Duration
	}
	rel := core.Release{Reason: `RELEASE_CAUSE;cause=2;text="RTP/RTCP time-out"`, Text: "No media for " + limit.String(), By: "media"}
	ok := false
	switch fn, _, _ := strings.Cut(q.Key, "|"); fn {
	case "pcscf":
		if a.P != nil {
			_, _, ok = a.P.EndCall(q.Key, rel, 4*time.Second)
		}
	case "scscf":
		if a.S != nil {
			_, _, ok = a.S.EndCall(q.Key, rel, 4*time.Second)
		}
	}
	if !ok {
		// No dialog to end (or another party ended it first): release the leg.
		a.Calls.End(q.Key, 200, rel.Text, rel.By)
	}
	a.Env.Emit("call.media_timeout", strings.SplitN(q.Key, "|", 2)[0], q.Key, "Call ended: "+rel.Text, nil)
}

// keepsCall reports whether the P-CSCF or the accounts function, whichever
// listens at l, has a leg of the call that a request belongs to.
func (a *App) keepsCall(l *transport.Listener, m *sip.Message) bool {
	switch {
	case a.P != nil && slices.Contains(a.P.Node.Listeners(), l):
		if a.P.PhonesAway() {
			// The node that has the address knows the phone, and tells it.
			a.P.EndedElsewhere(m)
			return false
		}
		return a.Calls.Has("pcscf", m.CallID())
	case a.A != nil && a.A.Node != nil && slices.Contains(a.A.Node.Listeners(), l):
		return a.Calls.Has("accounts", m.CallID())
	}
	return false
}

// recordingWithoutCall says where the recording of a call is that has come to this
// node with its audio alone: no call record here will name it.
func (a *App) recordingWithoutCall(key string, parts []media.RecordingPart) {
	files := make([]string, len(parts))
	for i, p := range parts {
		files[i] = p.File + " at " + p.Node
	}
	a.Log.Info("recording of a call that has no record here", "call", key, "files", files)
	a.Env.Emit("call.recording", strings.SplitN(key, "|", 2)[0], key, "This call has no record at this node. It was recorded in "+strings.Join(files, ", "), nil)
}

// endMovedCall ends a leg of this node whose media another node has carried
// since the leg's floating address moved there, now that that node has let go of
// the media: nothing came from either party any more. A phone's hang-up goes to
// the address, and the node there does not know the call. This one does, and
// tells whoever is left. Legs of the S-CSCF are passed on by themselves
// (servingdialog.go). st is what the relay here has carried before.
func (a *App) endMovedCall(key string, st media.Stats) {
	rel := core.Release{Reason: `RELEASE_CAUSE;cause=2;text="RTP/RTCP time-out"`, Text: "Media ended at the node its address moved to", By: "media"}
	if st.Any() {
		a.Calls.Update(key, func(c *calls.Call) { c.MediaStats = &st })
	}
	switch fn, _, _ := strings.Cut(key, "|"); {
	case fn == "pcscf" && a.P != nil:
		_, _, _ = a.P.EndCall(key, rel, 4*time.Second)
	case fn == "accounts" && a.A != nil:
		_, _, _ = a.A.EndCall(key, rel, 4*time.Second)
	default:
		return
	}
	a.Calls.End(key, 200, rel.Text, rel.By) // if it could not tell anyone
}

// ErrReadOnly is returned when a change cannot be saved.
var ErrReadOnly = errors.New("configuration store is read-only")

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// utBackend lets the TAS's Ut server reach the HSS (AKA vectors for GBA
// bootstrapping, over Cx) and the registrar (whose identities a private
// identity holds).
func (a *App) utBackend() tas.UtBackend {
	return tas.UtBackend{
		Vector: func(ctx context.Context, impi string) ([]byte, []byte, []byte, []byte, error) {
			if a.S == nil {
				return nil, nil, nil, nil, fmt.Errorf("no S-CSCF to reach the HSS")
			}
			impu := "sip:" + impi
			if ids := a.S.Reg.ByIMPI(impi); len(ids) > 0 {
				impu = ids[0]
			}
			maa, err := a.S.Cx.MAR(ctx, impi, impu, a.Env.Cfg().SCSCF.Name, "Digest-AKAv1-MD5", 1, nil)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			if !maa.Result.Success() || len(maa.Items) == 0 {
				return nil, nil, nil, nil, fmt.Errorf("HSS: %s", maa.Result.String())
			}
			it := maa.Items[0]
			return it.Authenticate, it.Authorization, it.CK, it.IK, nil
		},
		Identities: func(impi string) []string {
			if a.S == nil {
				return nil
			}
			return a.S.Reg.ByIMPI(impi)
		},
		Resync: a.utResync,
	}
}
