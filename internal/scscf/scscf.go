// Package scscf is the Serving-CSCF (TS 24.229 §5.4): IMS AKA and SIP
// Digest registration against the HSS (Cx MAR/SAR), the registrar, the
// reg event package, third-party registration and iFC based service control
// (ISC with ODI), originating and terminating session routing, trunk
// breakout with failover, voicemail diversion and Ro online charging.
package scscf

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cx"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ifc"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ro"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// SCSCF is the serving CSCF.
type SCSCF struct {
	*core.Env
	enum enumState // the ENUM resolver of the current configuration
	Node *proxy.Node
	Dia  *d.Node
	Cx   *cx.Client
	Ro   *ro.Client
	Reg  *registrar.Store

	// ActsFor decides, in a cluster, whether this node acts for a record
	// that expired (NOTIFY, SAR, third-party deregistration): one node
	// does. Nil means always.
	ActsFor func(rec *registrar.Record) bool
	// ReplicaDialog finds a call leg another node of a cluster set up (and
	// answered), so this node can carry the dialog on: for its owner, or in
	// its place when that node has gone.
	ReplicaDialog func(key string) (SharedLeg, bool)
	// StoppedTAS reports whether a Route entry names the TAS of a cluster
	// node that has stopped, at an address no other node's TAS has.
	StoppedTAS func(u *sip.URI) bool
	// LegChanged is told that what the cluster keeps of a leg this node owns
	// has changed since it was answered. It returns once the change is on its
	// way to the other nodes.
	LegChanged func(key string)
	// Adopted is told of a leg this node has taken over (not of a guest).
	Adopted func(leg SharedLeg)
	// OwnURI is where requests reach this core and no other, in a cluster: its
	// Server-Name leads to any core there ("": it leads here).
	OwnURI string
	// ExitsAt reports whether a core is known that holds this address and
	// takes requests to carriers from others (exit.go).
	ExitsAt func(at netip.AddrPort) bool
	// Floating reports whether an address is one that this core and others
	// take over from one another, and Held whether another has it now.
	Floating, Held func(ip netip.Addr) bool
	// UnknownBye is told of a hang-up that this node passes on although it
	// knows no leg of its call, with the keys the call's route stands for.
	UnknownBye func(keys []string, m *sip.Message)
	// PrepareCarrierHangup can replace the route to a recovered account
	// after checking the carrier's BYE against the account's release record.
	// On success it rewrites r.Out in place and returns the pinned local
	// next hop. On failure it leaves the request unchanged.
	PrepareCarrierHangup func(r *proxy.Request, key string) (proxy.Target, bool)
	// MayCharge reports whether this node may report the use of a charged
	// call, or cut it off, without a party's hang-up. adopted says that it
	// has taken the call over from a node that may still go on. Nil means
	// always.
	MayCharge func(adopted bool) bool
	// CreditSettle replaces creditSettle in tests.
	CreditSettle time.Duration

	restoreMu   sync.Mutex
	restoreLast map[string]time.Time

	auth     *authCache
	odi      *odiTable
	lateAcks lateAckBook
	trunks   *trunkManager
	stop     chan struct{}
	once     sync.Once

	// outsideWarned is when a request from outside the core was last
	// logged as refused (refuseOutside), in Unix nanoseconds.
	outsideWarned atomic.Int64
	// hopWarned is the same for a subsequent request refused by dialogHop.
	hopWarned atomic.Int64
	// lanWarned is the same for one refused for a host of the core's
	// networks that is not the core's (noteLAN).
	lanWarned atomic.Int64
	// vmWarned is the voicemail URI last logged as no URI.
	vmWarned atomic.Pointer[string]
	// hostAddrs are this host's addresses, which are this node's when a
	// listener is bound to an unspecified address (listenersAt).
	hostAddrs hostAddrs
	// trunkEnds are the addresses the trunks' names resolve to, which are
	// the carriers' (trunkHas), looked up by watchTrunkEnds.
	trunkEnds trunkEnds
}

// New creates the S-CSCF. dia is its Diameter node (Cx, optionally Ro).
func New(env *core.Env, dia *d.Node) *SCSCF {
	s := &SCSCF{Env: env, Dia: dia, Reg: registrar.New(), auth: newAuthCache(), odi: newODITable(), stop: make(chan struct{})}
	cfg := env.Cfg()
	if cfg.SCSCF.ServingRestoration {
		s.Reg.EnableServingRestoration()
	}
	s.Cx = &cx.Client{Node: dia, Open5GS280Domain: env.Open5GS280Domain, DestRealm: cfg.SCSCF.HSSRealm, DestHost: cfg.SCSCF.HSSHost}
	s.Ro = &ro.Client{Node: dia, DestRealm: cfg.SCSCF.Charging.OCSRealm, DestHost: cfg.SCSCF.Charging.OCSHost}
	s.ServeDiameter(dia)
	s.trunks = newTrunkManager(s)
	return s
}

// ServeDiameter installs the S-CSCF's Diameter handlers on a node.
func (s *SCSCF) ServeDiameter(n *d.Node) {
	n.Advertise(ro.App)
	cx.Serve(n, cx.Handlers{OnRTR: s.onRTR, OnPPR: s.onPPR})
}

// Name implements proxy.Function.
func (s *SCSCF) Name() string { return "scscf" }

// Reconfigure applies a new configuration generation.
func (s *SCSCF) Reconfigure(c *config.Config) {
	s.Cx.DestRealm, s.Cx.DestHost = c.SCSCF.HSSRealm, c.SCSCF.HSSHost
	s.Ro.DestRealm, s.Ro.DestHost = c.SCSCF.Charging.OCSRealm, c.SCSCF.Charging.OCSHost
	s.trunks.reconfigure(c)
	// The trunks, or what the hosts table resolves their names to, may
	// have changed.
	s.trunkEnds.reload()
}

// NodeConfig derives proxy settings.
func NodeConfig(c *config.Config) proxy.NodeConfig {
	aliases := append([]string(nil), c.SCSCF.Aliases...)
	for _, name := range c.Accounts.CarrierIngressListeners {
		if l, ok := c.ListenerByName(name); ok {
			aliases = append(aliases, l.Address)
			if l.Advertise != "" {
				if ap, err := netip.ParseAddrPort(l.Address); err == nil {
					aliases = append(aliases, sip.HostPort(l.Advertise, int(ap.Port())))
				}
			}
		}
	}
	if u, err := sip.ParseURI(c.SCSCF.Name); err == nil {
		aliases = append(aliases, sip.HostPort(u.Host, u.PortOrDefault()))
	}
	return proxy.NodeConfig{NoResponse: c.Timers.NoResponse.Duration, Ringing: c.Timers.Ringing.Duration, Aliases: aliases, Send100: true}
}

// Start runs background work: expiry, snapshots and trunk registrations.
func (s *SCSCF) Start(snapshotPath string) {
	if n, err := s.Reg.LoadFile(snapshotPath); err != nil {
		s.Log.Warn("registration snapshot not loaded", "err", err)
	} else if n > 0 {
		s.Log.Info("registrations restored from snapshot", "records", n)
		s.Emit("system.restore", "scscf", "", "Restored registrations from the last snapshot", map[string]any{"records": n})
	}
	go s.housekeeping(snapshotPath)
	safe.Go(s.Log, "trunk name lookups", func() { s.watchTrunkEnds(s.stop) })
	s.trunks.start()
}

// Stop saves state.
func (s *SCSCF) Stop(snapshotPath string) {
	s.once.Do(func() { close(s.stop) })
	s.trunks.stopAll()
	if err := s.Reg.SaveFile(snapshotPath, true); err != nil {
		s.Log.Warn("registration snapshot failed", "err", err)
	}
}

func (s *SCSCF) housekeeping(path string) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	lastSave := time.Now()
	for {
		select {
		case <-s.stop:
			return
		case now := <-tick.C:
			for _, ev := range s.Reg.Expire(now) {
				s.onExpired(ev)
			}
			s.auth.sweep(now)
			s.odi.sweep(now)
			s.lateAcks.sweep(now)
			if every := s.Cfg().Data.SnapshotEvery.Duration; now.Sub(lastSave) >= every {
				lastSave = now
				if err := s.Reg.SaveFile(path, false); err != nil {
					s.Log.Warn("registration snapshot failed", "err", err)
				}
			}
		}
	}
}

// serverName returns the configured Server-Name.
func (s *SCSCF) serverName() string { return s.Cfg().SCSCF.Name }

// selfHostPort returns host:port of the Server-Name for our own URIs.
func (s *SCSCF) selfHostPort() string {
	if u, err := sip.ParseURI(s.serverName()); err == nil {
		return sip.HostPort(u.Host, u.PortOrDefault())
	}
	if l := s.Node.DefaultListener(); l != nil {
		return sip.HostPort(l.Host(), l.Port())
	}
	return "scscf"
}

// selfURI builds one of our URIs with parameters.
func (s *SCSCF) selfURI(user, params string) string {
	u := "sip:"
	if user != "" {
		u += user + "@"
	}
	return u + s.selfHostPort() + ";lr" + params
}

// OnRequest implements proxy.Function.
func (s *SCSCF) OnRequest(r *proxy.Request) {
	m := r.In
	s.M.Requests.With("scscf", m.Method).Inc()
	switch {
	case m.Method == sip.MethodRegister:
		s.register(r)
	case r.IsInDialog():
		s.inDialog(r)
	case m.Method == sip.MethodSubscribe && strings.EqualFold(eventPackage(m), "reg") && s.servesRegTarget(r):
		s.subscribe(r)
	case m.Method == sip.MethodOptions && s.isForUs(r):
		resp := r.Response(200, "OK")
		resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrAllow, Value: "INVITE, ACK, CANCEL, BYE, OPTIONS, REGISTER, SUBSCRIBE, NOTIFY, PRACK, UPDATE, MESSAGE, INFO, REFER, PUBLISH"})
		r.Send(resp)
	case s.exitCall(r):
	default:
		s.session(r)
	}
}

// OnAck relays end-to-end ACKs along their route set: for a call leg this
// node tracks, and otherwise (a dialog set up before a restart) only from
// inside the core or from a carrier, as inDialog relays a BYE, and a
// carrier's only through this node's own entry (untrackedDialog). Where an
// ACK may go is decided as for other subsequent requests (dialogHop).
func (s *SCSCF) OnAck(a *proxy.Ack) {
	s.stripDialogAccount(a.In, a.Out, a.PoppedRoutes)
	if s.passAckToHolder(a) {
		return
	}
	leg := s.ackForTrunk(a)
	if leg == nil {
		leg = s.lateTrunkAck(a)
	}
	if leg == nil && (!s.fromCoreOrTrunk(a.In) || len(a.PoppedRoutes) == 0 && s.carrierSent(a.In)) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	t, code, reason := s.dialogHop(ctx, a.In, a.Out, a.PoppedRoutes, leg)
	if code != 0 {
		// An ACK has no response: it is dropped.
		s.refuseHop(a.In, code, reason)
		return
	}
	if err := a.Forward(t); err != nil {
		s.Log.Debug("ACK not relayed", "err", err)
	}
}

func eventPackage(m *sip.Message) string {
	ev := m.Get(sip.HdrEvent)
	if i := strings.IndexByte(ev, ';'); i >= 0 {
		ev = ev[:i]
	}
	return strings.TrimSpace(ev)
}

// isForUs reports whether the Request-URI addresses this S-CSCF itself.
func (s *SCSCF) isForUs(r *proxy.Request) bool {
	u, err := sip.ParseURI(r.Out.RequestURI)
	return err == nil && u.User == "" && s.Node.IsLocal(&u)
}

// isOriginating reports whether an initial request arrived on the
// originating side: through the Service-Route (user "orig" or ;orig) or
// returning from an AS with an originating ODI. Either is a marker that
// session believes only from the core.
func (s *SCSCF) isOriginating(r *proxy.Request) bool {
	for _, p := range r.PoppedRoutes {
		if p.URI.User == "orig" || p.URI.HasParam("orig") {
			return true
		}
		if tok, ok := p.URI.Param("odi"); ok {
			if st := s.odi.get(tok); st != nil {
				return st.SessionCase == ifc.Originating || st.SessionCase == ifc.OriginatingUnregistered
			}
		}
	}
	return false
}

// ---------------------------------------------------------------- HSS initiated

func (s *SCSCF) onRTR(ctx context.Context, rtr cx.RTR) error {
	var removed []*registrar.Record
	if len(rtr.IMPUs) > 0 {
		for _, u := range rtr.IMPUs {
			if rec, ok := s.Reg.Remove(u); ok {
				removed = append(removed, rec)
			}
		}
	} else {
		removed = s.Reg.RemoveByIMPI(rtr.IMPI)
	}
	for _, rec := range removed {
		s.notifyRecord(rec, "deactivated")
		s.Emit("reg.terminated", "scscf", rec.IMPU, "Network initiated deregistration by the HSS", map[string]any{"reason": rtr.ReasonInfo, "code": rtr.ReasonCode})
	}
	s.Log.Info("registration terminated by HSS", "impi", rtr.IMPI, "records", len(removed))
	return nil
}

func (s *SCSCF) onPPR(ctx context.Context, ppr cx.PPR) error {
	sub, err := ifc.Parse(ppr.UserData)
	if err != nil {
		return err
	}
	n := s.Reg.UpdateProfile(ppr.IMPI, ppr.UserData, sub)
	s.Emit("reg.profile", "scscf", ppr.IMPI, "Service profile updated by the HSS", map[string]any{"records": n})
	return nil
}

// servesRegTarget reports whether a reg event SUBSCRIBE targets a user
// registered here; it is then answered directly whichever side it came from.
func (s *SCSCF) servesRegTarget(r *proxy.Request) bool {
	target := ""
	if u, err := sip.ParseURI(r.Out.RequestURI); err == nil && u.IsSIP() && u.User != "" {
		target = u.AOR()
	} else if to, err := r.In.ToAddr(); err == nil {
		target = to.URI.AOR()
	}
	rec, ok := s.Reg.Get(target)
	return ok && rec.State == "registered"
}

// AdminDeregister removes a registration from the console: subscribers are
// told it was deactivated and the HSS gets an administrative SAR.
func (s *SCSCF) AdminDeregister(impu, who string) bool {
	rec, ok := s.Reg.Remove(impu)
	if !ok {
		return false
	}
	s.notifyRecord(rec, "deactivated")
	go s.sarAsync(rec.IMPI, rec.IMPU, cx.SATAdministrativeDereg)
	s.M.Registrations.With("scscf", "admin_deregistered").Inc()
	s.Emit("reg.admin", "scscf", rec.IMPU, "Deregistered from the console by "+who, nil)
	return true
}

// restorePCSCF asks the HSS to have a user's handset re-establish its IMS
// connection through a working P-CSCF (TS 23.380 §5.4, HSS-based P-CSCF
// restoration): the P-CSCF in its Path stopped answering. At most once
// every five minutes per user.
func (s *SCSCF) restorePCSCF(rec *registrar.Record, failed string) {
	if rec == nil || !config.On(s.Cfg().SCSCF.PCSCFRestoration) {
		return
	}
	s.restoreMu.Lock()
	if s.restoreLast == nil {
		s.restoreLast = map[string]time.Time{}
	}
	if last, ok := s.restoreLast[rec.IMPI]; ok && time.Since(last) < 5*time.Minute {
		s.restoreMu.Unlock()
		return
	}
	s.restoreLast[rec.IMPI] = time.Now()
	s.restoreMu.Unlock()
	ctx, cancel := s.Ctx(context.Background())
	defer cancel()
	start := time.Now()
	// Discover the serving HSS's support without changing its assignment.
	// The cluster can be delivering a registration made through a different HSS.
	probe, err := s.Cx.SAR(ctx, rec.IMPI, rec.IMPU, s.serverName(), cx.SATNoAssignment, true, false)
	if err != nil {
		s.DiameterDone("Cx", "SAR", start, "error")
		s.Log.Warn("P-CSCF restoration capability check failed", "err", err)
		return
	}
	s.DiameterDone("Cx", "SAR", start, probe.Result.String())
	if !probe.Result.Success() || !probe.PCSCFRestoration || probe.OriginHost == "" {
		s.Emit("reg.pcscf_restoration_unavailable", "scscf", rec.IMPU, "HSS capability discovery did not confirm P-CSCF restoration support",
			map[string]any{"result": probe.Result.String()})
		return
	}
	// This registrar represents one private identity per record. A shared
	// public identity needs the individual private registrations first.
	for _, impi := range probe.AssociatedIMPIs {
		if !strings.EqualFold(impi, rec.IMPI) {
			s.Emit("reg.pcscf_restoration_unavailable", "scscf", rec.IMPU, "Private registration states for this shared public identity are unavailable", nil)
			return
		}
	}
	current, ok := s.Reg.Get(rec.IMPU)
	if !ok || current.State != "registered" || !current.Updated.Equal(rec.Updated) {
		return // another UE REGISTER or deregistration won the race
	}
	hss := *s.Cx
	hss.DestHost = probe.OriginHost
	start = time.Now()
	saa, err := hss.SAR(ctx, rec.IMPI, rec.IMPU, s.serverName(), cx.SATUnregisteredUser, true, true)
	if err != nil {
		s.DiameterDone("Cx", "SAR", start, "error")
		s.Log.Warn("P-CSCF restoration request failed", "err", err)
		return
	}
	s.DiameterDone("Cx", "SAR", start, saa.Result.String())
	if !saa.Result.Success() || !saa.PCSCFRestoration {
		s.Emit("reg.pcscf_restoration_rejected", "scscf", rec.IMPU, "HSS did not confirm P-CSCF restoration",
			map[string]any{"pcscf": failed, "result": saa.Result.String()})
		return
	}
	if old, changed := s.Reg.UnregisterForRestoration(rec); changed {
		s.notifyRecord(old, "deactivated")
	}
	s.Emit("reg.pcscf_restoration", "scscf", rec.IMPU, "HSS accepted P-CSCF restoration following a terminating request",
		map[string]any{"pcscf": failed, "result": saa.Result.String()})
}
