package scscf

import (
	"context"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"errors"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ifc"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/routing"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// ---------------------------------------------------------------- ISC state

// iscState is kept while a request visits an application server; the ODI
// token in our Route brings it back (TS 24.229 §5.4.3.2/§5.4.3.3).
type iscState struct {
	SessionCase  int
	ServedUser   string
	LastPriority int
	Registered   bool
	// Builtin is set once the built-in TAS (tas.attach: all) has seen the
	// request; SentURI is the Request-URI as sent to the AS, to notice an
	// AS retargeting it (communication diversion).
	Builtin bool
	SentURI string
	// Account marks a SIP account (not an IMS subscriber) of this node.
	Account bool
	expires time.Time
}

type odiTable struct {
	mu sync.Mutex
	m  map[string]*iscState
}

func newODITable() *odiTable { return &odiTable{m: map[string]*iscState{}} }

func (t *odiTable) put(st iscState) string {
	tok := sip.NewTag()
	st.expires = time.Now().Add(5 * time.Minute)
	t.mu.Lock()
	t.m[tok] = &st
	t.mu.Unlock()
	return tok
}

func (t *odiTable) get(tok string) *iscState {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.m[tok]
}

func (t *odiTable) sweep(now time.Time) {
	t.mu.Lock()
	for k, v := range t.m {
		if now.After(v.expires) {
			delete(t.m, k)
		}
	}
	t.mu.Unlock()
}

func (s *SCSCF) odiState(r *proxy.Request) *iscState {
	for _, p := range r.PoppedRoutes {
		if tok, ok := p.URI.Param("odi"); ok {
			return s.odi.get(tok)
		}
	}
	return nil
}

// ---------------------------------------------------------------- dispatch

// session handles initial requests outside REGISTER and reg SUBSCRIBE.
func (s *SCSCF) session(r *proxy.Request) {
	if st := s.odiState(r); st != nil {
		if st.SessionCase == ifc.Originating || st.SessionCase == ifc.OriginatingUnregistered {
			s.originating(r, st)
		} else {
			s.terminating(r, st)
		}
		return
	}
	if s.isOriginating(r) {
		s.originating(r, nil)
		return
	}
	if t := s.inboundTrunk(r); t != nil {
		s.fromTrunk(r, t)
		return
	}
	s.terminating(r, nil)
}

func servedOriginating(m *sip.Message) string {
	if pai := m.First(sip.HdrPAssertedIdentity); pai != "" {
		if a, err := sip.ParseAddr(pai); err == nil {
			return sip.IdentityKey(a.URI.String())
		}
	}
	if a, err := m.FromAddr(); err == nil {
		return sip.IdentityKey(a.URI.String())
	}
	return ""
}

// toAS forwards the request to an application server with an ODI route back
// to us, applying the iFC default handling when the AS does not answer.
func (s *SCSCF) toAS(r *proxy.Request, f *ifc.IFC, st iscState, resume func(st *iscState)) {
	st.SentURI = r.Out.RequestURI
	tok := s.odi.put(st)
	asURI, err := sip.ParseURI(f.AS.ServerName)
	if err != nil {
		s.Log.Warn("iFC names an invalid application server", "as", f.AS.ServerName)
		if st.Builtin && (st.Account || r.Out.USSIInvite()) && st.SessionCase == ifc.Originating && r.In.Method == sip.MethodInvite {
			r.Reply(503, "Service Unavailable (account services)", nil)
			return
		}
		st.LastPriority = f.Priority
		resume(&st)
		return
	}
	asURI.SetParam("lr", "")
	sescase := "orig"
	if st.SessionCase == ifc.TerminatingRegistered || st.SessionCase == ifc.TerminatingUnregistered {
		sescase = "term"
	}
	regstate := "reg"
	if !st.Registered {
		regstate = "unreg"
	}
	r.Out.Set(sip.HdrPServedUser, "<"+st.ServedUser+">;sescase="+sescase+";regstate="+regstate)
	timeout := s.Cfg().SCSCF.ISC.Timeout.Duration
	_, err = r.Forward(proxy.Target{Routes: []string{"<" + asURI.String() + ">", "<" + s.selfURI("", ";odi="+tok) + ">"},
		RecordRoute: true, NoResponse: timeout})
	if err != nil {
		s.M.ISC.With("unreachable").Inc()
		if f.AS.DefaultHandling == 0 {
			st.LastPriority = f.Priority
			resume(&st)
			return
		}
		r.Reply(503, "Service Unavailable (application server unreachable)", nil)
		return
	}
	s.M.ISC.With("forwarded").Inc()
	r.OnFailure = func(best *sip.Message) bool {
		if best.StatusCode != 408 && (best.StatusCode < 500 || best.StatusCode > 599) {
			return false // the AS answered: its decision stands
		}
		if st.Builtin {
			// This node's own application server: a 5xx it sent is its
			// answer (a test line answering 503, no media ports left).
			// Only its silence is a failure.
			answered := false
			for _, b := range r.Branches() {
				answered = answered || (b.Final != nil && !b.Local)
			}
			if answered {
				return false
			}
		}
		if f.AS.DefaultHandling != 0 {
			s.M.ISC.With("failed_terminate").Inc()
			return false
		}
		s.M.ISC.With("failed_continue").Inc()
		s.Emit("isc.fail", "scscf", st.ServedUser, "Application server "+f.AS.ServerName+" did not answer; continuing (default handling)", nil)
		st.LastPriority = f.Priority
		resume(&st)
		return true
	}
}

// ---------------------------------------------------------------- originating

func (s *SCSCF) originating(r *proxy.Request, st *iscState) {
	// Emergency calls before anything else (the E-CSCF role).
	if st == nil && r.In.Method == sip.MethodInvite {
		if dialled, ok := s.emergencyDialled(r.Out.RequestURI); ok {
			s.emergency(r, dialled)
			return
		}
	}
	served := servedOriginating(r.Out)
	account := st != nil && st.Account
	if st != nil {
		served = st.ServedUser
	} else if num := s.VerifyAccount(r.In); num != "" {
		// A SIP account of this node, vouched for by the accounts function.
		account, served = true, "tel:+"+num
	}
	builtin := st != nil && st.Builtin
	if account {
		if st == nil && !s.chargeMessage(r, served) {
			return
		}
		if !builtin && s.builtinTAS(r, ifc.Originating, served, true, true, func(st *iscState) { s.originating(r, st) }) {
			return
		}
		r.Out.Del(core.HdrAccount)
		s.routeOriginating(r, nil, served)
		return
	}
	rec, ok := s.Reg.Get(served)
	if !ok || rec.State != "registered" {
		if r.In.Method == sip.MethodInvite {
			s.M.Sessions.With("scscf", "orig", "not_registered").Inc()
		}
		r.Reply(403, "Forbidden (originating user not registered)", nil)
		return
	}
	if rec.IsBarred(served) {
		r.Reply(403, "Forbidden (barred identity)", nil)
		return
	}
	if st == nil && r.In.Method != sip.MethodAck {
		// Before the iFCs are evaluated, so that they and the
		// application servers see the asserted service.
		s.assertService(r.Out)
	}
	if st == nil && !s.chargeMessage(r, served) {
		return
	}
	after := -1
	if st != nil {
		after = st.LastPriority
	}
	if !builtin && s.builtinTAS(r, ifc.Originating, served, true, false, func(st *iscState) { s.originating(r, st) }) {
		return
	}
	if !builtin && s.builtinSMS(r, served) {
		return
	}
	if s.Cfg().SCSCF.ISC.Enabled && r.In.Method != sip.MethodAck {
		if sub := rec.Subscription(); sub != nil {
			c := &ifc.Context{Msg: r.Out, SessionCase: ifc.Originating, Registered: true}
			if f := sub.Next(served, after, c); f != nil {
				s.toAS(r, f, iscState{SessionCase: ifc.Originating, ServedUser: served, LastPriority: f.Priority, Registered: true, Builtin: builtin},
					func(st *iscState) { s.originating(r, st) })
				return
			}
		}
	}
	s.routeOriginating(r, rec, served)
}

// builtinTAS sends a request through this node's TAS when it serves every
// subscriber (tas.attach: all), as an iFC evaluated before the HSS ones
// would: INVITEs in every session case, and the subscriber's own
// SUBSCRIBEs for message waiting and for diversion notifications.
func (s *SCSCF) builtinTAS(r *proxy.Request, sescase int, served string, registered, account bool, resume func(st *iscState)) bool {
	cfg := s.Cfg()
	if !cfg.TAS.Enabled || cfg.TAS.Attach != "all" || cfg.TAS.Name == "" {
		return false
	}
	switch r.In.Method {
	case sip.MethodInvite:
	case sip.MethodSubscribe:
		if ev := eventPackage(r.In); sescase != ifc.Originating || (ev != "message-summary" && ev != "comm-div-info") {
			return false
		}
	default:
		return false
	}
	f := &ifc.IFC{Priority: -1, AS: ifc.AppServer{ServerName: cfg.TAS.Name}}
	// The local TAS owns outbound barring and credit authorization. On
	// failure do not continue to a carrier without its policy decision.
	// Emergency INVITEs already took the separate route in originating.
	// A failed local USSI application must never turn into a voice call.
	if (account || r.Out.USSIInvite()) && sescase == ifc.Originating && r.In.Method == sip.MethodInvite {
		f.AS.DefaultHandling = 1
	}
	s.toAS(r, f, iscState{SessionCase: sescase, ServedUser: served, LastPriority: -1, Registered: registered, Builtin: true, Account: account}, resume)
	return true
}

// accountNumber is the SIP account a Request-URI addresses, or "".
func (s *SCSCF) accountNumber(ruri string) string {
	u, err := sip.ParseURI(ruri)
	if err != nil {
		return ""
	}
	num := u.Number()
	if num == "" {
		return ""
	}
	return s.AccountNumber(s.Routing().Nums.E164(num))
}

// accountTerminating serves a call for a SIP account: the application
// server's terminating services, then the accounts function, which finds
// the account's phones.
func (s *SCSCF) accountTerminating(r *proxy.Request, st *iscState, number string) {
	acc := s.Accounts()
	served := "tel:+" + number
	if st == nil || !st.Builtin {
		if s.builtinTAS(r, ifc.TerminatingRegistered, served, acc.Registered(number), true, func(st *iscState) { s.terminating(r, st) }) {
			return
		}
	}
	leg := s.trackLeg(r, "term", servedOriginating(r.Out), served)
	r.Out.Del(sip.HdrPServedUser)
	t := proxy.Target{Routes: []string{"<" + s.AccountURI(number) + ";lr>"}, RecordRoute: true, RRParams: ";term",
		Modify: func(m *sip.Message) { m.Set(core.HdrAccount, s.SignAccount(number, m.CallID())) }}
	s.forwardTracked(r, t, leg)
}

// retargeted routes a request whose Request-URI an AS changed while
// serving the called user (communication diversion): as an originating
// request on behalf of that (diverting) user, the originating-cdiv session
// case of TS 24.229 §5.4.3.3.
func (s *SCSCF) retargeted(r *proxy.Request, st *iscState) {
	served := st.ServedUser
	rec, ok := s.Reg.Get(served)
	if !ok {
		rec = s.unregisteredProfile(r, served)
	}
	s.M.ISC.With("retargeted").Inc()
	r.Out.Del(sip.HdrPServedUser)
	s.routeOriginating(r, rec, served)
}

// sameTarget compares two Request-URIs as addresses.
func sameTarget(a, b string) bool {
	ua, err1 := sip.ParseURI(a)
	ub, err2 := sip.ParseURI(b)
	if err1 != nil || err2 != nil {
		return strings.EqualFold(a, b)
	}
	if na, nb := ua.Number(), ub.Number(); na != "" && nb != "" {
		return strings.TrimPrefix(na, "+") == strings.TrimPrefix(nb, "+")
	}
	return strings.EqualFold(ua.AOR(), ub.AOR())
}

// assertService asserts the IMS communication service of an originating
// request (TS 24.229 §5.4.3.2 steps 1A and 1B, RFC 6050): the first
// service the UE asked for in P-Preferred-Service that the S-CSCF asserts
// for its users (scscf.asserted_services), else the first such service
// its g.3gpp.icsi-ref feature tag names. P-Preferred-Service never goes
// further; a request for a service not asserted here continues without
// one. A P-Asserted-Service that arrived with the request is replaced:
// on the originating side the S-CSCF is the one to assert it.
func (s *SCSCF) assertService(m *sip.Message) {
	allowed := s.Cfg().SCSCF.AssertedServices
	pick := func(candidates []string) string {
		for _, c := range candidates {
			for _, a := range allowed {
				if strings.EqualFold(c, a) {
					return a
				}
			}
		}
		return ""
	}
	svc := pick(sip.ServiceValues(m, sip.HdrPPreferredService))
	if svc == "" {
		svc = pick(sip.FeatureICSIs(m))
	}
	m.Del(sip.HdrPPreferredService)
	m.Del(sip.HdrPAssertedService)
	if svc != "" {
		m.Set(sip.HdrPAssertedService, svc)
	}
}

// stripInternal removes IMS-internal headers before a request leaves the
// trust domain.
func stripInternal(m *sip.Message) {
	for _, h := range []string{sip.HdrPServedUser, sip.HdrPAccessNetworkInfo, sip.HdrPVisitedNetworkID, sip.HdrPChargingFunctionAddresses,
		sip.HdrPChargingVector, sip.HdrPAssertedService, sip.HdrPPreferredService, sip.HdrPEarlyMedia, sip.HdrSecurityVerify, core.HdrAccount} {
		m.Del(h)
	}
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c == '+' && i == 0 || c == '*' || c == '#') {
			return false
		}
	}
	return true
}

// dialledNumber extracts the normalised number of a Request-URI, if any.
func (s *SCSCF) dialledNumber(u *sip.URI) string {
	cfg := s.Cfg()
	nums := s.Routing().Nums
	switch {
	case u.Scheme == "tel":
		return nums.E164(u.User)
	case u.IsSIP() && u.UserIsPhone():
		return nums.E164(strings.SplitN(u.User, ";", 2)[0])
	case u.IsSIP() && isDigits(u.User) && cfg.IsHomeDomain(u.Host):
		return nums.E164(u.User)
	}
	return ""
}

func (s *SCSCF) routeOriginating(r *proxy.Request, rec *registrar.Record, served string) {
	cfg := s.Cfg()
	ru, err := sip.ParseURI(r.Out.RequestURI)
	if err != nil {
		r.Reply(400, "Bad Request-URI", nil)
		return
	}
	rt := s.Routing()
	number := s.dialledNumber(&ru)
	src := netip.Addr{}
	if r.In.Recv != nil {
		src = r.In.Recv.Src.Addr()
	}
	q := &routing.Request{Direction: "originating", Method: r.In.Method, Number: number, From: served, Source: src}
	if acc := s.AccountNumber(number); acc != "" && number != "" {
		// A SIP account of this node: its terminating side is served here.
		r.Out.RequestURI = "tel:+" + acc
		s.terminating(r, nil)
		return
	}
	// A GRUU addresses a specific registered device independently of number routing.
	gruu := ru.IsSIP() && ru.HasParam("gr") && cfg.IsHomeDomain(ru.Host)
	class := routing.External
	if !gruu && number != "" {
		class = rt.Classify(r.In.Method, number)
		if code, reason := class.Rejection(); code != 0 {
			r.Reply(code, reason, nil)
			return
		}
	}
	leg := s.trackLeg(r, "orig", served, r.Out.RequestURI)
	// charged reports whether the call may go on after online charging
	// (when charging applies to it).
	charged := func(offnet bool, called string) bool {
		return !s.chargeable(r, offnet, nil) || s.chargeStart(r, leg, served, called)
	}
	switch {
	case gruu:
		// A GRUU names one device: keep the Request-URI as it is.
		if charged(false, ru.AOR()) {
			s.toHome(r, "", leg, q)
		}
	case class.Local():
		if charged(false, calledParty(number)) {
			home := q
			if class == routing.Owned {
				// A 404 from the HSS for an owned number must stay local.
				home = nil
			}
			s.toHome(r, "tel:+"+number, leg, home)
		}
	case number != "":
		if rn, npdi := portability(&ru, rt.Nums); npdi {
			// Number portability already looked up, by the caller's
			// network or an application server (RFC 4694).
			q.RoutingNumber, q.NPDI = rn, true
		} else if res, ok := s.enumLookup(r.Ctx, number); ok {
			eu, err := sip.ParseURI(res.URI)
			switch {
			case err != nil:
			case res.Service == "sip" && cfg.IsHomeDomain(eu.Host):
				if charged(false, calledParty(number)) {
					s.toHome(r, "tel:+"+number, leg, nil)
				}
				return
			case res.Service == "sip":
				// The number's own network takes it over IP.
				if charged(true, calledParty(number)) {
					stripInternal(r.Out)
					s.forwardTracked(r, proxy.Target{URI: res.URI, RecordRoute: true, RRParams: ";orig"}, leg)
				}
				return
			default:
				q.RoutingNumber, _ = portability(&eu, rt.Nums)
				q.NPDI = true
			}
		}
		d := rt.Decide(q)
		if d.Action == "none" {
			if charged(false, calledParty(number)) {
				s.toHome(r, "tel:+"+number, leg, q)
			}
			return
		}
		s.applyDecision(r, d, served, leg)
	case ru.IsSIP() && cfg.IsHomeDomain(ru.Host):
		if charged(false, ru.AOR()) {
			s.toHome(r, "", leg, q)
		}
	case ru.IsSIP():
		d := rt.Decide(q)
		if d.Action != "none" {
			s.applyDecision(r, d, served, leg)
			return
		}
		if !charged(true, ru.AOR()) {
			return
		}
		// Another SIP domain: route by DNS (RFC 3263).
		stripInternal(r.Out)
		s.forwardTracked(r, proxy.Target{RecordRoute: true, RRParams: ";orig"}, leg)
	default:
		r.Reply(416, "Unsupported URI Scheme", nil)
	}
}

// icscfHop returns the I-CSCF to reach users of the home network.
func (s *SCSCF) icscfHop() string {
	if h := s.Cfg().SCSCF.ICSCF; h != "" {
		return h
	}
	return "sip:" + s.Cfg().IMS.Domain
}

// toHome sends the request to the I-CSCF for terminating processing,
// falling back to the routing rules for numbers the HSS does not know.
func (s *SCSCF) toHome(r *proxy.Request, ruri string, leg string, q *routing.Request) {
	cfg := s.Cfg()
	t := proxy.Target{URI: ruri, NextHop: s.icscfHop(), RecordRoute: true, RRParams: ";orig"}
	if !s.forwardTracked(r, t, leg) {
		return
	}
	if cfg.Routing.FallbackToRules && q != nil && q.Number != "" {
		r.OnFailure = func(best *sip.Message) bool {
			if best.StatusCode != 404 && best.StatusCode != 604 {
				return false
			}
			d := s.Routing().Decide(q)
			if d.Action == "none" || d.Action == "onnet" {
				return false
			}
			s.applyDecision(r, d, q.From, leg)
			return true
		}
	}
}

// applyDecision carries out a routing rule.
func (s *SCSCF) applyDecision(r *proxy.Request, d routing.Decision, served, leg string) {
	switch d.Action {
	case "reject":
		reason := d.Reason
		if reason == "" {
			reason = sip.ReasonPhrase(d.Code)
		}
		// A direct routing rejection never calls forwardTracked. Close
		// its setup leg as we do for a failed outbound branch. A fallback
		// after a home lookup already has a watcher.
		if r.In.Method == sip.MethodInvite && r.OnDone == nil {
			s.watchLeg(r, leg)
		}
		r.Reply(d.Code, reason, nil)
	case "voicemail":
		s.toVoicemail(r, leg)
	case "onnet":
		if s.chargeable(r, false, d.Charge) && !s.chargeStart(r, leg, served, calledParty(d.Number)) {
			return
		}
		s.toHome(r, "tel:+"+d.Number, leg, &routing.Request{})
	default:
		if s.chargeable(r, true, d.Charge) && !s.chargeStart(r, leg, served, calledParty(d.Number)) {
			return
		}
		s.toTrunks(r, d, served, leg, 0)
	}
}

// ---------------------------------------------------------------- trunks

// trunkLeg is per-call state for a call leg on a trunk, used to translate
// identities and CSeq for in-dialog requests.
// TrunkLeg is a trunk call leg's header translation, shared with the
// rest of a cluster so another node can carry the dialog on.
type TrunkLeg = trunkLeg

type trunkLeg struct {
	Trunk      string
	OrigFrom   string // From as the caller sent it
	TrunkFrom  string // From as the trunk saw it
	CSeqOffset uint32
	FromTag    string
}

const maxTrunkAuth = 1

// toTrunks tries the decision's trunks in order (serial failover).
func (s *SCSCF) toTrunks(r *proxy.Request, d routing.Decision, served, leg string, start int) {
	cfg := s.Cfg()
	rt := s.Routing()
	if start == 0 && len(d.Trunks) > 1 && retryEligible(r, d, leg) {
		d.Trunks = s.trunks.preferReady(cfg, d.Trunks, r.Out, time.Now())
	}
	for i := start; i < len(d.Trunks); i++ {
		t := cfg.Trunk(d.Trunks[i])
		if t == nil || !t.Enabled {
			continue
		}
		st := rt.Trunk(t.ID)
		if st != nil && !d.Emergency && (t.MaxCalls > 0 && st.Active.Load() >= int64(t.MaxCalls) || !st.Healthy.Load()) {
			continue
		}
		next := i + 1
		if s.toTrunk(r, t, d, served, leg, func() bool {
			if next >= len(d.Trunks) {
				return false
			}
			s.Emit("trunk.failover", "scscf", t.ID, "Trunk "+t.Name+" failed; trying the next trunk", nil)
			s.toTrunks(r, d, served, leg, next)
			return true
		}) {
			return
		}
	}
	if r.Replied() == 0 {
		r.Reply(503, "Service Unavailable (no trunk available)", nil)
	}
}

// toTrunk sends the request to one trunk; failover runs when it fails.
func (s *SCSCF) toTrunk(r *proxy.Request, t *config.Trunk, d routing.Decision, served, leg string, failover func() bool) bool {
	nums := s.Routing().Nums
	dial := nums.Format(d.Number, t.DialFormat)
	addr := strings.TrimPrefix(strings.TrimPrefix(t.Address, "sip:"), "sips:")
	// Number portability (RFC 4694), as this carrier takes it.
	np := ""
	switch {
	case !d.NPDI:
	case t.NumberPortability == "parameters":
		dial += ";npdi"
		if d.RoutingNumber != "" {
			dial += ";rn=+" + d.RoutingNumber
		}
		np = ";user=phone"
	case t.NumberPortability == "replace" && d.RoutingNumber != "":
		dial = nums.Format(d.RoutingNumber, t.DialFormat)
	}
	ruri := "sip:" + dial + "@" + addr + np
	if tr := strings.ToLower(t.Transport); tr != "" && tr != "udp" {
		ruri += ";transport=" + tr
	}
	callerE164 := ""
	if u, err := sip.ParseURI(served); err == nil {
		callerE164 = nums.E164(u.Number())
	}
	if callerE164 == "" {
		if rec, ok := s.Reg.Get(served); ok {
			for _, impu := range rec.Implicit {
				if strings.HasPrefix(impu, "tel:+") {
					callerE164 = strings.TrimPrefix(impu, "tel:+")
					break
				}
			}
		}
	}
	cli := nums.Format(callerE164, t.CLIFormat)
	fromDomain := t.FromDomain
	if fromDomain == "" {
		fromDomain = strings.Split(addr, ":")[0]
	}
	// Emergency calls always present the caller's number.
	privacy := sip.Withheld(r.In) && !d.Emergency
	tl := &trunkLeg{Trunk: t.ID, OrigFrom: r.In.Get(sip.HdrFrom), FromTag: r.In.FromTag()}
	body := r.Out.SDP()
	if len(t.Codecs) > 0 && len(body) > 0 && !t.Transcode {
		filtered, ok := filterCodecs(body, t.Codecs)
		if !ok {
			r.Reply(488, "Not Acceptable Here (no codec allowed on "+t.Name+")", nil)
			return true
		}
		body = filtered
	}
	// Media towards the carrier: the network side is the relay's "core"
	// interface, the carrier side "external". A failover to the next trunk
	// keeps the leg's anchoring.
	var ml *core.MediaLeg
	lateOffer := len(body) == 0
	if t.AnchorMedia && r.In.Method == sip.MethodInvite {
		if ml = s.MediaLegOf(leg); ml == nil {
			o := core.MediaOptions{CallerIface: "core", CalleeIface: "external", EarlyRingback: t.EarlyRingback, Record: d.Record}
			if t.Transcode {
				o.Transcode, o.CalleeCodecs = true, t.Codecs
			}
			ml = s.AnchorLeg(s.Cfg().SCSCF.Media, leg, r.In.CallID(), r.In.FromTag(), o)
		}
		if ml != nil {
			if !lateOffer {
				ctx, cancel := context.WithTimeout(r.Ctx, 2*time.Second)
				out, err := ml.Pass(ctx, core.SDPOffer, true, r.In.FromTag(), body)
				cancel()
				if errors.Is(err, media.ErrNoCodec) {
					r.Reply(488, "Not Acceptable Here (no codec "+t.Name+" accepts, even transcoded)", nil)
					return true
				}
				if err != nil {
					s.Log.Warn("media anchor offer failed", "trunk", t.ID, "err", err)
				}
				body = out
			}
		}
	}
	authTries := 0
	var lastChallenge *sip.Message
	build := func(m *sip.Message) {
		stripInternal(m)
		m.Del(sip.HdrRoute)
		if len(body) > 0 {
			m.SetSDP(body)
		}
		// A carrier or media server does not do the IMS's security
		// agreement or preconditions: 420 (Bad Extension) otherwise.
		sip.ToPlainSIP(m)
		from, err := sip.ParseAddr(tl.OrigFrom)
		if err == nil {
			if privacy && t.PrivacyMode == "anonymous" {
				from.Display = "Anonymous"
				from.URI = sip.MustURI("sip:anonymous@anonymous.invalid")
			} else if cli != "" {
				from.URI = sip.MustURI("sip:" + cli + "@" + fromDomain)
			}
			tl.TrunkFrom = from.String()
			m.Set(sip.HdrFrom, tl.TrunkFrom)
		}
		if to, err := sip.ParseAddr(m.Get(sip.HdrTo)); err == nil {
			to.URI = sip.MustURI("sip:" + dial + "@" + strings.Split(addr, ":")[0])
			m.Set(sip.HdrTo, to.String())
		}
		m.Del(sip.HdrPAssertedIdentity)
		if t.PAI && cli != "" {
			m.Set(sip.HdrPAssertedIdentity, "<sip:"+nums.Format(callerE164, "plus")+"@"+fromDomain+";user=phone>")
		}
		// A caller who withholds their number: the carrier is told so in
		// the one form carriers agree on, unless this one takes none.
		m.Del(sip.HdrPrivacy)
		if privacy && t.PrivacyMode != "off" {
			m.Set(sip.HdrPrivacy, "id")
		}
		vars := strings.NewReplacer("{caller}", callerE164, "{number}", d.Number)
		applyHeaders(m, t.Headers, vars)
		applyHeaders(m, d.Headers, vars)
		if lastChallenge != nil {
			if hdr, val := digestFor(lastChallenge, t, m.Method, ruri); hdr != "" {
				m.Set(hdr, val)
				if num, meth, ok := m.CSeq(); ok {
					m.Set(sip.HdrCSeq, strconv.FormatUint(uint64(num)+uint64(authTries), 10)+" "+meth)
				}
				tl.CSeqOffset = uint32(authTries)
			}
		}
	}
	target := proxy.Target{URI: ruri, RecordRoute: true, RRParams: ";trunk=" + t.ID, Proto: strings.ToUpper(t.Transport), Modify: build, Data: tl,
		Hide: t.TopologyHiding, ExternalDown: true}
	if l := s.trunkListener(t); l != nil {
		target.Listener = l
	}
	st := s.Routing().Trunk(t.ID)
	if ov := s.Node.E.Overload.Load(); ov != nil && ov.Holding(r, target) {
		// This carrier asked for fewer requests (RFC 7339) and this call
		// is one of those held back from it: the next carrier, if there
		// is one, takes it.
		s.Emit("trunk.overload", "scscf", t.ID, "Trunk "+t.Name+" asked for fewer calls; trying the next trunk", nil)
		return false
	}
	if !s.forwardTracked(r, target, leg) {
		return false
	}
	// A failed branch must give back its call slot as soon as the
	// request moves on. The successful branch can outlive it by hours.
	// A concurrent CANCEL or BYE may already have released the leg.
	var releaseSlot func()
	if st != nil {
		st.Total.Add(1)
		if r.In.Method == sip.MethodInvite {
			st.Active.Add(1)
			releaseSlot = sync.OnceFunc(func() { st.Active.Add(-1) })
			if !s.Calls.OnCleanup(leg, func(*calls.Call) { releaseSlot() }) {
				releaseSlot()
			}
		}
	}
	s.Calls.Update(leg, func(c *calls.Call) {
		c.Trunk = t.ID
		c.Data["trunk"] = tl
	})
	heard := false // the carrier has described media to hear before the answer
	prevReply := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if b.Data != tl {
			if prevReply != nil {
				return prevReply(b, resp)
			}
			return true
		}
		// Match the actual carrier branch, never the proxy's best failure
		// (which may have been returned by an earlier trunk).
		if resp.StatusCode == 503 && !b.Local && retryEligible(r, d, leg) {
			if delay := trunkRetryAfter(resp); delay > 0 && s.trunks.deferTrunk(t, time.Now().Add(delay)) {
				s.Emit("trunk.retry_after", "scscf", t.ID, "Trunk "+t.Name+" requested a pause; preferring alternate trunks", map[string]any{"seconds": int(delay / time.Second)})
			}
		}
		if c := resp.StatusCode; c > 100 && c < 200 && r.In.Method == sip.MethodInvite {
			carrierEarlyMedia(r.In, t, resp, &heard)
		}
		if resp.StatusCode/100 == 2 && r.In.Method == sip.MethodInvite {
			s.KeepDialog(leg, r, b, resp, nil) // the trunk's view, before the caller's is restored
			if ml != nil {
				ml.Answered()
			}
		}
		// Restore the caller's own From in responses, undo the auth CSeq
		// bump, and anchor the answer's media.
		resp.Set(sip.HdrFrom, tl.OrigFrom)
		if tl.CSeqOffset > 0 {
			if num, meth, ok := resp.CSeq(); ok {
				resp.Set(sip.HdrCSeq, strconv.FormatUint(uint64(num-tl.CSeqOffset), 10)+" "+meth)
			}
		}
		if ml != nil && core.HasSDP(resp) && resp.StatusCode < 300 {
			kind := core.SDPAnswer
			if lateOffer {
				kind = core.SDPOffer
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			b, _ := ml.Pass(ctx, core.KindOf(kind, resp), false, resp.ToTag(), resp.SDP())
			resp.SetSDP(b)
			cancel()
		}
		if prevReply != nil {
			return prevReply(b, resp)
		}
		return true
	}
	r.OnFailure = func(best *sip.Message) bool {
		code := best.StatusCode
		if (code == 401 || code == 407) && t.Username != "" && authTries < maxTrunkAuth {
			authTries++
			lastChallenge = best
			if _, err := r.Forward(target); err == nil {
				return true
			}
		}
		if releaseSlot != nil {
			releaseSlot()
		}
		if st != nil && (code == 408 || code >= 500) {
			st.Failed.Add(1)
		}
		if code == 408 || code == 503 || code == 500 || code == 502 || code == 504 || code == 480 {
			return failover()
		}
		return false
	}
	return true
}

// carrierEarlyMedia settles, for a provisional response from a carrier,
// whether the caller is to play what the carrier sends before the answer
// (RFC 5009; TS 24.628 §4.7.2.1). Carriers ring with a 183 and their own
// audio and never send a 180. A VoLTE handset plays network audio before
// the answer only when P-Early-Media authorises it, and makes no ringing
// of its own without a 180: unless it is told, its user hears nothing
// until the call is answered. The carrier is outside the trust domain, so
// its own header is never passed on; the network's word replaces it.
// heard remembers that the carrier has described its media, so a later
// 180 without a description keeps the audio authorised.
func carrierEarlyMedia(inv *sip.Message, t *config.Trunk, resp *sip.Message, heard *bool) {
	resp.Del(sip.HdrPEarlyMedia)
	if core.HasSDP(resp) {
		*heard = true
	}
	if *heard && config.On(t.EarlyMedia) && inv.HasOption(sip.HdrPEarlyMedia, "supported") {
		resp.Set(sip.HdrPEarlyMedia, "sendrecv")
	}
}

// trunkListener returns the listener a trunk is pinned to, if any.
func (s *SCSCF) trunkListener(t *config.Trunk) *transport.Listener {
	if t.Listener == "" {
		return nil
	}
	for _, l := range s.Node.Listeners() {
		if l.Cfg.Name == t.Listener {
			return l
		}
	}
	return nil
}

// filterCodecs keeps only the allowed audio codecs (plus DTMF and CN).
func filterCodecs(body []byte, allowed []string) ([]byte, bool) {
	sess, err := sdp.Parse(body)
	if err != nil {
		return body, true
	}
	anyAudio := false
	for _, m := range sess.Media {
		if m.Type != "audio" || m.Port == 0 {
			continue
		}
		if m.KeepOnly(allowed, true) > 0 {
			anyAudio = true
		} else {
			m.Port = 0
		}
	}
	if !anyAudio {
		return nil, false
	}
	return sess.Bytes(), true
}

// applyHeaders runs add/set/remove operations. In values, {caller} is the
// caller's number and {number} the dialled one (E.164 without '+'), for
// an application server that takes them in headers of its own; a header
// whose value would carry an empty placeholder is left out.
func applyHeaders(m *sip.Message, ops []config.HeaderOp, vars ...*strings.Replacer) {
	for _, op := range ops {
		name := sip.CanonicalName(op.Name)
		val := op.Value
		if len(vars) > 0 && vars[0] != nil && strings.Contains(val, "{") {
			if strings.Contains(val, "{caller}") && vars[0].Replace("{caller}") == "" ||
				strings.Contains(val, "{number}") && vars[0].Replace("{number}") == "" {
				m.Del(name)
				continue
			}
			val = vars[0].Replace(val)
		}
		switch op.Op {
		case "remove":
			m.Del(name)
		case "set":
			m.Set(name, val)
		case "add":
			m.Add(name, val)
		}
	}
}

// digestFor answers a trunk's challenge (Kamailio uac_auth).
func digestFor(ch *sip.Message, t *config.Trunk, method, uri string) (string, string) {
	hdr, resp := sip.HdrWWWAuthenticate, sip.HdrAuthorization
	if ch.StatusCode == 407 {
		hdr, resp = sip.HdrProxyAuthenticate, sip.HdrProxyAuthorization
	}
	a, err := sip.ParseAuth(ch.Get(hdr))
	if err != nil || !strings.EqualFold(a.Scheme, "Digest") {
		return "", ""
	}
	user := t.AuthUser
	if user == "" {
		user = t.Username
	}
	realm := a.Get("realm")
	alg := a.Get("algorithm")
	if alg == "" {
		alg = "MD5"
	}
	h := sip.DigestHash(alg)
	ha1 := sip.DigestHA1(h, user, realm, t.Password)
	cred := sip.Auth{Scheme: "Digest"}
	cred.Set("username", user, true)
	cred.Set("realm", realm, true)
	cred.Set("nonce", a.Get("nonce"), true)
	cred.Set("uri", uri, true)
	qop := ""
	if q := a.Get("qop"); q != "" {
		for _, x := range strings.Split(q, ",") {
			if strings.TrimSpace(x) == "auth" {
				qop = "auth"
			}
		}
	}
	nc, cnonce := "00000001", sip.NewTag()
	cred.Set("response", sip.DigestResponse(h, ha1, method, uri, a.Get("nonce"), nc, cnonce, qop, nil), true)
	cred.Set("algorithm", alg, false)
	if qop != "" {
		cred.Set("qop", qop, false)
		cred.Set("nc", nc, false)
		cred.Set("cnonce", cnonce, true)
	}
	if op := a.Get("opaque"); op != "" {
		cred.Set("opaque", op, true)
	}
	return resp, cred.String()
}

// ---------------------------------------------------------------- terminating

func (s *SCSCF) terminating(r *proxy.Request, st *iscState) {
	if st != nil && st.SentURI != "" && !sameTarget(r.Out.RequestURI, st.SentURI) {
		s.retargeted(r, st)
		return
	}
	if num := s.accountNumber(r.Out.RequestURI); num != "" {
		s.accountTerminating(r, st, num)
		return
	}
	ru, err := sip.ParseURI(r.Out.RequestURI)
	if err != nil {
		r.Reply(400, "Bad Request-URI", nil)
		return
	}
	// Identify user=phone before dropping URI parameters. The actual
	// Request-URI (including any GRUU) is still used for delivery.
	served := sip.IdentityKey(ru.String())
	if st != nil {
		served = st.ServedUser
	} else if tok, ok := tempGRUU(&ru); ok {
		// A temporary GRUU: this S-CSCF gave it out (no HSS involved).
		trec, _, found := s.Reg.ByTempGRUU(tok)
		if !found {
			r.Reply(480, "Temporarily Unavailable (unknown GRUU)", nil)
			return
		}
		served = trec.IMPU
	}
	rec, ok := s.Reg.Get(served)
	if !ok {
		// Not registered here: fetch the profile for unregistered services
		// (SAR UNREGISTERED_USER) so iFCs such as voicemail still apply.
		rec = s.unregisteredProfile(r, served)
		if rec == nil {
			if r.In.Method == sip.MethodInvite {
				s.M.Sessions.With("scscf", "term", "unknown").Inc()
				leg := s.trackLeg(r, "term", servedOriginating(r.Out), served)
				if s.voicemailOn("unavailable") {
					s.toVoicemail(r, leg)
					return
				}
				// No outgoing branch will install watchLeg for this local 480.
				s.Calls.End(leg, 480, "Subscriber profile unavailable", "network")
			}
			r.Reply(480, "Temporarily Unavailable", nil)
			return
		}
	}
	registered := rec.State == "registered"
	after := -1
	if st != nil {
		after = st.LastPriority
	}
	sescase := ifc.TerminatingRegistered
	if !registered {
		sescase = ifc.TerminatingUnregistered
	}
	builtin := st != nil && st.Builtin
	if !builtin && s.builtinTAS(r, sescase, served, registered, false, func(st *iscState) { s.terminating(r, st) }) {
		return
	}
	if s.Cfg().SCSCF.ISC.Enabled {
		if sub := rec.Subscription(); sub != nil {
			c := &ifc.Context{Msg: r.Out, SessionCase: sescase, Registered: registered}
			if f := sub.Next(served, after, c); f != nil {
				s.toAS(r, f, iscState{SessionCase: sescase, ServedUser: served, LastPriority: f.Priority, Registered: registered, Builtin: builtin},
					func(st *iscState) { s.terminating(r, st) })
				return
			}
		}
	}
	s.deliver(r, served)
}

// unregisteredProfile asks the HSS for an unregistered user's profile.
func (s *SCSCF) unregisteredProfile(r *proxy.Request, impu string) *registrar.Record {
	ctx, cancel := s.Ctx(r.Ctx)
	defer cancel()
	start := time.Now()
	saa, err := s.Cx.SAR(ctx, "", impu, s.serverName(), 3, false, false) // UNREGISTERED_USER
	if err != nil {
		s.DiameterDone("Cx", "SAR", start, "error")
		return nil
	}
	s.DiameterDone("Cx", "SAR", start, saa.Result.String())
	if !saa.Result.Success() || len(saa.UserData) == 0 {
		return nil
	}
	sub, err := ifc.Parse(saa.UserData)
	if err != nil {
		return nil
	}
	return s.Reg.SetUnregistered(impu, saa.IMPI, saa.UserData, sub)
}

// deliver forks to the user's contacts through their Path (P-CSCF).
func (s *SCSCF) deliver(r *proxy.Request, served string) {
	lookup := s.Reg.Contacts
	if r.In.Method == sip.MethodInvite {
		lookup = s.Reg.InviteContacts
	}
	contacts, rec, ok := lookup(served)
	caller := servedOriginating(r.Out)
	leg := s.trackLeg(r, "term", caller, served)
	if !ok || len(contacts) == 0 {
		if r.In.Method == sip.MethodInvite {
			s.M.Sessions.With("scscf", "term", "unavailable").Inc()
		}
		if r.In.Method == sip.MethodInvite && s.voicemailOn("unavailable") {
			s.toVoicemail(r, leg)
			return
		}
		r.Reply(480, "Temporarily Unavailable", nil)
		s.Calls.End(leg, 480, "Not registered", "network")
		return
	}
	// A GRUU addresses one instance of the user's devices (RFC 5627).
	if ru, err := sip.ParseURI(r.Out.RequestURI); err == nil {
		if gr, isGRUU := ru.Param("gr"); isGRUU {
			tok, _ := tempGRUU(&ru)
			var only []registrar.Contact
			for _, c := range contacts {
				if gr != "" && instanceID(c.Instance) == strings.Trim(gr, `"<>`) || gr == "" && tok != "" && c.TempGRUU == tok {
					only = append(only, c)
				}
			}
			if len(only) == 0 {
				r.Reply(480, "Temporarily Unavailable (that device is not registered)", nil)
				s.Calls.End(leg, 480, "GRUU instance not registered", "network")
				return
			}
			contacts = only
		}
	}
	// Caller preferences: an SMS goes only to devices registered as able
	// to take SMS over IP.
	if only := preferred(r.Out, contacts); len(only) < len(contacts) {
		if len(only) == 0 {
			r.Reply(480, "Temporarily Unavailable (no device accepts this request)", nil)
			s.Calls.End(leg, 480, "No contact matches the caller preferences", "network")
			return
		}
		contacts = only
	}
	r.Out.Set(sip.HdrPCalledPartyID, "<"+r.Out.RequestURI+">")
	r.Out.Del(sip.HdrPServedUser)
	plan, valid := planContacts(r.Out, contacts)
	if !valid {
		r.Reply(400, "Invalid Max-Breadth", nil)
		s.Calls.End(leg, 400, "Invalid Max-Breadth", "network")
		return
	}
	if code := plan.start(r); code != 0 {
		r.Reply(code, "", nil)
		s.Calls.End(leg, code, sip.ReasonPhrase(code), "network")
		return
	}
	s.watchLeg(r, leg)
	if r.In.Method == sip.MethodInvite {
		var timer *time.Timer
		if s.voicemailOn("no-answer") {
			// One deadline across all devices. A failed branch must not
			// disable it while peers or later groups are still ringing.
			delay := s.Cfg().Routing.Voicemail.NoAnswer.Duration
			plan.deadline = time.Now().Add(delay)
			timer = r.AfterFunc(delay, func() {
				if !plan.stopped && r.MayFork() {
					plan.remaining = nil
					r.CancelBranches()
				}
			})
			s.Calls.OnCleanup(leg, func(*calls.Call) { timer.Stop() })
		}
		prev := r.OnReply
		r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
			if timer != nil && (resp.StatusCode/100 == 2 || resp.StatusCode/100 == 6) {
				timer.Stop()
			}
			if code := resp.StatusCode; code >= 300 && !retryContact(code) {
				plan.remaining = nil
				if code/100 == 6 {
					// A global failure ends the search, including peers
					// still ringing. A crossing successful answer may win.
					plan.stopped = true
					r.CancelBranches()
				}
			}
			return prev == nil || prev(b, resp)
		}
	}
	r.OnFailure = func(best *sip.Message) bool {
		if plan.stopped || best.StatusCode/100 == 6 {
			return false
		}
		if !r.MayFork() {
			r.Reply(487, "", nil)
			return true
		}
		if len(plan.remaining) > 0 && !plan.timedOut() {
			if current, ok := s.Reg.Get(served); ok && current.IMPI == rec.IMPI {
				plan.retainCurrent(current)
				switch code := plan.start(r); code {
				case 0:
					return true
				case 440, 487:
					r.Reply(code, "", nil)
					return true
				}
			}
		}
		plan.stopped = true // a queued no-answer timer cannot cancel voicemail
		// The P-CSCF on the way to the handset did not answer at all.
		if path := failedRegistrationPath(rec, r.Branches()); path != "" {
			go s.restorePCSCF(rec, path)
		}
		if r.In.Method != sip.MethodInvite {
			return false // voicemail takes calls only
		}
		code := best.StatusCode
		switch {
		case plan.timedOut() && s.voicemailOn("no-answer"),
			code == 486 && s.voicemailOn("busy"),
			(code == 408 || code == 480 || code == 487 && !r.Cancelled()) && s.voicemailOn("no-answer"),
			code >= 500 && s.voicemailOn("unavailable"):
			s.toVoicemail(r, leg)
			return true
		}
		return false
	}
}

// A reachable P-CSCF can return an error because the UE is unreachable.
// Declare a P-CSCF failure only if every tried branch saw no SIP response
// and every live registration uses that same Path, including contacts that
// caller preferences or a GRUU excluded (TS 23.380 clause 5.4.2).
func failedRegistrationPath(rec *registrar.Record, branches []*proxy.Branch) string {
	if len(branches) == 0 || len(rec.Contacts) == 0 || len(rec.Contacts[0].Path) == 0 {
		return ""
	}
	path := rec.Contacts[0].Path[0]
	for _, c := range rec.Contacts {
		if c.Expires.After(time.Now()) && (len(c.Path) == 0 || c.Path[0] != path) {
			return ""
		}
	}
	for _, b := range branches {
		if !b.Local || b.Final == nil || (b.Final.StatusCode != 408 && b.Final.StatusCode != 503) ||
			b.CT == nil || b.CT.Got1xx() {
			return ""
		}
		if route := b.Req.First(sip.HdrRoute); route != path && route != forkRoute(path) {
			return ""
		}
	}
	return path
}

// ---------------------------------------------------------------- voicemail

func (s *SCSCF) voicemailOn(cond string) bool {
	vm := s.Cfg().Routing.Voicemail
	if !vm.Enabled || vm.URI == "" {
		return false
	}
	for _, c := range vm.On {
		if c == cond {
			return true
		}
	}
	return false
}

// toVoicemail diverts the call to the voicemail platform, keeping the
// original target in History-Info / Diversion for the mailbox selection.
func (s *SCSCF) toVoicemail(r *proxy.Request, leg string) {
	vm := s.Cfg().Routing.Voicemail
	orig := r.Out.RequestURI
	t := proxy.Target{URI: vm.URI, RecordRoute: true, RRParams: ";vm", CanSend: r.MayFork}
	if vm.Trunk != "" {
		if tr := s.Cfg().Trunk(vm.Trunk); tr != nil {
			t.NextHop = "sip:" + strings.TrimPrefix(tr.Address, "sip:")
		}
	}
	t.Modify = func(m *sip.Message) {
		stripInternal(m)
		sip.ToPlainSIP(m)
		m.Del(sip.HdrRoute)
		m.Set(sip.HdrDiversion, "<"+orig+">;reason=unconditional;counter=1")
		m.Add(sip.HdrHistoryInfo, "<"+orig+">;index=1")
	}
	r.OnFailure = nil
	if _, err := r.Forward(t); err != nil {
		if errors.Is(err, proxy.ErrCancelled) {
			r.Reply(487, "", nil)
			s.Calls.End(leg, 487, sip.ReasonPhrase(487), "network")
			return
		}
		r.Reply(480, "Temporarily Unavailable", nil)
		s.Calls.End(leg, 480, "Voicemail unreachable", "network")
		return
	}
	s.Emit("call.voicemail", "scscf", orig, "Call diverted to voicemail", nil)
	s.watchLeg(r, leg) // no-op when the leg is already watched (no answer)
}

// ---------------------------------------------------------------- inbound trunks

// inboundTrunk identifies a request arriving from a trunk's addresses.
func (s *SCSCF) inboundTrunk(r *proxy.Request) *config.Trunk {
	if r.In.Recv == nil {
		return nil
	}
	return s.trunkFrom(r.In.Recv.Src)
}

// CarrierOnListener selects the same trusted carrier entry on a shared
// retail socket before the SIP transaction and route set are processed.
func (s *SCSCF) CarrierOnListener(listener string, peer netip.AddrPort) bool {
	for _, name := range s.Cfg().Accounts.CarrierIngressListeners {
		if name == listener {
			return s.trunkFrom(peer) != nil
		}
	}
	return false
}

func (s *SCSCF) trunkFrom(peer netip.AddrPort) *config.Trunk {
	src := peer.Addr().Unmap()
	cfg := s.Cfg()
	for i := range cfg.Routing.Trunks {
		t := &cfg.Routing.Trunks[i]
		if !t.Enabled {
			continue
		}
		for _, c := range t.InboundIPs {
			// ip:port names one peer on a host this node shares (an
			// application server beside it): its address alone would
			// take in everything else from there.
			if ap, err := netip.ParseAddrPort(c); err == nil {
				if ap.Addr().Unmap() == src && ap.Port() == peer.Port() {
					return t
				}
				continue
			}
			if p, err := netip.ParsePrefix(config.CIDR(c)); err == nil && p.Contains(src) {
				return t
			}
		}
		if len(t.InboundIPs) == 0 {
			host := strings.Split(strings.TrimPrefix(t.Address, "sip:"), ";")[0]
			if h, _, err := splitHost(host); err == nil {
				if ip, err := netip.ParseAddr(h); err == nil && ip == src {
					return t
				}
			}
		}
	}
	return nil
}

var ukCarrierDID = regexp.MustCompile("^44[1-9][0-9]{8,9}$")

// fromTrunk handles a call from a carrier: the dialled DID maps to a
// subscriber, inbound rules apply, then terminating processing runs.
func (s *SCSCF) fromTrunk(r *proxy.Request, t *config.Trunk) {
	// Our Record-Route facing the carrier keeps this node's address.
	r.ExternalUpstream = true
	if t.TopologyHiding {
		r.HideUpstream = true // the carrier sees this node only in our answers
	}
	nums := s.Routing().Nums
	ru, err := sip.ParseURI(r.Out.RequestURI)
	if err != nil {
		r.Reply(400, "Bad Request-URI", nil)
		return
	}
	user := ru.User
	if to, err := r.Out.ToAddr(); err == nil && !isDigits(strings.TrimPrefix(user, "+")) {
		user = to.URI.User
	}
	did := nums.E164(user)
	class := routing.External
	if s.Cfg().Routing.IMSDirectory {
		if r.In.Method != sip.MethodInvite {
			r.Reply(405, "Trunk method not supported", nil)
			return
		}
		if !ukCarrierDID.MatchString(did) {
			r.Reply(404, "Unknown trunk number", nil)
			return
		}
		class = s.Routing().Classify(r.In.Method, did)
		if code, reason := class.Rejection(); code != 0 {
			r.Reply(code, reason, nil)
			return
		}
		if !class.Local() && s.AccountNumber(did) == "" {
			r.Reply(404, "Unprovisioned trunk number", nil)
			return
		}
	}
	target := "tel:+" + did
	for _, m := range t.DIDs {
		if nums.E164(m.DID) == did {
			target = m.IMPU
		}
	}
	caller := ""
	if f, err := r.Out.FromAddr(); err == nil {
		if n := nums.E164(f.URI.Number()); n != "" {
			caller = n
		}
	}
	q := &routing.Request{Direction: "inbound", Method: r.In.Method, Number: did, From: caller, Source: r.In.Recv.Src.Addr(), Trunk: t.ID}
	if d := s.Routing().Decide(q); d.Action == "reject" {
		r.Reply(d.Code, d.Reason, nil)
		return
	} else if d.Action == "route" {
		s.toTrunks(r, d, caller, s.trackLeg(r, "inbound", caller, target), 0)
		return
	}
	stripInternal(r.Out)
	if caller != "" {
		r.Out.Set(sip.HdrPAssertedIdentity, "<tel:+"+caller+">")
	}
	r.Out.RequestURI = target
	if st := s.Routing().Trunk(t.ID); st != nil {
		st.Total.Add(1)
	}
	s.Emit("call.inbound", "scscf", target, "Call from trunk "+t.Name, map[string]any{"caller": sip.UKNumber(caller), "trunk": t.ID})
	if t.AnchorMedia && r.In.Method == sip.MethodInvite {
		leg := s.trackLeg(r, "inbound", caller, target)
		if !s.startInboundMedia(r, t, leg) {
			return
		}
		defer s.watchInboundMedia(r, leg)
	}
	if _, ok := s.Reg.Get(target); class != routing.Owned && (ok || s.accountNumber(target) != "") {
		s.terminating(r, nil)
		return
	}
	// Not served here: let the home network find the user.
	hop := proxy.Target{NextHop: s.icscfHop(), RecordRoute: true}
	if r.IngressRRParams != "" {
		r.ForwardOrFail(hop)
		return
	}
	hop.RRParams = ";trunk=" + t.ID
	s.forwardTracked(r, hop, s.trackLeg(r, "inbound", caller, target))
}

// ---------------------------------------------------------------- tracking

// trackLeg starts call tracking for INVITEs and returns the leg key.
func (s *SCSCF) trackLeg(r *proxy.Request, leg, caller, callee string) string {
	key := calls.Key("scscf", r.In.CallID(), leg)
	if r.In.Method != sip.MethodInvite {
		return key
	}
	s.Calls.Start(&calls.Call{Key: key, CallID: r.In.CallID(), Function: "scscf", Leg: leg, Caller: caller, Callee: callee,
		FromTag: r.In.FromTag(), ICID: icidOf(r.In)})
	return key
}

// forwardTracked forwards and wires call tracking into the request.
func (s *SCSCF) forwardTracked(r *proxy.Request, t proxy.Target, leg string) bool {
	if !r.ForwardOrFail(t) {
		if r.In.Method == sip.MethodInvite {
			s.Calls.End(leg, r.Replied(), "", "network")
		}
		return false
	}
	s.watchLeg(r, leg)
	return true
}

func (s *SCSCF) watchLeg(r *proxy.Request, leg string) {
	if r.In.Method != sip.MethodInvite || r.OnDone != nil {
		return
	}
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		switch {
		case resp.StatusCode >= 180 && resp.StatusCode < 200:
			s.Calls.Early(leg)
		case resp.StatusCode/100 == 2:
			s.Calls.Answer(leg, resp.ToTag())
			s.KeepDialog(leg, r, b, resp, nil)
			s.chargeAnswered(leg)
		}
		if prev != nil {
			return prev(b, resp)
		}
		return true
	}
	r.OnDone = func(final *sip.Message) {
		code := 0
		if final != nil {
			code = final.StatusCode
		}
		s.M.SetupTime.Observe(time.Since(r.Start), "scscf")
		if code/100 != 2 {
			reason := ""
			if final != nil {
				reason = final.Reason
			}
			s.Calls.End(leg, code, reason, "network")
			s.M.Sessions.With("scscf", legName(leg), strconv.Itoa(code)).Inc()
			return
		}
		s.M.Sessions.With("scscf", legName(leg), "answered").Inc()
	}
}

func legName(key string) string {
	if i := strings.LastIndexByte(key, '|'); i >= 0 {
		return key[i+1:]
	}
	return key
}

func splitHost(hp string) (string, int, error) {
	u, err := sip.ParseURI("sip:" + hp)
	if err != nil {
		return "", 0, err
	}
	return u.HostAddr(), u.Port, nil
}

// tempGRUU returns the token of a temporary GRUU this node hands out
// (sip:tgruu.<token>@<domain>;gr).
func tempGRUU(u *sip.URI) (string, bool) {
	if !u.IsSIP() || !u.HasParam("gr") {
		return "", false
	}
	if v, _ := u.Param("gr"); v != "" {
		return "", false
	}
	tok, ok := strings.CutPrefix(u.User, "tgruu.")
	return tok, ok && tok != ""
}
