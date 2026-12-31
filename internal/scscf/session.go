package scscf

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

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

// odiURI is the route entry that brings a request back from an application
// server. Only this core knows the token. In its own pools it comes last when it
// has just come back, or is about to stop (cluster.Pool), and another core would
// take the request for a call that comes in.
func (s *SCSCF) odiURI(tok string) string {
	if s.OwnURI != "" {
		return s.OwnURI + ";lr;odi=" + tok
	}
	return s.selfURI("", ";odi="+tok)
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
	fromCore := s.Node.E.FromCore(r.In)
	// An application server sends the request back with the token of the
	// Route this node gave it (TS 24.229 §5.4.3.2, §5.4.3.3), and the
	// served user's session resumes where it left off. Only the network's
	// own servers are given one, so only a request from the core resumes a
	// session: from anywhere else a token is believed no more than the
	// Service-Route marker is (below).
	if st := s.odiState(r); st != nil && fromCore {
		if st.SessionCase == ifc.Originating || st.SessionCase == ifc.OriginatingUnregistered {
			s.originating(r, st)
		} else {
			s.terminating(r, st)
		}
		return
	}
	t := s.inboundTrunk(r)
	if s.isOriginating(r) {
		// The originating case is the network's decision, taken from where
		// the request came from (TS 24.229 §5.4.3.1): the Service-Route
		// marker is believed only from inside the core (a P-CSCF, the
		// accounts function, an application server of this network), never
		// from a carrier, whose requests stay terminating, or from anyone
		// else, such as a handset that reaches the S-CSCF directly. A
		// function of this node hands its requests over in memory, whatever
		// a trunk's addresses say.
		if fromCore && (t == nil || r.In.Recv.Loopback) {
			s.originating(r, nil)
			return
		}
		if t == nil {
			s.refuseOutside(r, "originating request from outside the IMS core")
			r.Reply(403, "Forbidden (originating request from outside the IMS core)", nil)
			return
		}
	}
	if t != nil {
		s.fromTrunk(r, t)
		return
	}
	if !fromCore {
		if isSMS(r.In) {
			s.refuseSMS(r, "from outside the IMS core", 403, "Forbidden (SMS relay messages come from the service centre)")
			return
		}
		stripOutside(r.Out)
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
// Our Record-Route there carries ;as: in a dialog the server answers
// itself, it is the last entry of the caller's route set (asDialog,
// watchAS).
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
	hop := asParties(r, st)
	// The server is one the iFC (or tas.name) names, which may run on this
	// node at a port of its own or on loopback: the egress guard lets this
	// request go there (proxy.Target.Vetted).
	_, err = r.Forward(proxy.Target{Routes: []string{"<" + asURI.String() + ">", "<" + s.odiURI(tok) + ">"},
		RecordRoute: true, RRParams: ";" + legAS, NoResponse: timeout, Data: hop, Vetted: true})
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
	s.watchAS(r, hop)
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
	if st == nil {
		dropPortability(r.Out)
	}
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
	t := proxy.Target{Routes: []string{"<" + s.AccountURI(number) + ";lr>"}, RecordRoute: true, RRParams: ";term" + legParam(leg, legIDParam),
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
		sip.HdrPChargingVector, sip.HdrPAssertedService, sip.HdrPPreferredService, sip.HdrPEarlyMedia, sip.HdrSecurityVerify, core.HdrAccount, core.HdrExit} {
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
	if isSMS(r.In) {
		// No service centre took this SMS relay message (none serves the
		// sender, as for a SIP account): it is not delivered as if the
		// network's SMS service had sent it.
		s.refuseSMS(r, "from "+served+", which no service centre took", 415, "Unsupported Media Type")
		return
	}
	cfg := s.Cfg()
	ru, err := sip.ParseURI(r.Out.RequestURI)
	if err != nil {
		r.Reply(400, "Bad Request-URI", nil)
		return
	}
	rt := s.Routing()
	number := s.dialledNumber(&ru)
	// A global number is that number in any domain's SIP URI: it is
	// unambiguous everywhere (RFC 3966 §5.1.4), so the directory, the home
	// network and the rules see it as they see a tel URI. A subscriber's
	// number stays on-net, and barring a number takes more than writing it
	// as a SIP URI of a carrier. Another network's number that no rule
	// takes is still routed by the URI's domain.
	called := number
	if called == "" && ru.IsSIP() && !cfg.IsHomeDomain(ru.Host) {
		called = globalNumber(&ru, rt.Nums)
	}
	src := netip.Addr{}
	if r.In.Recv != nil {
		src = r.In.Recv.Src.Addr()
	}
	q := &routing.Request{Direction: "originating", Method: r.In.Method, Number: called, From: served, Source: src}
	if acc := s.AccountNumber(called); acc != "" && called != "" {
		// A SIP account of this node: its terminating side is served here.
		r.Out.RequestURI = "tel:+" + acc
		s.terminating(r, nil)
		return
	}
	// A GRUU addresses a specific registered device independently of number routing.
	gruu := ru.IsSIP() && ru.HasParam("gr") && cfg.IsHomeDomain(ru.Host)
	class := routing.External
	if !gruu && called != "" {
		class = rt.Classify(r.In.Method, called)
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
		if charged(false, calledParty(called)) {
			home := q
			if class == routing.Owned {
				// A 404 from the HSS for an owned number must stay local.
				home = nil
			}
			s.toHome(r, "tel:+"+called, leg, home)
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
				// The number's own network takes it over IP, at the URI
				// ENUM gave, where the request is pinned (enumHop). One it
				// may not go to leaves the number to the routing rules, as
				// an answer that is no URI does.
				if dsts, ok := s.enumHop(r, number, res.URI, &eu); ok {
					if charged(true, calledParty(number)) {
						stripInternal(r.Out)
						tg := proxy.Target{URI: res.URI, RecordRoute: true, RRParams: ";orig" + legParam(leg, legIDParam)}
						pin(&tg, dsts, false)
						s.forwardTracked(r, tg, leg)
					}
					return
				}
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
		// Another domain's SIP URI, with another network's number (in
		// q.Number, for the rules) or none.
		d := rt.Decide(q)
		if d.Action != "none" {
			s.applyDecision(r, d, served, leg)
			return
		}
		dsts, code, reason := s.offnetHop(r.Ctx, r.Out)
		if code != 0 {
			s.M.Sessions.With("scscf", "orig", "offnet_refused").Inc()
			s.Log.Debug("off-net request refused", "method", r.In.Method, "ruri", r.Out.RequestURI, "served", served, "reason", reason)
			s.refuseLeg(r, leg, code, reason)
			return
		}
		if !charged(true, ru.AOR()) {
			return
		}
		// Another SIP domain: route by DNS (RFC 3263), to the addresses
		// checked.
		stripInternal(r.Out)
		tg := proxy.Target{RecordRoute: true, RRParams: ";orig" + legParam(leg, legIDParam)}
		pin(&tg, dsts, false)
		s.forwardTracked(r, tg, leg)
	default:
		s.refuseLeg(r, leg, 416, "Unsupported URI Scheme")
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
	// The I-CSCF configured (proxy.Target.Vetted).
	t := proxy.Target{URI: ruri, NextHop: s.icscfHop(), RecordRoute: true, RRParams: ";orig" + legParam(leg, legIDParam), Vetted: true}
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
			s.goOn(r, leg)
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
	RequireRelay bool `json:",omitempty"`
	Record       bool `json:",omitempty"` // the routing rule asks for a recording
	Trunk        string
	OrigFrom     string // From as the caller sent it
	TrunkFrom    string // From as the trunk saw it
	CSeqOffset   uint32
	FromTag      string
}

const maxTrunkAuth = 1

// toTrunks tries the decision's trunks in order (serial failover).
func (s *SCSCF) toTrunks(r *proxy.Request, d routing.Decision, served, leg string, start int) {
	cfg := s.Cfg()
	required := requiresTrunkRelay(cfg, r, d)
	if required {
		// Install the cleanup before the first potentially blocking offer.
		// Even an exhausted last trunk or a cancelled offer has a live leg.
		s.watchLeg(r, leg)
	}
	s.awaitHolder(r, d, required)
	s.tryTrunks(r, d, served, leg, start, required, cfg)
}

func (s *SCSCF) tryTrunks(r *proxy.Request, d routing.Decision, served, leg string, start int, required bool, cfg *config.Config) {
	if start == 0 && len(d.Trunks) > 1 && retryEligible(r, d, leg) {
		d.Trunks = s.trunks.preferReady(cfg, d.Trunks, r.Out, time.Now())
	}
	for i := start; i < len(d.Trunks); i++ {
		t := cfg.Trunk(d.Trunks[i])
		if !s.takesCall(r, d, t, required) {
			if t != nil && t.Enabled && !d.Emergency && s.exitHop(t) == "" && s.unheard(r, t) && !s.between(r, t) {
				s.Emit("trunk.unheard", "scscf", t.ID, "Trunk "+t.Name+" is to have the media relay, whose address another core holds; trying the next trunk", nil)
			}
			continue
		}
		next := i + 1
		if s.toTrunk(r, t, d, served, leg, required, func() bool {
			if next >= len(d.Trunks) {
				return false
			}
			s.Emit("trunk.failover", "scscf", t.ID, "Trunk "+t.Name+" failed; trying the next trunk", nil)
			s.tryTrunks(r, d, served, leg, next, required, cfg)
			return true
		}) || r.Replied() != 0 && !d.Emergency {
			return
		}
	}
	if r.Replied() == 0 {
		s.noTrunk(r, d, leg, 503, "Service Unavailable (no trunk available)")
	}
}

// takesCall reports whether one of a decision's trunks takes the call, as far as
// this core knows.
func (s *SCSCF) takesCall(r *proxy.Request, d routing.Decision, t *config.Trunk, required bool) bool {
	if t == nil || !t.Enabled || (required && !t.AnchorMedia) {
		return false
	}
	// Of a trunk whose address another core holds, that core knows how it is
	// (exitCall).
	return d.Emergency || s.exitHop(t) != "" || s.trunkOpen(t) && !s.unheard(r, t) && !s.between(r, t)
}

// forwardTrunk is forwardTracked to one of a decision's trunks. When that one
// cannot be reached at all, and there is another, the caller is not answered: the
// call goes on to the other. An emergency call is answered as it has always been.
func (s *SCSCF) forwardTrunk(r *proxy.Request, target proxy.Target, leg string, d routing.Decision, t *config.Trunk, required bool) bool {
	cfg := s.Cfg()
	if d.Emergency || !slices.ContainsFunc(d.Trunks[slices.Index(d.Trunks, t.ID)+1:], func(id string) bool { return s.takesCall(r, d, cfg.Trunk(id), required) }) {
		return s.forwardTracked(r, target, leg)
	}
	if _, err := r.Forward(target); err != nil {
		if !r.MayFork() {
			// The caller has given up meanwhile. No other phone is to ring.
			r.Fail(proxy.ErrCancelled)
			s.endLeg(r, leg, r.Replied(), "", "network")
			return false
		}
		s.Emit("trunk.failover", "scscf", t.ID, "Trunk "+t.Name+" cannot be reached; trying the next trunk", map[string]any{"error": err.Error()})
		return false
	}
	s.watchLeg(r, leg)
	return true
}

// noTrunk refuses a request that no trunk takes, or none can, and ends its leg:
// credit reserved for the call goes back at once. An emergency call's leg is
// left as it has always been.
func (s *SCSCF) noTrunk(r *proxy.Request, d routing.Decision, leg string, code int, reason string) {
	if d.Emergency {
		r.Reply(code, reason, nil)
		return
	}
	s.refuseLeg(r, leg, code, reason)
}

// toTrunk sends the request to one trunk; failover runs when it fails.
func (s *SCSCF) toTrunk(r *proxy.Request, t *config.Trunk, d routing.Decision, served, leg string, required bool, failover func() bool) bool {
	if hop := s.exitHop(t); hop != "" && !d.Emergency {
		return s.toExit(r, t, d, served, leg, hop, required, failover)
	}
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
		fromDomain = trunkDomain(*t)
	}
	// The From and To the carrier gets, checked before anything is sent:
	// an address no URI can be written for fails this trunk, and the call
	// goes on to the next one.
	toURI, err := sip.ParseURI("sip:" + dial + "@" + trunkDomain(*t))
	var fromURI sip.URI
	if err == nil && cli != "" {
		fromURI, err = sip.ParseURI("sip:" + cli + "@" + fromDomain)
	}
	if err != nil {
		s.Log.Warn("trunk skipped: its address or from_domain makes no SIP URI", "trunk", t.ID, "address", t.Address, "from_domain", t.FromDomain, "err", err)
		s.Emit("trunk.invalid", "scscf", t.ID, "Trunk "+t.Name+" has an address no SIP URI can be made of; trying the next trunk", nil)
		return false
	}
	// Emergency calls always present the caller's number.
	privacy := sip.Withheld(r.In) && !d.Emergency
	tl := &trunkLeg{RequireRelay: required, Record: d.Record, Trunk: t.ID, OrigFrom: r.In.Get(sip.HdrFrom), FromTag: r.In.FromTag()}
	if required && !validRelayBody(r.Out) {
		s.rejectRelay(r, "offer", sdp.ErrSDP)
		return true
	}
	body := r.Out.SDP()
	if len(t.Codecs) > 0 && len(body) > 0 && !t.Transcode {
		filtered, err := filterCodecs(body, t.Codecs, !d.Emergency)
		if core.TooLarge(err) {
			// Every trunk would refuse it the same way.
			s.noTrunk(r, d, leg, 488, core.TooLargeReason)
			return true
		}
		if err != nil {
			s.noTrunk(r, d, leg, 488, "Not Acceptable Here (no codec allowed on "+t.Name+")")
			return true
		}
		body = filtered
	}
	// Media towards the carrier: the network side is the relay's "core"
	// interface, the carrier side "external". A failover to the next trunk
	// keeps the leg's anchoring.
	var ml *core.MediaLeg
	lateOffer := len(body) == 0
	if !t.AnchorMedia && r.In.Method == sip.MethodInvite && !d.Emergency {
		s.ReleaseMedia(leg) // an earlier trunk's (toExit)
	}
	if t.AnchorMedia && r.In.Method == sip.MethodInvite {
		if ml = s.MediaLegOf(leg); ml == nil {
			o := core.MediaOptions{RequireRelay: required, CallerIface: "core", CalleeIface: "external", EarlyRingback: t.EarlyRingback, Record: d.Record}
			if t.Transcode {
				o.Transcode, o.CalleeCodecs = true, t.Codecs
			}
			ml = s.AnchorLeg(s.Cfg().SCSCF.Media, leg, r.In.CallID(), r.In.FromTag(), o)
			s.onPartEnd(r, leg, func(c *calls.Call) {
				s.ReleaseMedia(leg)
				s.Calls.Update(leg, func(x *calls.Call) { x.Media = c.Media }) // for the record of a call that fails
			})
		}
		if required && ml == nil {
			s.rejectRelay(r, "offer", nil)
			return true
		}
		if ml != nil {
			if !lateOffer {
				// From the core's side (carrierSignal).
				ctx, cancel := context.WithTimeout(r.Ctx, 2*time.Second)
				out, err := ml.Pass(ctx, core.SDPOffer, true, r.In.FromTag(), body)
				cancel()
				if required && err != nil {
					s.rejectRelay(r, "offer", err)
					return true
				}
				if errors.Is(err, media.ErrNoCodec) {
					s.refuseLeg(r, leg, 488, "Not Acceptable Here (no codec "+t.Name+" accepts, even transcoded)")
					return true
				}
				if core.TooLarge(err) {
					// Every trunk would refuse it the same way.
					s.refuseLeg(r, leg, 488, core.TooLargeReason)
					return true
				}
				if err != nil {
					ml.Unanchored(err)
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
				from.URI = fromURI
			}
			tl.TrunkFrom = from.String()
			m.Set(sip.HdrFrom, tl.TrunkFrom)
		}
		if to, err := sip.ParseAddr(m.Get(sip.HdrTo)); err == nil {
			to.URI = toURI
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
	target := s.trunkCall(t, ruri)
	target.RRParams += legParam(leg, legIDParam)
	target.Modify, target.Data = build, tl
	if legName(leg) == legExit {
		s.markExit(&target, t)
	}
	st := s.Routing().Trunk(t.ID)
	if ov := s.Node.E.Overload.Load(); ov != nil && ov.Holding(r, target) {
		// This carrier asked for fewer requests (RFC 7339) and this call
		// is one of those held back from it: the next carrier, if there
		// is one, takes it.
		s.Emit("trunk.overload", "scscf", t.ID, "Trunk "+t.Name+" asked for fewer calls; trying the next trunk", nil)
		return false
	}
	// A failed branch must give back its call slot as soon as the
	// request moves on. The successful branch can outlive it by hours.
	// A concurrent CANCEL or BYE may already have released the leg.
	var releaseSlot func()
	if st != nil && r.In.Method == sip.MethodInvite {
		limit := t.MaxCalls
		if d.Emergency {
			limit = 0
		}
		if releaseSlot = s.takeSlot(leg, st, limit); releaseSlot == nil {
			return false // another call has just taken the last one
		}
		s.onPartEnd(r, leg, func(*calls.Call) { releaseSlot() })
	}
	if !s.forwardTrunk(r, target, leg, d, t, required) {
		if releaseSlot != nil {
			releaseSlot()
		}
		return false
	}
	if st != nil {
		st.Total.Add(1)
	}
	s.Calls.Update(leg, func(c *calls.Call) {
		c.Trunk = t.ID
		c.Data["trunk"] = tl
	})
	// Retain a bounded number of ACKs for distinct answers on a forked
	// trunk. A cached answer is never negotiated or charged twice.
	releaseUnusable := func(b *proxy.Branch, resp *sip.Message) {
		r.ReleaseUnforwarded(b, resp, lateOffer, s.EarlyCalleeSequence(leg), s.Cfg().SCSCF.MaxContacts, func() {
			s.M.RelayRejected.With("answer", "fork_limit").Inc()
		})
	}
	var earlyRelayTag string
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
		if !b.Local && retryEligible(r, d, leg) {
			s.noteTrunkPause(t, resp)
		}
		// An additional answer may already be queued when the first
		// one fails, before the late-response handler is installed.
		if required && resp.StatusCode/100 == 2 && r.Replied() >= 300 {
			releaseUnusable(b, resp)
			return false
		}
		if required {
			switch {
			case resp.StatusCode >= 300:
				if core.HasSDP(resp) || !validRelayBody(resp) {
					resp.SetBody("", nil)
				}
			case !validRelayBody(resp) || (resp.StatusCode >= 200 && !core.HasSDP(resp) && (earlyRelayTag == "" || earlyRelayTag != resp.ToTag())):
				if resp.StatusCode < 200 {
					s.M.RelayRejected.With("provisional", "sdp").Inc()
				} else {
					releaseUnusable(b, resp)
					s.rejectRelay(r, "answer", sdp.ErrSDP)
				}
				return false
			}
		}
		if resp.StatusCode/100 == 2 && s.unwanted(r, leg, resp.ToTag()) {
			releaseUnusable(b, resp)
			r.Reply(487, "", nil)
			return false
		}
		if ml != nil && core.HasSDP(resp) && resp.StatusCode < 300 {
			kind := core.SDPAnswer
			if lateOffer {
				kind = core.SDPOffer
			}
			// From the carrier's side (carrierSignal).
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			err := ml.PassResponse(ctx, core.KindOf(kind, resp), resp, s.SignalOf(resp))
			cancel()
			if err != nil {
				if required {
					if resp.StatusCode < 200 {
						s.M.RelayRejected.With("provisional", relayFailure(err)).Inc()
						return false
					}
					// Only the downstream dialog was accepted. Never expose
					// its original SDP or begin charging an upstream answer.
					releaseUnusable(b, resp)
					s.rejectRelay(r, "answer", err)
					return false
				}
				ml.Unanchored(err)
			}
			if required && resp.StatusCode < 200 {
				earlyRelayTag = resp.ToTag()
			}
		}
		if c := resp.StatusCode; c > 100 && c < 200 && r.In.Method == sip.MethodInvite {
			carrierEarlyMedia(r.In, t, resp, &heard)
		}
		if resp.StatusCode/100 == 2 && r.In.Method == sip.MethodInvite {
			s.keepDialog(leg, r, b, resp) // the trunk's view, before the caller's is restored
			if !d.Emergency && !b.Local {
				s.rememberTrunkAck(leg, r.In, b.Req, resp, tl, t)
			}
			if ml != nil {
				ml.Answered()
			}
		}
		// Restore the caller's own From and undo the auth CSeq bump.
		resp.Set(sip.HdrFrom, tl.OrigFrom)
		if tl.CSeqOffset > 0 {
			if num, meth, ok := resp.CSeq(); ok {
				resp.Set(sip.HdrCSeq, strconv.FormatUint(uint64(num-tl.CSeqOffset), 10)+" "+meth)
			}
		}
		if prevReply != nil {
			return prevReply(b, resp)
		}
		return true
	}
	r.OnFailure = func(best *sip.Message) bool {
		code := best.StatusCode
		var unsent error // why the credentials did not go out
		if (code == 401 || code == 407) && t.Username != "" && authTries < maxTrunkAuth {
			authTries++
			lastChallenge = best
			_, err := r.Forward(target)
			if !d.Emergency {
				unsent = err
				for _, b := range r.Branches() {
					if b.Data == tl && b.Final != nil {
						b.Retried = true
					}
				}
			}
			if err == nil {
				return true
			}
		}
		if releaseSlot != nil {
			releaseSlot()
		}
		if !d.Emergency && unsent == nil && s.missed(r, t) {
			if legName(leg) == legExit {
				// The core that has handed the call over finds the next one.
				s.refuseLeg(r, leg, 503, notHere)
				return true
			}
			return s.placeAgain(r, t, d, served, leg, required, failover)
		}
		if st != nil && (code == 408 || code >= 500 || unsent != nil) {
			st.Failed.Add(1)
		}
		if unsent != nil {
			// The caller cannot answer the carrier's challenge. This is a trunk
			// that cannot be reached (forwardTrunk).
			if !failover() {
				r.Fail(unsent)
			}
			return true
		}
		if trunkFailed(code) {
			return failover()
		}
		return false
	}
	return true
}

// takeSlot has a call count against its trunk's limit (0: none) until its leg
// ends, or until release is called. It returns nil when the trunk is full. The
// check and the count are one step: calls that come at the same moment cannot
// all have the last slot.
func (s *SCSCF) takeSlot(leg string, st *routing.TrunkState, limit int) (release func()) {
	for {
		n := st.Active.Load()
		if limit > 0 && n >= int64(limit) {
			return nil
		}
		if st.Active.CompareAndSwap(n, n+1) {
			break
		}
	}
	release = sync.OnceFunc(func() { st.Active.Add(-1) })
	if !s.Calls.OnCleanup(leg, func(*calls.Call) { release() }) {
		release()
	}
	return release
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

// trunkCall is the target of a call to trunk t whose Request-URI is ruri
// (toTrunk): the trunk's own address is the next hop, whatever Route the
// request has left (toTrunk's Modify removes it), and it resolves as the
// Request-URI's host part does, transport parameter included (trunkHop).
// This node's Record-Route names the trunk.
func (s *SCSCF) trunkCall(t *config.Trunk, ruri string) proxy.Target {
	target := proxy.Target{URI: ruri, RecordRoute: true, RRParams: ";trunk=" + t.ID, Hide: t.TopologyHiding}
	s.trunkHop(&target, t)
	return target
}

// trunkHop sends a request to a trunk's own address, as configured,
// whatever Route it has left: a call to the trunk (trunkCall), one diverted
// to voicemail through it (voicemailTarget), and a request of the trunk's
// dialog for no target it knows (dialogHop). The next hop is the address
// as the Request-URI's host part writes it, with the trunk's transport
// parameter (trunkURI), which is how routing resolves the trunk's address
// (trunkDest): a transport the URI names is used without a NAPTR lookup
// (RFC 3263 §4.1), and a hosts entry's protocol does not replace it. The
// trunk's transport is the default protocol (for UDP, which the URI does
// not name), and its listener the source, where a carrier that knows this
// node by its address expects it. A trunk is outside the network: this
// node's Record-Route facing it keeps the node's own address, not a
// pool's, which only the network's own nodes can resolve
// (proxy.Target.ExternalDown). The egress guard lets the request go there
// on loopback or at a port of this node's address too (a gateway beside
// this node: proxy.Target.Vetted).
func (s *SCSCF) trunkHop(t *proxy.Target, tr *config.Trunk) {
	t.NextHop, t.Proto, t.Vetted, t.ExternalDown = trunkURI(*tr, ""), strings.ToUpper(tr.Transport), true, true
	if l := s.trunkListener(tr); l != nil {
		t.Listener = l
	}
}

// errNoCodecAllowed: none of an offer's audio codecs is on the trunk's list.
var errNoCodecAllowed = errors.New("no audio codec the trunk allows")

// filterCodecs keeps only the allowed audio codecs (plus DTMF and CN). With
// speech set, an offer of which nothing but those two is left counts as one
// that has no allowed codec: a carrier could not carry a voice on it. A
// description beyond the SDP parser's limits is refused (sdp.ErrLimit) rather
// than sent on unfiltered with codecs the trunk does not allow. One the
// parser cannot read for another reason still goes on as it was written, as
// it always has.
func filterCodecs(body []byte, allowed []string, speech bool) ([]byte, error) {
	sess, err := sdp.Parse(body)
	if errors.Is(err, sdp.ErrLimit) {
		return nil, err
	}
	if err != nil {
		return body, nil
	}
	anyAudio := false
	for _, m := range sess.Media {
		if m.Type != "audio" || m.Port == 0 {
			continue
		}
		if m.KeepOnly(allowed, true) > 0 && (!speech || slices.ContainsFunc(m.Codecs(), spoken)) {
			anyAudio = true
		} else {
			m.Port = 0
		}
	}
	if !anyAudio {
		return nil, errNoCodecAllowed
	}
	return sess.Bytes(), nil
}

// spoken reports whether a codec carries speech, not only DTMF or comfort
// noise.
func spoken(c sdp.Codec) bool { return c.Name != "TELEPHONE-EVENT" && c.Name != "CN" }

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
		rec = s.lookupProfile(r, served, st == nil && r.In.Method == sip.MethodInvite && !r.In.EmergencyRoute && s.Node.E.FromCore(r.In))
		if rec == nil {
			if r.In.Method == sip.MethodInvite {
				s.M.Sessions.With("scscf", "term", "unknown").Inc()
				leg := s.trackLeg(r, "term", servedOriginating(r.Out), served)
				if s.voicemailOn("unavailable") {
					s.toVoicemail(r, leg)
					return
				}
				// No outgoing branch will install watchLeg for this local 480.
				s.endLeg(r, leg, 480, "Subscriber profile unavailable", "network")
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
	return s.lookupProfile(r, impu, false)
}

func (s *SCSCF) lookupProfile(r *proxy.Request, impu string, terminatingInvite bool) *registrar.Record {
	ctx, cancel := s.Ctx(r.Ctx)
	defer cancel()
	start := time.Now()
	saa, err := s.profileAssignment(ctx, impu, terminatingInvite)
	if err != nil {
		s.DiameterDone("Cx", "SAR", start, "error")
	} else {
		s.DiameterDone("Cx", "SAR", start, saa.Result.String())
	}
	if terminatingInvite && s.Cfg().SCSCF.ServingRestoration {
		// A fresh local REGISTER may have won while the HSS was answering.
		if rec, ok := s.Reg.Get(impu); ok && rec.State == "registered" {
			return rec
		}
	}
	if err != nil {
		return nil
	}
	if saa.Serving != nil {
		return s.restoreServing(impu, saa)
	}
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
	if ok {
		contacts = s.liveServingContacts(rec, served, contacts)
	}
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
		s.endLeg(r, leg, 480, "Not registered", "network")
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
				s.endLeg(r, leg, 480, "GRUU instance not registered", "network")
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
			s.endLeg(r, leg, 480, "No contact matches the caller preferences", "network")
			return
		}
		contacts = only
	}
	r.Out.Set(sip.HdrPCalledPartyID, "<"+r.Out.RequestURI+">")
	r.Out.Del(sip.HdrPServedUser)
	plan, valid := planContacts(r.Out, contacts)
	if !valid {
		r.Reply(400, "Invalid Max-Breadth", nil)
		s.endLeg(r, leg, 400, "Invalid Max-Breadth", "network")
		return
	}
	plan.entry = ";term" + legParam(leg, legIDParam)
	if code := plan.start(r); code != 0 {
		r.Reply(code, "", nil)
		s.endLeg(r, leg, code, sip.ReasonPhrase(code), "network")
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

// toVoicemail diverts the call to the voicemail platform (voicemailTarget),
// keeping the original target in History-Info / Diversion for the mailbox
// selection.
func (s *SCSCF) toVoicemail(r *proxy.Request, leg string) {
	cfg := s.Cfg()
	orig := r.Out.RequestURI
	t, ok := s.voicemailTarget(cfg, orig)
	t.CanSend = r.MayFork
	r.OnFailure = nil
	var err error
	switch {
	case ok:
		if tr := cfg.Trunk(cfg.Routing.Voicemail.Trunk); tr != nil {
			// Through a trunk whose address another core holds (exit.go).
			if hop := s.exitHop(tr); hop != "" {
				t = s.exitTarget(r, hop, ";vm", exitOrder{Trunk: tr.ID, Voicemail: true})
				t.CanSend = r.MayFork
			}
		}
		t.RRParams += legParam(leg, legIDParam)
		_, err = r.Forward(t)
	case r.Cancelled():
		err = proxy.ErrCancelled
	default:
		// A URI that is not one, or none and no trunk, reaches no
		// platform: the call fails as when the platform cannot be reached.
		s.warnVoicemailURI(cfg.Routing.Voicemail.URI)
		err = proxy.ErrUnresolvable
	}
	if err != nil {
		if errors.Is(err, proxy.ErrCancelled) {
			r.Reply(487, "", nil)
			s.endLeg(r, leg, 487, sip.ReasonPhrase(487), "network")
			return
		}
		r.Reply(480, "Temporarily Unavailable", nil)
		s.endLeg(r, leg, 480, "Voicemail unreachable", "network")
		return
	}
	s.Emit("call.voicemail", "scscf", orig, "Call diverted to voicemail", nil)
	s.watchLeg(r, leg) // no-op when the leg is already watched (no answer)
}

// voicemailTarget is where a call to orig diverted to voicemail goes, and
// whether it goes anywhere. The platform is the one routing.voicemail.uri
// names, reached through the trunk routing.voicemail.trunk names if it
// names one, as a call to that trunk is (trunkHop: its address, transport
// and listener). With no URI, the call keeps its Request-URI and goes to
// that trunk, where the platform picks the mailbox from it, Diversion or
// History-Info; with neither, it goes nowhere. Either way the next hop is
// the one configured, whatever Route the request has left (Modify removes
// it): the egress guard lets the request go there on loopback or at a port
// of this node's address too (proxy.Target.Vetted).
func (s *SCSCF) voicemailTarget(cfg *config.Config, orig string) (proxy.Target, bool) {
	vm := cfg.Routing.Voicemail
	t := proxy.Target{RecordRoute: true, RRParams: ";vm", Vetted: true}
	ok := true
	if strings.TrimSpace(vm.URI) != "" {
		t.URI, ok = voicemailURI(vm.URI)
		t.NextHop = t.URI
	}
	if vm.Trunk != "" {
		if tr := cfg.Trunk(vm.Trunk); tr != nil {
			s.trunkHop(&t, tr)
		}
	}
	t.Modify = func(m *sip.Message) {
		stripInternal(m)
		sip.ToPlainSIP(m)
		m.Del(sip.HdrRoute)
		m.Set(sip.HdrDiversion, "<"+orig+">;reason=unconditional;counter=1")
		m.Add(sip.HdrHistoryInfo, "<"+orig+">;index=1")
	}
	return t, ok && t.NextHop != ""
}

// voicemailURI is the Request-URI of the calls diverted to the voicemail
// platform whose URI is configured as v: written bare (the whole value is
// the URI, its parameters too) or as a name-addr (the URI between angle
// brackets, after a display name), the URI alone, as a Request-URI is
// written (RFC 3261 §25.1: no angle brackets, no display name). A value
// that is no URI gives none.
func voicemailURI(v string) (string, bool) {
	v = strings.TrimSpace(v)
	var u sip.URI
	if strings.ContainsAny(v, "<\"") {
		a, err := sip.ParseAddr(v)
		if err != nil {
			return "", false
		}
		u = a.URI
	} else {
		var err error
		if u, err = sip.ParseURI(v); err != nil {
			return "", false
		}
	}
	uri := u.String()
	return uri, sip.PlainRequestURI(uri)
}

// warnVoicemailURI says, once for each value, that the voicemail URI
// configured is no URI, or that none is (with no trunk to keep the
// Request-URI on), so that calls are not diverted to voicemail.
func (s *SCSCF) warnVoicemailURI(v string) {
	if last := s.vmWarned.Swap(&v); last != nil && *last == v {
		return
	}
	if strings.TrimSpace(v) == "" {
		s.Log.Warn("routing.voicemail.uri is not set, and routing.voicemail.trunk names no trunk: calls are not diverted to voicemail",
			"trunk", s.Cfg().Routing.Voicemail.Trunk)
		return
	}
	s.Log.Warn("routing.voicemail.uri is not a URI: calls are not diverted to voicemail", "uri", v)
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

// trunkFrom is the first enabled trunk a request from peer came from: the
// trunk a new call came in by.
func (s *SCSCF) trunkFrom(peer netip.AddrPort) *config.Trunk {
	cfg := s.Cfg()
	for i := range cfg.Routing.Trunks {
		if t := &cfg.Routing.Trunks[i]; t.Enabled && trunkSource(*t, peer) {
			return t
		}
	}
	return nil
}

// trunkSource reports whether a request from peer came from trunk t's
// carrier: from one of its inbound addresses, or, when it lists none, from
// the address of the trunk itself, on any port.
func trunkSource(t config.Trunk, peer netip.AddrPort) bool {
	src := peer.Addr().Unmap()
	for _, c := range t.InboundIPs {
		// ip:port names one peer on a host this node shares (an
		// application server beside it): its address alone would take in
		// everything else from there.
		if ap, err := netip.ParseAddrPort(c); err == nil {
			if ap.Addr().Unmap() == src && ap.Port() == peer.Port() {
				return true
			}
			continue
		}
		if p, err := netip.ParsePrefix(config.CIDR(c)); err == nil && p.Contains(src) {
			return true
		}
	}
	if len(t.InboundIPs) == 0 {
		host := strings.Split(strings.TrimPrefix(t.Address, "sip:"), ";")[0]
		if h, _, err := splitHost(host); err == nil {
			if ip, err := netip.ParseAddr(h); err == nil && ip == src {
				return true
			}
		}
	}
	return false
}

var ukCarrierDID = regexp.MustCompile("^44[1-9][0-9]{8,9}$")

// fromTrunk handles a call from a carrier: the dialled DID maps to a
// subscriber, inbound rules apply, then terminating processing runs.
func (s *SCSCF) fromTrunk(r *proxy.Request, t *config.Trunk) {
	// A carrier's request goes where this network routes it: the route it
	// brought beyond this node is dropped, or the I-CSCF and the S-CSCF
	// after it would follow it (a Service-Route marker there would make it
	// an originating request, TS 24.229 §5.4.3.1).
	r.Out.Del(sip.HdrRoute)
	if isSMS(r.In) {
		s.refuseSMS(r, "from trunk "+t.ID, 415, "Unsupported Media Type")
		return
	}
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
		if !s.startInboundMedia(r, t, leg, s.EmergencyCallback(did)) {
			return
		}
		defer s.watchInboundMedia(r, leg)
	}
	if _, ok := s.Reg.Get(target); class != routing.Owned && (ok || s.accountNumber(target) != "") {
		s.terminating(r, nil)
		return
	}
	// Not served here: let the home network find the user, through the
	// I-CSCF configured (proxy.Target.Vetted).
	hop := proxy.Target{NextHop: s.icscfHop(), RecordRoute: true, Vetted: true}
	if r.IngressRRParams != "" {
		r.ForwardOrFail(hop)
		return
	}
	leg := s.trackLeg(r, "inbound", caller, target)
	hop.RRParams = ";trunk=" + t.ID + legParam(leg, legIDParam)
	s.forwardTracked(r, hop, leg)
}

// ---------------------------------------------------------------- tracking

// trackLeg starts call tracking for INVITEs and returns the leg key (legs.go). An
// emergency call has the first leg of its kind, as it has always had.
func (s *SCSCF) trackLeg(r *proxy.Request, leg, caller, callee string) string {
	key := calls.Key("scscf", r.In.CallID(), leg)
	if r.In.Method != sip.MethodInvite {
		return key
	}
	uses, _ := r.Data.([]*legUse)
	for _, u := range uses {
		if legName(u.key) == leg {
			return u.key
		}
	}
	call := calls.Call{Key: key, CallID: r.In.CallID(), Function: "scscf", Leg: leg, Caller: caller, Callee: callee,
		FromTag: r.In.FromTag(), ICID: icidOf(r.In)}
	var u *legUse
	if r.Out.EmergencyRoute {
		u = &legUse{key: key, owner: s.Calls.Start(&call)}
	} else {
		u = s.useLeg(r, key, call)
	}
	r.Data = append(uses, u)
	s.watchPeers(r, u.key)
	return u.key
}

// asBranch marks the branches of a request sent to an application server
// (toAS), with the parties of the leg watchAS starts when the server
// answers on one itself.
type asBranch struct{ caller, callee string }

// asParties are the caller and callee of a request to an application
// server, in the served user's session case.
func asParties(r *proxy.Request, st iscState) *asBranch {
	if st.SessionCase == ifc.Originating || st.SessionCase == ifc.OriginatingUnregistered {
		return &asBranch{caller: st.ServedUser, callee: st.SentURI}
	}
	return &asBranch{caller: servedOriginating(r.Out), callee: st.ServedUser}
}

// watchAS tracks the dialog of an INVITE an application server answers
// itself (a voicemail or script number, USSI, a conference) as a leg of
// this node: this node's entry ends the caller's route set, so the
// caller's requests leave here by their Request-URI, which Rule L then
// holds to the server's Contact (RFC 3261 §12.2.1.1). Only a 2xx whose
// Record-Route is the one the branch sent counts: one with more entries
// came through hops beyond this node (the server sent the call on), and
// their legs track it. A carrier's call whose media this node anchors is
// left to its inbound leg, as its route names the trunk (Rule T).
func (s *SCSCF) watchAS(r *proxy.Request, hop *asBranch) {
	if r.In.Method != sip.MethodInvite || r.IngressRRParams != "" {
		return
	}
	beyond := false
	for _, rr := range r.In.Values(sip.HdrRecordRoute) {
		if !s.ownEntry(rr) {
			beyond = true
		}
	}
	key := calls.Key("scscf", r.In.CallID(), legAS)
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if tag := resp.ToTag(); b.Data == hop && tag != "" && resp.StatusCode/100 == 2 &&
			len(resp.Values(sip.HdrRecordRoute)) == len(b.Req.Values(sip.HdrRecordRoute)) {
			s.Calls.Start(&calls.Call{Key: key, CallID: r.In.CallID(), Function: "scscf", Leg: legAS, Caller: hop.caller, Callee: hop.callee,
				FromTag: r.In.FromTag(), ICID: icidOf(r.In)})
			s.notePeer(key, peerCaller, true, beyond, contactOf(r.In))
			s.notePeer(key, peerCallee+tag, true, false, contactOf(resp))
			s.keepDialog(key, r, b, resp)
			s.Calls.Answer(key, tag)
		}
		return prev == nil || prev(b, resp)
	}
}

// forwardTracked forwards and wires call tracking into the request.
func (s *SCSCF) forwardTracked(r *proxy.Request, t proxy.Target, leg string) bool {
	if !r.ForwardOrFail(t) {
		s.endLeg(r, leg, r.Replied(), "", "network")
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
			s.keepDialog(leg, r, b, resp)
			s.answerLeg(r, leg, resp)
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
		defer s.setUp(r)
		if code/100 != 2 {
			reason := ""
			if final != nil {
				reason = final.Reason
			}
			s.endLeg(r, leg, code, reason, "network")
			s.M.Sessions.With("scscf", legName(leg), strconv.Itoa(code)).Inc()
			return
		}
		s.M.Sessions.With("scscf", legName(leg), "answered").Inc()
	}
}

// legName is the kind of leg that a key is of.
func legName(key string) string { return legKind(key[strings.LastIndexByte(key, '|')+1:]) }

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
