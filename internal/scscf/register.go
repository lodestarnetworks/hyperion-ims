package scscf

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/aka"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cx"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ifc"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// ---------------------------------------------------------------- challenge cache

type pendingAuth struct {
	impi, impu  string
	scheme, alg string
	realm       string
	nonce       string
	xres        []byte
	ck, ik      []byte
	ha1         string
	expires     time.Time
	used        bool
}

type authCache struct {
	mu      sync.Mutex
	byNonce map[string]*pendingAuth
}

func newAuthCache() *authCache { return &authCache{byNonce: map[string]*pendingAuth{}} }

func (c *authCache) put(p *pendingAuth) {
	c.mu.Lock()
	c.byNonce[p.nonce] = p
	c.mu.Unlock()
}

func (c *authCache) get(nonce string) *pendingAuth {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.byNonce[nonce]
	if p == nil || time.Now().After(p.expires) {
		return nil
	}
	return p
}

// consume marks a vector used (one-time use, like Kamailio's default).
func (c *authCache) consume(nonce string) {
	c.mu.Lock()
	delete(c.byNonce, nonce)
	c.mu.Unlock()
}

func (c *authCache) sweep(now time.Time) {
	c.mu.Lock()
	for k, p := range c.byNonce {
		if now.After(p.expires) {
			delete(c.byNonce, k)
		}
	}
	c.mu.Unlock()
}

// ---------------------------------------------------------------- REGISTER

func (s *SCSCF) register(r *proxy.Request) {
	m := r.In
	cfg := s.Cfg()
	to, err := m.ToAddr()
	if err != nil || !to.URI.IsSIP() {
		r.Reply(400, "Bad Request (To must be a SIP URI)", nil)
		return
	}
	impu := to.URI.AOR()
	var cred sip.Auth
	hasCred := false
	if v := m.Get(sip.HdrAuthorization); v != "" {
		if c, err := sip.ParseAuth(v); err == nil && strings.EqualFold(c.Scheme, "Digest") {
			cred, hasCred = c, true
		}
	}
	impi := cred.Get("username")
	if impi == "" {
		// TS 23.003 §13.3: derive the private identity from the public one.
		impi = strings.TrimPrefix(strings.TrimPrefix(impu, "sip:"), "sips:")
	}
	if !cfg.SubscriberAllowed(impi, impu) {
		s.M.Registrations.With("scscf", "not_allowed").Inc()
		s.Emit("reg.refused", "scscf", impu, "Registration refused: not in the allowed subscribers", map[string]any{"impi": impi})
		r.Reply(403, "Forbidden (not allowed on this IMS)", nil)
		return
	}
	// Only this network's P-CSCF says whether a REGISTER came over a
	// security association it set up with the handset (TS 24.229
	// §5.2.2.1, TS 33.203 §7.4): from anywhere else integrity-protected is
	// the sender's own claim, and the vectors' keys are not handed out.
	fromCore := s.Node.E.FromCore(m)
	protectedParam := ""
	if fromCore {
		protectedParam = strings.ToLower(cred.Get("integrity-protected"))
	}
	protected := protectedParam == "yes" || protectedParam == "ip-assoc-yes" || protectedParam == "tls-yes"
	viaPCSCF := protectedParam != "" || (fromCore && m.Has(sip.HdrPath))

	binds, removeAll, err := s.parseContacts(m)
	if err != nil {
		if errors.Is(err, errTooBrief) {
			r.Reply(423, "Interval Too Brief", []sip.Header{{Name: sip.HdrMinExpires, Value: strconv.Itoa(cfg.SCSCF.Registration.Min)}})
			return
		}
		r.Reply(400, "Bad Request ("+err.Error()+")", nil)
		return
	}
	dereg := removeAll || (len(binds) > 0 && allZero(binds))
	record, found := s.Reg.Get(impu)
	existing := found && record.State == "registered"

	scheme := cfg.SCSCF.Auth.DefaultScheme
	if alg := cred.Get("algorithm"); hasCred && alg != "" {
		scheme = aka.SchemeForAlgorithm(alg)
	}
	verifiedScheme := ""
	authenticated := false
	if hasCred && cred.Get("nonce") != "" {
		pa := s.auth.get(cred.Get("nonce"))
		switch {
		case pa != nil && cred.Has("auts") && aka.IsAKA(pa.alg):
			data, err := aka.ResyncData(&cred)
			if err != nil {
				r.Reply(403, "Forbidden (bad auts)", nil)
				return
			}
			s.auth.consume(pa.nonce)
			s.M.Auth.With("resync").Inc()
			s.Emit("auth.resync", "scscf", impu, "AKA sequence number re-synchronisation", nil)
			s.challenge(r, impi, impu, pa.scheme, data, viaPCSCF, false)
			return
		case pa != nil && cred.Get("response") != "":
			// The answer counts for the identities the challenge was
			// issued for: the private identity and the public one in To
			// (TS 24.229 §5.4.1.2.1), so credentials for one challenge do
			// not register another public identity.
			ok := strings.EqualFold(pa.impi, impi) && sip.IdentityKey(pa.impu) == sip.IdentityKey(impu)
			if ok {
				if aka.IsAKA(pa.alg) {
					ok = aka.Verify(&cred, m.Method, m.Body, pa.alg, aka.Password(pa.alg, pa.xres, pa.ik, pa.ck), "")
				} else {
					ok = aka.Verify(&cred, m.Method, m.Body, pa.alg, "", pa.ha1)
				}
			}
			s.auth.consume(pa.nonce)
			if !ok {
				s.M.Auth.With("failure").Inc()
				s.Emit("auth.fail", "scscf", impu, "Authentication response did not verify", map[string]any{"impi": impi})
				go s.sarAsync(impi, impu, cx.SATAuthenticationFailure)
				r.Reply(403, "Forbidden (authentication failed)", nil)
				return
			}
			authenticated = true
			s.M.Auth.With("success").Inc()
			verifiedScheme = pa.scheme
		case pa == nil:
			// Unknown or used nonce: fresh challenge with stale=true.
			s.challenge(r, impi, impu, scheme, nil, viaPCSCF, true)
			return
		}
	}
	if !authenticated && protected && existing {
		// Integrity protected re-/de-registration from an already
		// registered UE (TS 24.229 §5.4.1.2.1 / §5.4.1.4): only for the
		// private identity that registered and the bindings it made through
		// the same P-CSCF. Skipping authentication on a re-registration
		// (skip_protected) needs IPsec (TS 33.203 §7.4), which binds the
		// association to the handset that authenticated; it never adds a
		// binding.
		switch {
		case dereg:
			authenticated = protectedFlow(record, impi, m.Values(sip.HdrPath), binds, removeAll)
		case cfg.SCSCF.Auth.SkipProtected && protectedParam == "yes":
			authenticated = protectedFlow(record, impi, m.Values(sip.HdrPath), binds, false)
		}
		if authenticated {
			s.M.Auth.With("protected").Inc()
		}
	}
	if !authenticated {
		s.challenge(r, impi, impu, scheme, nil, viaPCSCF, false)
		return
	}
	s.completeRegistration(r, impi, impu, binds, removeAll, existing, verifiedScheme)
}

var errTooBrief = errors.New("interval too brief")

// protectedFlow reports whether an integrity protected REGISTER may change
// a registration without authenticating again: it is for the private
// identity that registered, and every binding it refreshes or removes (all
// of them for Contact: *) is one that identity made through the P-CSCF the
// request came through (its Path). A new binding always needs
// authentication.
func protectedFlow(rec *registrar.Record, impi string, path []string, binds []*registrar.Contact, removeAll bool) bool {
	if rec == nil || !strings.EqualFold(rec.IMPI, impi) {
		return false
	}
	if removeAll {
		for _, c := range rec.Contacts {
			if !slices.Equal(c.Path, path) {
				return false
			}
		}
		return true
	}
	for _, b := range binds {
		c := rec.Binding(b)
		if c == nil || !slices.Equal(c.Path, path) {
			return false
		}
	}
	return len(binds) > 0
}

func allZero(b []*registrar.Contact) bool {
	now := time.Now()
	for _, c := range b {
		if c.Expires.After(now) {
			return false
		}
	}
	return true
}

// temporaryIMPU reports whether impu is the temporary public identity of
// the private identity impi: sip:<IMSI>@<domain> for <IMSI>@<domain> (TS
// 23.003 §13.4B), as a handset without an ISIM derives both from its IMSI
// (TS 23.003 §13.3). An IMSI has at most 15 digits (TS 23.003 §2.2).
func temporaryIMPU(impi, impu string) bool {
	user, _, ok := strings.Cut(impi, "@")
	if !ok || len(user) < 6 || len(user) > 15 || strings.Trim(user, "0123456789") != "" {
		return false
	}
	return sip.IdentityKey(impu) == sip.IdentityKey("sip:"+impi)
}

// parseContacts turns Contact headers into bindings with resolved expiry.
func (s *SCSCF) parseContacts(m *sip.Message) ([]*registrar.Contact, bool, error) {
	cfg := s.Cfg().SCSCF.Registration
	hdrExp := m.Expires()
	callID := m.CallID()
	cseq, _, _ := m.CSeq()
	ua := m.Get(sip.HdrUserAgent)
	path := m.Values(sip.HdrPath)
	pcscf := ""
	if len(path) > 0 {
		if a, err := sip.ParseAddr(path[0]); err == nil {
			pcscf = a.URI.Host
		}
	} else if m.Recv != nil {
		pcscf = m.Recv.Src.Addr().String()
	}
	received := ""
	if m.Recv != nil {
		received = m.Recv.Src.String()
	}
	now := time.Now()
	var out []*registrar.Contact
	for _, v := range m.Values(sip.HdrContact) {
		a, err := sip.ParseAddr(v)
		if err != nil {
			return nil, false, errors.New("malformed Contact")
		}
		if a.Wildcard {
			if hdrExp != 0 {
				return nil, false, errors.New("Contact * needs Expires: 0")
			}
			return nil, true, nil
		}
		exp := hdrExp
		if v, ok := a.Param("expires"); ok {
			if n, err := strconv.Atoi(v); err == nil {
				exp = n
			}
		}
		if exp < 0 {
			exp = cfg.Default
		}
		if exp > 0 && exp < cfg.Min {
			return nil, false, errTooBrief
		}
		if cfg.Max > 0 && exp > cfg.Max {
			exp = cfg.Max
		}
		inst, _ := a.Param("+sip.instance")
		regID, _ := a.Param("reg-id")
		q, _ := a.Param("q")
		params := sip.DelParam(sip.DelParam(a.Params, "expires"), "q")
		out = append(out, &registrar.Contact{URI: a.URI.String(), Expires: now.Add(time.Duration(exp) * time.Second), Q: q,
			CallID: callID, CSeq: cseq, Path: path, Params: params, Instance: inst, RegID: regID, UserAgent: ua,
			Received: received, PCSCF: pcscf})
	}
	return out, false, nil
}

// challenge fetches vectors with MAR and answers 401.
func (s *SCSCF) challenge(r *proxy.Request, impi, impu, scheme string, resync []byte, withKeys, stale bool) {
	cfg := s.Cfg()
	ctx, cancel := s.Ctx(r.Ctx)
	defer cancel()
	start := time.Now()
	maa, err := s.Cx.MAR(ctx, impi, impu, s.serverName(), scheme, cfg.SCSCF.Auth.Vectors, resync)
	if err != nil {
		s.DiameterDone("Cx", "MAR", start, "error")
		s.Log.Warn("MAR failed", "impi", impi, "err", err)
		r.Reply(500, "Server Internal Error (HSS unreachable)", []sip.Header{{Name: sip.HdrRetryAfter, Value: "30"}})
		return
	}
	s.DiameterDone("Cx", "MAR", start, maa.Result.String())
	if !maa.Result.Success() || len(maa.Items) == 0 {
		s.M.Registrations.With("scscf", "rejected").Inc()
		s.Emit("reg.reject", "scscf", impu, "HSS refused authentication ("+cxReason(maa.Result)+")", map[string]any{"impi": impi})
		r.Reply(403, "Forbidden ("+cxReason(maa.Result)+")", nil)
		return
	}
	item := maa.Items[0]
	if maa.IMPI != "" {
		impi = maa.IMPI
	}
	alg := aka.AlgorithmForScheme(item.Scheme)
	if item.Scheme == "" {
		alg = aka.AlgorithmForScheme(scheme)
	}
	realm := cfg.IMS.Domain
	if u, err := sip.ParseURI(impu); err == nil {
		realm = u.Host
	}
	pa := &pendingAuth{impi: impi, impu: impu, scheme: item.Scheme, alg: alg, realm: realm,
		expires: time.Now().Add(cfg.SCSCF.Auth.NonceTTL.Duration)}
	switch {
	case aka.IsAKA(alg):
		if len(item.Authenticate) < 32 || len(item.Authorization) == 0 {
			r.Reply(403, "Forbidden (no vector)", nil)
			return
		}
		pa.nonce = aka.Nonce(item.Authenticate)
		pa.xres, pa.ck, pa.ik = item.Authorization, item.CK, item.IK
	default:
		if item.DigestHA1 == "" {
			r.Reply(403, "Forbidden (no digest credentials)", nil)
			return
		}
		nb := make([]byte, 24)
		_, _ = rand.Read(nb)
		pa.nonce = base64.StdEncoding.EncodeToString(nb)
		pa.ha1 = item.DigestHA1
		if item.DigestRealm != "" {
			pa.realm = item.DigestRealm
		}
		alg = "MD5"
		pa.alg = alg
	}
	s.auth.put(pa)
	www := aka.Challenge(pa.realm, pa.nonce, alg, pa.ck, pa.ik, withKeys && aka.IsAKA(alg))
	if stale {
		www += ", stale=TRUE"
	}
	s.M.Auth.With("challenge").Inc()
	r.Reply(401, "Unauthorized - challenging the UE", []sip.Header{{Name: sip.HdrWWWAuthenticate, Value: www}})
}

func cxReason(res cx.Result) string {
	if res.Experimental {
		switch res.Code {
		case d.ExpErrorUserUnknown:
			return "user unknown"
		case d.ExpErrorIdentitiesDontMatch:
			return "identities do not match"
		case d.ExpErrorRoamingNotAllowed:
			return "roaming not allowed"
		case d.ExpErrorAuthSchemeNotSupported:
			return "authentication scheme not supported"
		case d.ExpAuthenticationDataUnavailable:
			return "authentication data unavailable"
		case d.ExpErrorIdentityNotRegistered:
			return "identity not registered"
		}
	}
	if res.Code == d.ResultAuthorizationRejected {
		return "authorization rejected"
	}
	return "Diameter " + res.String()
}

// completeRegistration runs SAR, stores the bindings and answers 200 OK.
func (s *SCSCF) completeRegistration(r *proxy.Request, impi, impu string, binds []*registrar.Contact, removeAll, existing bool, verifiedScheme string) {
	cfg := s.Cfg()
	m := r.In
	// The private identity that authenticated, before the HSS names its own.
	authIMPI := impi
	dereg := removeAll || allZero(binds)
	var sat uint32
	switch {
	case dereg:
		sat = 0 // decided after the store update
	case existing:
		sat = cx.SATReRegistration
	default:
		sat = cx.SATRegistration
	}
	var userData []byte
	var sub *ifc.Subscription
	var ccf, ecf []string
	if sat != 0 {
		ctx, cancel := s.Ctx(r.Ctx)
		start := time.Now()
		saa, err := s.registrationAssignment(ctx, m, impi, impu, sat, existing, binds, verifiedScheme)
		cancel()
		if err != nil {
			s.DiameterDone("Cx", "SAR", start, "error")
			r.Reply(500, "Server Internal Error (SAR failed)", []sip.Header{{Name: sip.HdrRetryAfter, Value: "30"}})
			return
		}
		s.DiameterDone("Cx", "SAR", start, saa.Result.String())
		if !saa.Result.Success() {
			s.M.Registrations.With("scscf", "rejected").Inc()
			r.Reply(403, "Forbidden ("+cxReason(saa.Result)+")", nil)
			return
		}
		if len(saa.UserData) > 0 {
			userData = saa.UserData
			if sub, err = ifc.Parse(userData); err != nil {
				s.Log.Warn("user data not understood", "impi", impi, "err", err)
				r.Reply(500, "Server Internal Error (bad user profile)", nil)
				return
			}
		}
		for _, x := range []string{saa.PrimaryCCF, saa.SecondaryCCF} {
			if x != "" {
				ccf = append(ccf, x)
			}
		}
		for _, x := range []string{saa.PrimaryECF, saa.SecondaryECF} {
			if x != "" {
				ecf = append(ecf, x)
			}
		}
		if impi2 := saa.IMPI; impi2 != "" {
			impi = impi2
		}
	}
	if sub != nil && len(sub.AllIdentities()) > 0 && sub.ProfileFor(impu) == nil {
		switch {
		case temporaryIMPU(authIMPI, impu):
			// A handset without an ISIM registers the temporary public
			// identity derived from the IMSI of its private identity (TS
			// 23.003 §13.3, §13.4B), which some HSSs leave out of the
			// profile. It names the subscriber that just authenticated,
			// and the registration covers the whole subscription.
			s.Log.Debug("temporary public identity not in the profile", "impi", impi, "impu", impu)
		case cfg.SCSCF.IMPUCheckLogOnly():
			s.M.Registrations.With("scscf", "unlisted").Inc()
			s.Log.Warn("public identity not in the private identity's profile, registered (scscf.impu_check: log)", "impi", impi, "impu", impu)
			if !existing {
				s.Emit("reg.unlisted", "scscf", impu, "Registered an identity the subscriber's profile does not list (scscf.impu_check: log)", map[string]any{"impi": impi})
			}
		default:
			// The HSS's profile for the private identity that
			// authenticated does not hold the public identity in To: that
			// identity is someone else's, whatever the HSS assigned (TS
			// 29.228 §6.1.2, TS 24.229 §5.4.1.2.2).
			s.M.Registrations.With("scscf", "rejected").Inc()
			s.Log.Warn("registration refused: public identity not in the private identity's profile", "impi", impi, "impu", impu)
			s.Emit("reg.reject", "scscf", impu, "Registration refused: identity not in the subscriber's profile", map[string]any{"impi": impi})
			if !existing {
				go s.sarAsync(impi, impu, cx.SATUserDeregistration)
			}
			r.Reply(403, "Forbidden (public identity not in the subscription)", nil)
			return
		}
	}
	if sub != nil {
		if id := sub.Identity(impu); id != nil && id.Barred {
			// A barred IMPU may register only within an implicit set that
			// has a usable identity (TS 23.228 §4.3.3.4); it is never used.
			s.Log.Debug("registering barred identity through its implicit set", "impu", impu)
		}
	}
	gruu := supportsGRUU(m)
	rec, events := s.Reg.Save(registrar.Registration{IMPI: impi, IMPU: impu, UserData: userData, Sub: sub, CCF: ccf, ECF: ecf,
		Contacts: binds, RemoveAll: removeAll, MaxContacts: cfg.SCSCF.MaxContacts, GRUU: gruu})

	resp := r.Response(200, "OK")
	now := time.Now()
	pub := gruuIdentity(rec)
	for _, c := range rec.Contacts {
		v := "<" + c.URI + ">" + c.Params + ";expires=" + strconv.Itoa(c.ExpiresIn(now))
		// GRUUs, in pairs (TS 24.229 §5.4.7A, RFC 5627).
		if gruu && c.Instance != "" && c.TempGRUU != "" && pub != "" {
			v += `;pub-gruu="` + pub + ";gr=" + instanceID(c.Instance) + `";temp-gruu="sip:tgruu.` + c.TempGRUU + "@" + s.Cfg().IMS.Domain + `;gr"`
		}
		resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrContact, Value: v})
	}
	for _, p := range m.Values(sip.HdrPath) {
		resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrPath, Value: p})
	}
	if !dereg || len(rec.Contacts) > 0 {
		resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrServiceRoute, Value: "<" + s.selfURI("orig", "") + ">"})
		resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrPAssociatedURI, Value: associatedURIs(rec)})
		if pcfa := chargingAddresses(rec); pcfa != "" {
			resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrPChargingFunctionAddresses, Value: pcfa})
		}
	}
	resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrDate, Value: now.UTC().Format(time.RFC1123)},
		sip.Header{Name: sip.HdrAllow, Value: "INVITE, ACK, CANCEL, BYE, OPTIONS, REGISTER, SUBSCRIBE, NOTIFY, PRACK, UPDATE, MESSAGE, INFO, REFER"})
	r.Send(resp)

	expires := 0
	for _, c := range rec.Contacts {
		if e := c.ExpiresIn(now); e > expires {
			expires = e
		}
	}
	if rec.State == "terminated" {
		s.M.Registrations.With("scscf", "deregistered").Inc()
		s.Emit("reg.deregister", "scscf", impu, "UE deregistered", map[string]any{"impi": impi})
		go s.sarAsync(impi, impu, cx.SATUserDeregistration)
	} else if !existing {
		s.M.Registrations.With("scscf", "registered").Inc()
		s.Emit("reg.register", "scscf", impu, "UE registered", map[string]any{"impi": impi, "contacts": len(rec.Contacts), "expires": expires,
			"user_agent": m.Get(sip.HdrUserAgent)})
	} else {
		s.M.Registrations.With("scscf", "refreshed").Inc()
	}
	for _, ev := range events {
		s.notifyEvent(ev)
	}
	if rec.State == "terminated" {
		s.notifyRecord(rec, "unregistered")
	}
	go s.smsRegister(rec, expires)
	if cfg.SCSCF.ThirdParty {
		regType := ifc.RegRe
		switch {
		case rec.State == "terminated":
			regType = ifc.RegDe
		case !existing:
			regType = ifc.RegInitial
		}
		go s.thirdParty(rec, m, resp, expires, regType)
	}
}

// supportsGRUU tells whether a REGISTER asks for GRUUs.
func supportsGRUU(m *sip.Message) bool {
	for _, v := range m.Values(sip.HdrSupported) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), "gruu") {
				return true
			}
		}
	}
	return false
}

// presentationAOR leaves the identity used with the HSS intact. For a
// registered alias use its number only when the registrar has already
// matched the bare SIP user to a tel: identity in the same set.
func presentationAOR(rec *registrar.Record, raw string) string {
	id := sip.IdentityKey(raw)
	// A short allocated line is ambiguous on its own. Only use its
	// plus spelling when both it and the matching tel identity are
	// explicitly provisioned and available in this registration set.
	if u, err := sip.ParseURI(raw); err == nil && strings.HasPrefix(u.User, "44") && isDigits(u.User) && !u.HasParam("phone-context") {
		u.User = "+" + u.User
		tel := "tel:" + u.User
		if slices.Contains(rec.Implicit, tel) && slices.Contains(rec.Implicit, u.AOR()) && !rec.IsBarred(tel) && !rec.IsBarred(u.AOR()) {
			return u.AOR()
		}
	}
	if slices.Contains(rec.Aliases, id) {
		ids := sip.PlusIdentities(append([]string{id}, rec.Implicit...))
		return sip.IdentityKey(ids[0])
	}
	return id
}

// gruuIdentity is the public identity a public GRUU is built on: the
// registered one in its SIP form, or the default identity when that is
// barred (the IMSI-derived temporary identity).
func gruuIdentity(rec *registrar.Record) string {
	if id := presentationAOR(rec, rec.IMPU); strings.HasPrefix(id, "sip:") && !rec.IsBarred(rec.IMPU) && !rec.IsBarred(id) {
		return id
	}
	for _, id := range rec.Implicit {
		if strings.HasPrefix(id, "sip:") && !rec.IsBarred(id) {
			return id
		}
	}
	return ""
}

// instanceID is a +sip.instance value without its quotes and brackets.
func instanceID(v string) string {
	return strings.Trim(strings.TrimSpace(v), `"<>`)
}

func associatedURIs(rec *registrar.Record) string {
	var parts []string
	seen := map[string]bool{}
	add := func(u string) {
		if k := presentationAOR(rec, u); !seen[k] && !rec.IsBarred(u) && !rec.IsBarred(k) {
			seen[k] = true
			parts = append(parts, "<"+sip.PhoneURI(k)+">")
		}
	}
	// Global numbers are listed with their '+' (sip:+44..;user=phone,
	// tel:+44..), whatever spelling the HSS keeps, so handsets assert and
	// show them that way.
	if sub := rec.Subscription(); sub != nil {
		if p := sub.ProfileFor(rec.IMPU); p != nil {
			var uris []string
			for _, id := range p.Identities {
				if id.URI != "" {
					// Preserve user=phone until the number has been identified.
					uris = append(uris, id.URI)
				}
			}
			for _, u := range sip.PlusIdentities(uris) {
				add(u)
			}
		}
	}
	if !rec.IsBarred(rec.IMPU) {
		add(rec.IMPU)
	}
	return strings.Join(parts, ", ")
}

func chargingAddresses(rec *registrar.Record) string {
	var parts []string
	for _, c := range rec.CCF {
		parts = append(parts, `ccf="`+c+`"`)
	}
	for _, e := range rec.ECF {
		parts = append(parts, `ecf="`+e+`"`)
	}
	return strings.Join(parts, ";")
}

// sarAsync informs the HSS of a state change in the background.
func (s *SCSCF) sarAsync(impi, impu string, sat uint32) {
	ctx, cancel := s.Ctx(context.Background())
	defer cancel()
	start := time.Now()
	saa, err := s.Cx.SAR(ctx, impi, impu, s.serverName(), sat, true, false)
	if err != nil {
		s.DiameterDone("Cx", "SAR", start, "error")
		s.Log.Warn("SAR failed", "impu", impu, "type", sat, "err", err)
		return
	}
	s.DiameterDone("Cx", "SAR", start, saa.Result.String())
}

// onExpired handles a binding that timed out.
func (s *SCSCF) onExpired(ev registrar.Event) {
	if f := s.ActsFor; f != nil && !f(ev.Record) {
		return
	}
	s.notifyEvent(ev)
	if ev.Record.State == "terminated" {
		s.M.Registrations.With("scscf", "expired").Inc()
		s.Emit("reg.expire", "scscf", ev.Record.IMPU, "Registration expired", map[string]any{"impi": ev.Record.IMPI})
		s.notifyRecord(ev.Record, "expired")
		go s.sarAsync(ev.Record.IMPI, ev.Record.IMPU, cx.SATTimeoutDeregistration)
		go s.smsRegister(ev.Record, 0)
		if s.Cfg().SCSCF.ThirdParty {
			go s.thirdParty(ev.Record, nil, nil, 0, ifc.RegDe)
		}
	}
}

// ---------------------------------------------------------------- third-party registration

// thirdParty sends REGISTER to application servers whose iFCs match
// (TS 24.229 §5.4.1.7).
func (s *SCSCF) thirdParty(rec *registrar.Record, req, resp *sip.Message, expires, regType int) {
	sub := rec.Subscription()
	if sub == nil {
		return
	}
	probe := req
	if probe == nil {
		probe = &sip.Message{Method: sip.MethodRegister, RequestURI: "sip:" + s.Cfg().IMS.Domain}
	}
	p := sub.ProfileFor(rec.IMPU)
	if p == nil {
		return
	}
	c := &ifc.Context{Msg: probe, SessionCase: ifc.Originating, RegType: regType, Registered: true}
	for i := range p.IFCs {
		f := &p.IFCs[i]
		if !f.Matches(c) || f.AS.ServerName == "" {
			continue
		}
		as := f.AS
		reg := proxy.NewRequest(sip.MethodRegister, as.ServerName, "<"+s.selfURI("", "")+">;tag="+sip.NewTag(),
			"<"+rec.IMPU+">", sip.NewCallID(s.selfHostPort()), 1)
		reg.Headers = append(reg.Headers,
			sip.Header{Name: sip.HdrContact, Value: "<sip:" + s.selfHostPort() + ">;expires=" + strconv.Itoa(expires)},
			sip.Header{Name: sip.HdrExpires, Value: strconv.Itoa(expires)})
		// The registered identity is often the IMSI's; the set's numbers
		// tell an AS (an SMS server, say) whose services are now reachable.
		if len(rec.Implicit) > 0 {
			reg.Headers = append(reg.Headers, sip.Header{Name: sip.HdrPAssociatedURI, Value: "<" + strings.Join(rec.Implicit, ">, <") + ">"})
		}
		switch {
		case as.IncludeRegisterRequest && req != nil:
			reg.SetBody("message/sip", req.Bytes())
		case as.IncludeRegisterResponse && resp != nil:
			reg.SetBody("message/sip", resp.Bytes())
		}
		if as.ServiceInfo != "" && reg.Body == nil {
			reg.SetBody("application/3gpp-ims+xml", []byte(`<?xml version="1.0"?><ims-3gpp version="1"><service-info>`+xmlEscape(as.ServiceInfo)+`</service-info></ims-3gpp>`))
		}
		// The AS is the iFC's, a server the S-CSCF is configured to use,
		// as for the requests it hands an AS (toAS).
		ctx, cancel := context.WithTimeout(context.Background(), s.Cfg().SCSCF.ISC.Timeout.Duration)
		res, err := s.Node.SendRequestVetted(ctx, reg, "", s.Cfg().SCSCF.ISC.Timeout.Duration)
		cancel()
		switch {
		case err == nil && res.StatusCode/100 == 2:
			s.Reg.AddThirdParty(rec.IMPU, as.ServerName)
			s.M.ISC.With("register_ok").Inc()
		default:
			s.M.ISC.With("register_failed").Inc()
			why := "no response"
			if err == nil {
				why = strconv.Itoa(res.StatusCode) + " " + res.Reason
			}
			s.Log.Info("third-party registration failed", "as", as.ServerName, "impu", rec.IMPU, "why", why)
			if as.DefaultHandling == 1 && regType != ifc.RegDe {
				s.Emit("isc.fail", "scscf", rec.IMPU, "Application server "+as.ServerName+" refused registration; deregistering (default handling: terminate)", nil)
				if removed, ok := s.Reg.Remove(rec.IMPU); ok {
					s.notifyRecord(removed, "rejected")
					go s.sarAsync(rec.IMPI, rec.IMPU, cx.SATAdministrativeDereg)
				}
				return
			}
		}
	}
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}
