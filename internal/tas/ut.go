package tas

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/aka"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sh"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// The Ut interface (TS 24.623): handsets read and change their
// supplementary services with XCAP over HTTP, authenticated with the
// Generic Bootstrapping Architecture (TS 33.220, TS 24.109): the handset
// first bootstraps at the BSF with HTTP Digest AKA (a vector from the HSS),
// getting a B-TID and the key Ks = CK||IK; the XCAP server (the NAF) then
// takes HTTP Digest with the B-TID as username and Ks_NAF, derived from Ks
// for its own name, as password.

// UtBackend gives the Ut server what lives elsewhere in the node.
type UtBackend struct {
	// Certificate returns the active, hostname-checked TLS certificate.
	Certificate func() *tls.Certificate
	// Vector gets an AKA vector for a private identity: RAND||AUTN, XRES,
	// CK, IK.
	Vector func(ctx context.Context, impi string) (randAutn, xres, ck, ik []byte, err error)
	// Identities lists a private identity's public identities.
	Identities func(impi string) []string
	// Resync, when set, gets a vector after the handset's USIM found the
	// sequence number out of range: data is RAND||AUTS, which the MAR
	// carries for the HSS to resynchronise (TS 33.102 §6.3.5, TS 29.229).
	// Without it a fresh vector is asked for.
	Resync func(ctx context.Context, impi string, data []byte) (randAutn, xres, ck, ik []byte, err error)
}

type bootstrap struct {
	impi    string
	rand    []byte
	ks      []byte
	expires time.Time
}

type bsfPending struct {
	realm        string
	impi         string
	xres, ck, ik []byte
	rand         []byte
	created      time.Time
}

type utState struct {
	mu      sync.Mutex
	pending map[string]*bsfPending // nonce -> challenge
	latest  map[string]string      // IMPI -> its latest challenge's nonce
	btids   map[string]*bootstrap  // B-TID -> keys
	nonces  map[string]*nafNonce   // NAF challenges and used nonce counts
	limits  bsfLimits              // vectors asked of the HSS (ut_limits.go)
}

func (u *utState) init() {
	u.pending, u.latest, u.btids, u.nonces = map[string]*bsfPending{}, map[string]string{}, map[string]*bootstrap{}, map[string]*nafNonce{}
}

func (u *utState) sweep(now time.Time) {
	u.limits.sweep(now)
	u.mu.Lock()
	defer u.mu.Unlock()
	for k, v := range u.pending {
		if now.Sub(v.created) > 2*time.Minute {
			delete(u.pending, k)
		}
	}
	for impi, n := range u.latest {
		if u.pending[n] == nil {
			delete(u.latest, impi)
		}
	}
	for k, v := range u.btids {
		if now.After(v.expires) {
			delete(u.btids, k)
		}
	}
	for k, v := range u.nonces {
		if now.Sub(v.issued) > 5*time.Minute {
			delete(u.nonces, k)
		}
	}
}

// KsNAF derives the NAF key (TS 33.220 Annex B.2): HMAC-SHA-256 of Ks over
// FC=0x01 || "gba-me" || RAND || IMPI || NAF_ID, each with its length.
func KsNAF(ks, rnd []byte, impi, nafFQDN string) []byte {
	protocol, _ := nafProtocol(nil)
	return ksNAFProtocol(ks, rnd, impi, nafFQDN, protocol)
}

func ksNAFProtocol(ks, rnd []byte, impi, nafFQDN string, protocol [5]byte) []byte {
	nafID := append([]byte(nafFQDN), protocol[:]...)
	s := []byte{0x01}
	for _, p := range [][]byte{[]byte("gba-me"), rnd, []byte(impi), nafID} {
		s = append(s, p...)
		s = binary.BigEndian.AppendUint16(s, uint16(len(p)))
	}
	m := hmac.New(sha256.New, ks)
	m.Write(s)
	return m.Sum(nil)
}

// UtHandler serves the BSF (any path) and XCAP (/simservs.ngn.etsi.org/).
func (t *TAS) UtHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/simservs.ngn.etsi.org/") {
			t.xcap(w, r)
			return
		}
		t.bsf(w, r)
	})
}

func digestCred(r *http.Request) (sip.Auth, bool) {
	v := r.Header.Get("Authorization")
	if v == "" {
		return sip.Auth{}, false
	}
	a, err := sip.ParseAuth(v)
	return a, err == nil && strings.EqualFold(a.Scheme, "Digest")
}

// A USIM derives the default BSF from the PLMN. An ISIM derives it from
// the IMPI's realm, which also contains the "ims" label (TS 23.003 §16.2).
// A site-specified BSF outside the derived domain keeps its configured name.
func (t *TAS) bsfRealm(requested string) bool {
	cfg := t.Cfg()
	if requested == cfg.TAS.Ut.BSFHost {
		return true
	}
	domain := strings.TrimSuffix(cfg.IMS.Domain, ".3gppnetwork.org")
	plmn, standard := strings.CutPrefix(domain, "ims.")
	return standard && domain != cfg.IMS.Domain &&
		cfg.TAS.Ut.BSFHost == "bsf."+plmn+".pub.3gppnetwork.org" &&
		requested == "bsf."+domain+".pub.3gppnetwork.org"
}

// bsf bootstraps a handset (TS 24.109 §4.5.2).
func (t *TAS) bsf(w http.ResponseWriter, r *http.Request) {
	cfg := t.Cfg().TAS.Ut
	if r.Method != http.MethodGet || r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	body, ok := utBody(w, r, 64<<10)
	if !ok {
		return
	}
	cred, ok := digestCred(r)
	if !ok || cred.Get("username") == "" || !t.bsfRealm(cred.Get("realm")) || !utDigestTarget(r, cred.Get("uri")) {
		http.Error(w, "credentials required", http.StatusUnauthorized)
		return
	}
	impi := cred.Get("username")
	nonce := cred.Get("nonce")
	if nonce != "" {
		t.ut.mu.Lock()
		p := t.ut.pending[nonce]
		delete(t.ut.pending, nonce)
		if t.ut.latest[impi] == nonce {
			delete(t.ut.latest, impi)
		}
		t.ut.mu.Unlock()
		if p == nil || p.impi != impi || p.realm != cred.Get("realm") || time.Since(p.created) > 2*time.Minute {
			http.Error(w, "unknown nonce", http.StatusUnauthorized)
			return
		}
		if cred.Has("auts") {
			// The USIM found the sequence number out of range (TS 24.109
			// §4.5.2): the next challenge comes from a resynchronised HSS.
			data, err := aka.ResyncData(&cred)
			if err != nil {
				http.Error(w, "authentication failed", http.StatusForbidden)
				return
			}
			t.bsfChallenge(w, r, cred.Get("realm"), impi, data)
			return
		}
		password := aka.Password("AKAv1-MD5", p.xres, p.ik, p.ck)
		if _, good := utDigestCount(r, &cred); !good || !strings.EqualFold(cred.Get("algorithm"), "AKAv1-MD5") || !aka.Verify(&cred, r.Method, body, "AKAv1-MD5", password, "") {
			t.Emit("tas.ut", "tas", impi, "GBA bootstrapping failed (wrong RES)", nil)
			http.Error(w, "authentication failed", http.StatusForbidden)
			return
		}
		btid := base64.StdEncoding.EncodeToString(p.rand) + "@" + p.realm
		life := time.Now().Add(cfg.KeyLifetime.Duration)
		t.ut.mu.Lock()
		t.ut.btids[btid] = &bootstrap{impi: impi, rand: p.rand, ks: append(append([]byte(nil), p.ck...), p.ik...), expires: life}
		t.ut.mu.Unlock()
		out := []byte(xml.Header + `<BootstrappingInfo xmlns="uri:3gpp-gba"><btid>` + btid + `</btid><lifetime>` +
			life.UTC().Format(time.RFC3339) + `</lifetime></BootstrappingInfo>`)
		ha1 := sip.DigestHA1(md5.New, impi, cred.Get("realm"), password)
		w.Header().Set("Authentication-Info", utAuthInfo(&cred, ha1, out))
		w.Header().Set("Content-Type", "application/vnd.3gpp.bsf+xml")
		_, _ = w.Write(out)
		t.Emit("tas.ut", "tas", impi, "GBA bootstrapped", nil)
		return
	}
	t.bsfChallenge(w, r, cred.Get("realm"), impi, nil)
}

// bsfChallenge answers a bootstrapping request with an AKA challenge, the
// one the IMPI was given less than bsfReuse ago if it is still unanswered
// (ut_limits.go). resync is RAND||AUTS after a synchronisation failure.
func (t *TAS) bsfChallenge(w http.ResponseWriter, r *http.Request, realm, impi string, resync []byte) {
	challenge := func(nonce string) {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Digest realm="%s", nonce="%s", algorithm=AKAv1-MD5, qop="auth-int"`, realm, nonce))
		http.Error(w, "bootstrap", http.StatusUnauthorized)
	}
	now := time.Now()
	if resync == nil {
		t.ut.mu.Lock()
		n := t.ut.latest[impi]
		p := t.ut.pending[n]
		t.ut.mu.Unlock()
		if p != nil && p.realm == realm && now.Sub(p.created) < bsfReuse {
			challenge(n)
			return
		}
	}
	if t.UtBackend.Vector == nil {
		http.Error(w, "no HSS", http.StatusServiceUnavailable)
		return
	}
	done, ok := t.ut.limits.admit(clientSource(r, t.utTrustedProxies()), impi, now)
	if !ok {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "bootstrapping busy", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var ra, xres, ck, ik []byte
	var err error
	if resync != nil && t.UtBackend.Resync != nil {
		ra, xres, ck, ik, err = t.UtBackend.Resync(ctx, impi, resync)
	} else {
		ra, xres, ck, ik, err = t.UtBackend.Vector(ctx, impi)
	}
	done()
	if err != nil || len(ra) < 32 || len(xres) == 0 || len(ck) != 16 || len(ik) != 16 {
		// An identity the HSS does not give a vector for is challenged as
		// any other, with a RAND and AUTN no USIM accepts, so the answer
		// does not tell which private identities exist.
		t.Log.Debug("GBA bootstrapping without a vector", "impi", impi, "err", err)
		ra, xres, ck, ik = randomBytes(32), randomBytes(16), randomBytes(16), randomBytes(16)
	}
	n := aka.Nonce(ra)
	t.ut.mu.Lock()
	t.ut.pending[n] = &bsfPending{realm: realm, impi: impi, xres: xres, ck: ck, ik: ik, rand: append([]byte(nil), ra[:16]...), created: now}
	t.ut.latest[impi] = n
	t.ut.mu.Unlock()
	challenge(n)
}

// nafAuth authenticates an XCAP request with GBA digest and returns the
// bootstrap's private identity.
func (t *TAS) nafAuth(w http.ResponseWriter, r *http.Request, body []byte) (string, *sip.Auth, string) {
	cfg := t.Cfg().TAS.Ut
	realm := "3GPP-bootstrapping@" + cfg.NAFHost
	protocol, supported := nafProtocol(r.TLS)
	if !supported {
		http.Error(w, "unsupported NAF security protocol", http.StatusForbidden)
		return "", nil, ""
	}
	now := time.Now()
	challenge := func(stale bool) {
		algorithms, qop := []string{"MD5"}, "auth-int"
		if r.TLS != nil {
			algorithms, qop = []string{"SHA-256", "MD5"}, "auth,auth-int"
		}
		for _, alg := range algorithms {
			nonce := newNAFNonce(now, alg, protocol)
			v := fmt.Sprintf(`Digest realm="%s", nonce="%s", qop="%s", algorithm=%s`, realm, nonce, qop, alg)
			if stale {
				v += ", stale=true"
			}
			w.Header().Add("WWW-Authenticate", v)
		}
		http.Error(w, "GBA authentication required", http.StatusUnauthorized)
	}
	cred, ok := digestCred(r)
	if !ok || cred.Get("realm") != realm {
		challenge(false)
		return "", nil, ""
	}
	alg := nafAlgorithm(cred.Get("algorithm"))
	if alg == "" {
		http.Error(w, "authentication failed", http.StatusForbidden)
		return "", nil, ""
	}
	issued, fresh := openNAFNonce(cred.Get("nonce"), now, alg, protocol)
	if !fresh {
		challenge(true)
		return "", nil, ""
	}
	t.ut.mu.Lock()
	b := t.ut.btids[cred.Get("username")]
	t.ut.mu.Unlock()
	if b == nil || time.Now().After(b.expires) {
		// Unknown or expired B-TID: the handset bootstraps again (TS 24.109
		// §5.3.2).
		challenge(true)
		return "", nil, ""
	}
	password := base64.StdEncoding.EncodeToString(ksNAFProtocol(b.ks, b.rand, b.impi, cfg.NAFHost, protocol))
	nc, good := utDigestCount(r, &cred)
	ha1 := sip.DigestHA1(sip.DigestHash(alg), cred.Get("username"), realm, password)
	if !good || !aka.Verify(&cred, r.Method, body, alg, "", ha1) {
		http.Error(w, "authentication failed", http.StatusForbidden)
		return "", nil, ""
	}
	t.ut.mu.Lock()
	n := t.ut.nonceCount(cred.Get("nonce"), issued, now)
	accepted := n != nil && n.accept(cred.Get("username"), nc)
	t.ut.mu.Unlock()
	if n == nil {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "Ut busy", http.StatusServiceUnavailable)
		return "", nil, ""
	}
	if !accepted {
		challenge(true)
		return "", nil, ""
	}
	return b.impi, &cred, ha1
}

// xcap serves /simservs.ngn.etsi.org/users/<XUI>/simservs.xml[/~~/node].
func (t *TAS) xcap(w http.ResponseWriter, r *http.Request) {
	body, ok := utBody(w, r, 256<<10)
	if !ok {
		return
	}
	impi, cred, ha1 := t.nafAuth(w, r, body)
	if cred == nil {
		return
	}
	reply := &nafReply{ResponseWriter: w}
	defer reply.finish(cred, ha1)
	w = reply

	path, ok := strings.CutPrefix(r.URL.EscapedPath(), "/simservs.ngn.etsi.org/users/")
	xuiEsc, docNode, hasDoc := strings.Cut(path, "/")
	xui, err := url.PathUnescape(xuiEsc)
	doc, encoded, hasNode := strings.Cut(docNode, "/~~/")
	if !ok || !hasDoc || doc != "simservs.xml" || err != nil || xui == "" {
		http.NotFound(w, r)
		return
	}
	var node string
	if hasNode {
		if node, err = utSelector(encoded, r.URL.RawQuery); err != nil {
			http.NotFound(w, r)
			return
		}
	}
	// The URI selects the document. An intended identity may be an associated
	// alias, but must also belong to the authenticated private identity.
	var ids []string
	if t.UtBackend.Identities != nil {
		ids = t.UtBackend.Identities(impi)
	}
	owns := func(identity string) bool {
		for _, id := range ids {
			if sip.IdentityKey(id) == sip.IdentityKey(identity) {
				return true
			}
		}
		if t.Sh != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
			defer cancel()
			if x, err := t.Sh.UDR(ctx, identity, []uint32{sh.IMSPrivateUserIdentity}, ""); err == nil {
				for _, p := range x.Private() {
					if strings.EqualFold(p, impi) {
						return true
					}
				}
			}
		}
		return false
	}
	if !owns(xui) {
		http.Error(w, "not one of your identities", http.StatusForbidden)
		return
	}
	if values := r.Header.Values("X-3GPP-Intended-Identity"); len(values) != 0 {
		who := strings.Trim(values[0], `"`)
		if len(values) != 1 || who == "" || (who != xui && !owns(who)) {
			http.Error(w, "not one of your identities", http.StatusForbidden)
			return
		}
	}
	if r.Method == http.MethodPut {
		want := "application/vnd.etsi.simservs+xml"
		if hasNode {
			want = "application/xcap-el+xml"
			if strings.HasSuffix(node, "/@active") {
				want = "application/xcap-att+xml"
			}
		}
		tp, _, parseErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if parseErr != nil || tp != want {
			http.Error(w, "unsupported XCAP media type", http.StatusUnsupportedMediaType)
			return
		}
	}
	t.serveSimservs(w, r, t.Key(xui), node, body)
	if hasNode && node == "" && r.Method == http.MethodGet && reply.status == http.StatusOK {
		w.Header().Set("Content-Type", "application/xcap-el+xml")
		if bytes.HasPrefix(reply.body.Bytes(), []byte(xml.Header)) {
			reply.body.Next(len(xml.Header))
		}
	}
}

// ---------------------------------------------------------------- simservs

const simservsNS = "http://uri.etsi.org/ngn/params/xml/simservs/xcap"
const commonPolicyNS = "urn:ietf:params:xml:ns:common-policy"
const oirElement = "originating-identity-presentation-restriction"

var cdivRules = []struct{ id, cond string }{
	{"call-diversion-unconditional", ""}, {"call-diversion-busy", "busy"}, {"call-diversion-no-reply", "no-answer"},
	{"call-diversion-not-reachable", "not-reachable"}, {"call-diversion-not-logged-in", "not-registered"},
}

func (t *TAS) cdivTarget(v string) string {
	if v == "voicemail" {
		return "sip:voicemail@" + t.Cfg().IMS.Domain
	}
	if strings.HasPrefix(v, "sip:") || strings.HasPrefix(v, "tel:") {
		return sip.UKIdentity(v)
	}
	if e := NumberingOf(t.Cfg()).E164(v); e != "" {
		return "tel:+" + e
	}
	return v
}

func cdivField(f *Forwarding, cond string) *string {
	switch cond {
	case "":
		return &f.Unconditional
	case "busy":
		return &f.Busy
	case "no-answer":
		return &f.NoAnswer
	default: // not-reachable, not-registered
		return &f.NotReachable
	}
}

func ruleXML(b *strings.Builder, id string, conds []string, active bool, actions string) {
	fmt.Fprintf(b, `<cp:rule id="%s"><cp:conditions>`, id)
	if !active {
		b.WriteString(`<ss:rule-deactivated/>`)
	}
	for _, c := range conds {
		if c == "media" {
			b.WriteString(`<ss:media>audio</ss:media>`)
			continue
		}
		fmt.Fprintf(b, `<ss:%s/>`, c)
	}
	fmt.Fprintf(b, `</cp:conditions><cp:actions>%s</cp:actions></cp:rule>`, actions)
}

// services renders one service element.
func serviceXML(t *TAS, s Services, name string) (string, bool) {
	var b strings.Builder
	switch name {
	case "originating-identity-presentation":
		fmt.Fprintf(&b, `<ss:originating-identity-presentation active="%t"/>`, s.OIP)
	case oirElement:
		active := s.OIR != "" && s.OIR != "off"
		beh := "presentation-not-restricted"
		if s.OIR == "permanent" || s.OIR == "temporary-restricted" || (!active && s.OIRInactiveRestricted) {
			beh = "presentation-restricted"
		}
		fmt.Fprintf(&b, `<ss:originating-identity-presentation-restriction active="%t"><ss:default-behaviour>%s</ss:default-behaviour></ss:originating-identity-presentation-restriction>`, active, beh)
	case "terminating-identity-presentation-restriction":
		fmt.Fprintf(&b, `<ss:terminating-identity-presentation-restriction active="%t"/>`, s.TIR)
	case "communication-waiting":
		fmt.Fprintf(&b, `<ss:communication-waiting active="%t"/>`, s.CallWaiting)
	case "communication-diversion":
		secs := s.Forwarding.NoReplySeconds
		if secs == 0 {
			secs = int(t.Cfg().TAS.Defaults.NoReply.Seconds())
		}
		fmt.Fprintf(&b, `<ss:communication-diversion active="true"><ss:NoReplyTimer>%d</ss:NoReplyTimer><cp:ruleset>`, secs)
		f := s.Forwarding
		for _, r := range cdivRules {
			target := *cdivField(&f, r.cond)
			var conds []string
			if r.cond != "" {
				conds = []string{r.cond}
			}
			actions := `<ss:forward-to><ss:target>` + xmlEsc(t.cdivTarget(target)) + `</ss:target><ss:notify-caller>true</ss:notify-caller></ss:forward-to>`
			ruleXML(&b, r.id, append(conds, "media"), target != "", actions)
		}
		b.WriteString(`</cp:ruleset></ss:communication-diversion>`)
	case "incoming-communication-barring":
		b.WriteString(`<ss:incoming-communication-barring active="true"><cp:ruleset>`)
		ruleXML(&b, "BAIC", nil, s.Barring.AllIncoming, `<ss:allow>false</ss:allow>`)
		ruleXML(&b, "ACR", []string{"anonymous"}, s.Barring.Anonymous, `<ss:allow>false</ss:allow>`)
		b.WriteString(`</cp:ruleset></ss:incoming-communication-barring>`)
	case "outgoing-communication-barring":
		b.WriteString(`<ss:outgoing-communication-barring active="true"><cp:ruleset>`)
		ruleXML(&b, "BAOC", nil, s.Barring.AllOutgoing, `<ss:allow>false</ss:allow>`)
		ruleXML(&b, "BOIC", []string{"international"}, s.Barring.International, `<ss:allow>false</ss:allow>`)
		ruleXML(&b, "BOIC-exHC", []string{"international-exHC"}, s.Barring.InternationalHome, `<ss:allow>false</ss:allow>`)
		b.WriteString(`</cp:ruleset></ss:outgoing-communication-barring>`)
	default:
		return "", false
	}
	return strings.ReplaceAll(strings.ReplaceAll(b.String(), "<ss:", "<"), "</ss:", "</"), true
}

var simservNames = []string{"originating-identity-presentation", "originating-identity-presentation-restriction",
	"terminating-identity-presentation-restriction", "communication-waiting", "communication-diversion",
	"incoming-communication-barring", "outgoing-communication-barring"}

func renderNode(t *TAS, s Services, node string) ([]byte, string, error) {
	if node == "" {
		var b strings.Builder
		b.WriteString(xml.Header)
		fmt.Fprintf(&b, `<simservs xmlns="%s" xmlns:cp="urn:ietf:params:xml:ns:common-policy">`, simservsNS)
		for _, n := range simservNames {
			x, _ := serviceXML(t, s, n)
			b.WriteString(x)
		}
		b.WriteString(`</simservs>`)
		return []byte(b.String()), "application/vnd.etsi.simservs+xml", nil
	}
	name, sub, _ := strings.Cut(node, "/")
	x, ok := serviceXML(t, s, name)
	if !ok {
		return nil, "", errors.New("no such element")
	}
	x = strings.Replace(x, "<"+name, "<"+name+` xmlns="`+simservsNS+`" xmlns:cp="`+commonPolicyNS+`"`, 1)
	if sub == "" {
		return []byte(x), "application/xcap-el+xml", nil
	}
	n, err := parseXML([]byte(x))
	if err != nil {
		return nil, "", err
	}
	if sub == "@active" {
		return []byte(n.attr["active"]), "application/xcap-att+xml", nil
	}
	if found := n.find(sub); found != nil {
		return found.raw(), "application/xcap-el+xml", nil
	}
	return nil, "", errors.New("no such element")
}

// applyNode changes services from a PUT (or DELETE) at a node.
func applyNode(t *TAS, s *Services, node, method string, body []byte) error {
	name, sub, _ := strings.Cut(node, "/")
	if node == "" {
		root, err := parseXML(body)
		if err != nil {
			return err
		}
		if root.name != "simservs" || root.space != simservsNS {
			return errors.New("expected a simservs document")
		}
		updated := *s
		for _, c := range root.kids {
			if err := applyService(t, &updated, c); err != nil {
				return err
			}
		}
		*s = updated
		return nil
	}
	cur, ok := serviceXML(t, *s, name)
	if !ok {
		return errors.New("no such element")
	}
	el, err := parseXCAPFragment([]byte(cur))
	if err != nil {
		return err
	}
	switch {
	case sub == "":
		if method == http.MethodDelete {
			return errors.New("cannot delete a service")
		}
		if el, err = parseXCAPFragment(body); err != nil {
			return err
		}
		if el.name != name || el.space != simservsNS {
			return errors.New("service element does not match selector")
		}
	case sub == "@active":
		if method == http.MethodDelete {
			return errors.New("cannot delete the active attribute")
		}
		el.attr["active"] = strings.TrimSpace(string(body))
	case name == oirElement && sub == "default-behaviour":
		if method != http.MethodPut {
			return errors.New("cannot delete the default behaviour")
		}
		b, err := parseXCAPFragment(body)
		if err != nil {
			return err
		}
		if b.name != sub || b.space != simservsNS {
			return errors.New("element does not match default-behaviour selector")
		}
		el.kids = []*xnode{b}
	case sub == "NoReplyTimer":
		c := el.find("NoReplyTimer")
		if c == nil {
			return errors.New("no such element")
		}
		c.text = strings.TrimSpace(string(body))
	default:
		// A rule: ruleset/rule[@id="x"].
		set := el.find("ruleset")
		rule, selected := strings.CutPrefix(sub, "ruleset/rule[")
		id := ruleID(sub)
		if set == nil || !selected || !strings.HasSuffix(rule, "]") || strings.Contains(rule, "/") || id == "" {
			return errors.New("unsupported node selector")
		}
		kept := set.kids[:0]
		for _, k := range set.kids {
			if k.attr["id"] != id {
				kept = append(kept, k)
			}
		}
		set.kids = kept
		if method == http.MethodPut {
			r, err := parseXCAPFragment(body)
			if err != nil {
				return err
			}
			if r.space != commonPolicyNS || r.name != "rule" || r.attr["id"] != id {
				return errors.New("rule does not match selector")
			}
			set.kids = append(set.kids, r)
		} else if name == "communication-diversion" {
			// Deleting a forwarding rule switches it off.
			for _, rr := range cdivRules {
				if rr.id == id {
					*cdivField(&s.Forwarding, rr.cond) = ""
				}
			}
		}
	}
	return applyService(t, s, el)
}

func ruleID(sub string) string {
	i := strings.Index(sub, "@id=")
	if i < 0 {
		return ""
	}
	v := strings.Trim(sub[i+4:], `]"'`)
	return strings.Trim(v, `"'`)
}

// applyService reads one service element into the services.
func applyService(t *TAS, s *Services, el *xnode) error {
	if el.space != simservsNS {
		return errors.New("wrong service namespace")
	}
	active := true // simservType default (TS 24.623 §6.3)
	if v, ok := el.attr["active"]; ok {
		switch strings.TrimSpace(v) {
		case "true", "1":
		case "false", "0":
			active = false
		default:
			return errors.New("active must be an XML boolean")
		}
	}
	switch el.name {
	case "originating-identity-presentation":
		s.OIP = active
	case oirElement:
		restricted := true // TS 24.607 §4.10.2 schema default
		if len(el.kids) > 1 || strings.TrimSpace(el.text) != "" {
			return errors.New("invalid OIR service element")
		}
		if len(el.kids) == 1 {
			b := el.kids[0]
			if b.space != simservsNS || b.name != "default-behaviour" || len(b.kids) != 0 {
				return errors.New("expected default-behaviour")
			}
			switch strings.TrimSpace(b.text) {
			case "", "presentation-restricted":
			case "presentation-not-restricted":
				restricted = false
			default:
				return errors.New("unknown OIR default behaviour")
			}
		}
		// Only the temporary mode is configurable over Ut. An unchanged
		// read-only service is allowed in a whole-document replacement.
		if s.OIR == "permanent" {
			if !active || !restricted {
				return errors.New("permanent OIR is provisioned by the operator")
			}
			return nil
		}
		s.OIRInactiveRestricted = !active && restricted
		switch {
		case !active:
			s.OIR = "off"
		case restricted:
			s.OIR = "temporary-restricted"
		default:
			s.OIR = "temporary-allowed"
		}
	case "terminating-identity-presentation-restriction":
		s.TIR = active
	case "communication-waiting":
		if len(el.kids) != 0 || strings.TrimSpace(el.text) != "" {
			return errors.New("invalid communication-waiting element")
		}
		s.CallWaiting = active
	case "communication-diversion":
		if n := el.find("NoReplyTimer"); n != nil {
			var v int
			if _, err := fmt.Sscanf(strings.TrimSpace(n.text), "%d", &v); err == nil && v >= 5 && v <= 180 {
				s.Forwarding.NoReplySeconds = v
			}
		}
		set := el.find("ruleset")
		if set == nil {
			return nil
		}
		for _, r := range set.kids {
			cond, off := "", !active
			if c := r.find("conditions"); c != nil {
				for _, k := range c.kids {
					switch k.name {
					case "rule-deactivated":
						off = true
					case "busy", "no-answer", "not-reachable", "not-registered":
						cond = k.name
					}
				}
			}
			target := ""
			if tg := r.find("actions/forward-to/target"); tg != nil && !off {
				target = strings.TrimSpace(tg.text)
				if strings.HasPrefix(target, "sip:voicemail@") {
					target = "voicemail"
				}
			}
			*cdivField(&s.Forwarding, cond) = target
		}
	case "incoming-communication-barring", "outgoing-communication-barring":
		set := el.find("ruleset")
		if set == nil {
			return nil
		}
		// Only the subscriber's own barring (TS 24.611): the operator's
		// (Barring.Operator) is not in the document. Incoming rules set
		// incoming barring and outgoing rules outgoing barring; an active
		// rule this server cannot carry out is refused rather than
		// ignored, so the handset does not show barring that is not there.
		incoming := el.name == "incoming-communication-barring"
		for _, r := range set.kids {
			on := active
			var kinds []string
			if c := r.find("conditions"); c != nil {
				for _, k := range c.kids {
					switch k.name {
					case "rule-deactivated":
						on = false
					case "media":
						// Every call is barred alike, whatever its media.
					default:
						kinds = append(kinds, k.name)
					}
				}
			}
			if a := r.find("actions/allow"); a != nil && strings.TrimSpace(a.text) == "true" {
				on = false
			}
			kind := strings.Join(kinds, "+")
			b := &s.Barring
			switch {
			case incoming && kind == "anonymous":
				b.Anonymous = on
			case incoming && kind == "":
				b.AllIncoming = on
			case !incoming && kind == "international":
				b.International = on
			case !incoming && kind == "international-exHC":
				b.InternationalHome = on
			case !incoming && kind == "":
				b.AllOutgoing = on
			case on:
				return fmt.Errorf("%s: barring on condition %q is not supported", el.name, kind)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- a small XML tree

type xnode struct {
	space string
	name  string
	attr  map[string]string
	kids  []*xnode
	text  string
}

// An element PUT inherits namespace bindings at its insertion point
// (RFC 4825 §8.2). Generated simservs documents bind the default and cp.
func parseXCAPFragment(body []byte) (*xnode, error) {
	var b bytes.Buffer
	fmt.Fprintf(&b, `<context xmlns="%s" xmlns:cp="%s">`, simservsNS, commonPolicyNS)
	b.Write(body)
	b.WriteString("</context>")
	n, err := parseXML(b.Bytes())
	if err != nil {
		return nil, err
	}
	if len(n.kids) != 1 || strings.TrimSpace(n.text) != "" {
		return nil, errors.New("expected exactly one XML element")
	}
	return n.kids[0], nil
}

func parseXML(b []byte) (*xnode, error) {
	dec := xml.NewDecoder(bytes.NewReader(b))
	var stack []*xnode
	var root *xnode
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch v := tok.(type) {
		case xml.StartElement:
			n := &xnode{space: v.Name.Space, name: v.Name.Local, attr: map[string]string{}}
			for _, a := range v.Attr {
				if a.Name.Space == "" && a.Name.Local != "xmlns" {
					if _, duplicate := n.attr[a.Name.Local]; duplicate {
						return nil, errors.New("duplicate XML attribute")
					}
					n.attr[a.Name.Local] = a.Value
				}
			}
			if len(stack) > 0 {
				p := stack[len(stack)-1]
				p.kids = append(p.kids, n)
			} else {
				if root != nil {
					return nil, errors.New("multiple root elements")
				}
				root = n
			}
			stack = append(stack, n)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].text += string(v)
			} else if strings.TrimSpace(string(v)) != "" {
				return nil, errors.New("text outside root element")
			}
		}
	}
	if root == nil {
		return nil, errors.New("empty document")
	}
	return root, nil
}

func (n *xnode) find(path string) *xnode {
	cur := n
	for _, step := range strings.Split(path, "/") {
		name, _, _ := strings.Cut(step, "[")
		var next *xnode
		for _, k := range cur.kids {
			if k.name == name {
				if id := ruleID(step); id == "" || k.attr["id"] == id {
					next = k
					break
				}
			}
		}
		if next == nil {
			return nil
		}
		cur = next
	}
	return cur
}

func (n *xnode) raw() []byte {
	var b strings.Builder
	var write func(x *xnode)
	write = func(x *xnode) {
		name := x.name
		if x.space == commonPolicyNS {
			name = "cp:" + name
		}
		b.WriteString("<" + name)
		if x == n {
			fmt.Fprintf(&b, ` xmlns="%s" xmlns:cp="%s"`, simservsNS, commonPolicyNS)
		}
		for _, k := range slices.Sorted(maps.Keys(x.attr)) {
			fmt.Fprintf(&b, ` %s="%s"`, k, xmlEsc(x.attr[k]))
		}
		b.WriteString(">")
		b.WriteString(xmlEsc(strings.TrimSpace(x.text)))
		for _, k := range x.kids {
			write(k)
		}
		b.WriteString("</" + name + ">")
	}
	write(n)
	return []byte(b.String())
}
