package app

import (
	"context"
	"encoding/hex"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/aka"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

const (
	testDomain = "ims.mnc001.mcc001.3gppnetwork.org"
	testK      = "465b5ce8b199b49faa5f0a2ee238a6bc"
	testOPc    = "cd63cb71954a9f4e48a5994e37a02baf"
)

// fakeHSS answers Cx like a minimal HSS: test subscribers, MILENAGE
// vectors with the TS 35.207 test keys, S-CSCF assignment by SAR.
type fakeHSS struct {
	identities map[string]string // public identity -> IMSI, frozen before any handlers run
	plain      bool              // number spelling when the index was built
	subs       map[string]string // additional IMSI -> MSISDN entries, frozen with the defaults at start
	mu         sync.Mutex
	sqn        uint64
	scscf      map[string]string // IMSI -> Server-Name
	node       *d.Node
	addr       string
	at         string // where it listens, when not on a loopback port of its own
	sars       []uint32
	flags      []uint32 // SAR-Flags of each SAR
	acrs       []uint32 // Accounting-Record-Type of each ACR (the fake is also a CDF)
	// denyEvents answers event charging (messages) with no credit.
	serving                   *servingHSS
	restoreFeature            bool
	restoreServingUnsupported bool
	restoreSecondIMPI         bool
	denyEvents                bool
	ccrs                      []uint32 // CC-Request-Type of each CCR (the fake is also the OCS)
	// grant, when set, is how many seconds each credit request is granted.
	// Without it, a call gets two seconds and no more.
	grant   atomic.Uint32
	charges []charge // every credit and accounting request
	visited []string // Visited-Network-Identifier of each UAR ("" when absent)
}

// charge is a credit (Ro) or accounting (Rf) request as the fake HSS got it.
type charge struct {
	App, Session, From string
	Type, Number, Used uint32
	Repeat             bool
}

func (h *fakeHSS) charged(app string, m *d.Message, typ, number uint32) {
	c := charge{App: app, Session: m.Str(d.SessionID), From: m.Str(d.OriginHost), Type: typ, Number: number,
		Repeat: m.Flags&d.FlagRetransmitted != 0}
	if ms := m.Find(d.MultipleServicesCreditCtrl); ms != nil {
		c.Used = ms.Child(d.UsedServiceUnit).Child(d.CCTime).Uint32()
	}
	h.mu.Lock()
	h.charges = append(h.charges, c)
	h.mu.Unlock()
}

// chargesOf lists what the fake HSS was asked for one of its two roles.
func (h *fakeHSS) chargesOf(app string) (out []charge) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range h.charges {
		if c.App == app {
			out = append(out, c)
		}
	}
	return out
}

// plainNumbers makes the fake HSS spell numbers as the PyHSS and VectorCore
// templates do, without the '+' (sip:447700900101@domain, tel:447700900101).
var plainNumbers atomic.Bool

func impusOf(imsi, msisdn string) []string {
	return testIdentities(imsi, msisdn, plainNumbers.Load())
}

func testIdentities(imsi, msisdn string, plain bool) []string {
	if plain {
		return []string{"sip:" + imsi + "@" + testDomain, "sip:" + msisdn + "@" + testDomain, "tel:" + msisdn}
	}
	return []string{"sip:" + imsi + "@" + testDomain, "sip:+" + msisdn + "@" + testDomain, "tel:+" + msisdn}
}

// extraIFCs, when set, are InitialFilterCriteria the fake HSS adds to
// every service profile.
var extraIFCs atomic.Value // string

// In large trials the phone generator also answers every Cx request. Avoid
// rebuilding three aliases per subscriber while thousands of audio sockets
// wait for the same scheduler. Keep the old scan as a reference and for
// ambiguous profiles, changed number formats and non-ASCII case folding.
func (h *fakeHSS) indexIdentities() {
	h.identities = nil
	h.plain = plainNumbers.Load()
	ids := make(map[string]string, len(h.subs)*4)
	for i, m := range h.subs {
		if !testDigits(i) || !testDigits(m) {
			return
		}
		for _, u := range append(testIdentities(i, m, h.plain), "tel:"+m, "tel:+"+m) {
			if existing, ok := ids[u]; ok && existing != i {
				return
			}
			ids[u] = i
		}
	}
	h.identities = ids
}

func testDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func (h *fakeHSS) lookup(impu string) (imsi, msisdn string) {
	if h.identities == nil || plainNumbers.Load() != h.plain {
		return h.scanIdentity(impu)
	}
	for i := 0; i < len(impu); i++ {
		if impu[i] >= 0x80 {
			return h.scanIdentity(impu)
		}
	}
	key := strings.ToLower(impu)
	if strings.HasPrefix(key, "tel:") {
		key, _, _ = strings.Cut(key, ";")
	}
	if i, ok := h.identities[key]; ok {
		return i, h.subs[i]
	}
	return "", ""
}

func (h *fakeHSS) scanIdentity(impu string) (imsi, msisdn string) {
	for i, m := range h.subs {
		for _, u := range impusOf(i, m) {
			if strings.EqualFold(u, impu) {
				return i, m
			}
		}
		// As Hyperion HSS does: a tel: URI is found by its MSISDN, with or
		// without the '+'.
		if l := strings.ToLower(impu); strings.HasPrefix(l, "tel:") && strings.TrimPrefix(strings.SplitN(l[4:], ";", 2)[0], "+") == m {
			return i, m
		}
	}
	return "", ""
}

func profile(imsi, msisdn string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><IMSSubscription><PrivateID>` + imsi + "@" + testDomain + `</PrivateID><ServiceProfile>`)
	for i, u := range impusOf(imsi, msisdn) {
		barred := ""
		if i == 0 {
			barred = "<BarringIndication>1</BarringIndication>"
		}
		b.WriteString("<PublicIdentity>" + barred + "<Identity>" + u + "</Identity></PublicIdentity>")
	}
	if x, _ := extraIFCs.Load().(string); x != "" {
		b.WriteString(x)
	}
	b.WriteString(`</ServiceProfile></IMSSubscription>`)
	return b.String()
}

func (h *fakeHSS) start(t *testing.T) {
	// Diameter handlers can still be reading after the test body returns.
	subs := map[string]string{"001010000000001": alicePhone, "001010000000002": bobPhone, "001010000000003": carolPhone}
	maps.Copy(subs, h.subs)
	h.subs = subs
	h.indexIdentities()
	h.scscf = map[string]string{}
	h.node = d.NewNode(d.Config{OriginHost: "hss.test", OriginRealm: testDomain, AllowUnknownPeers: true, Logger: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))})
	app := d.AppSpec{ID: d.AppCx, Vendor: d.Vendor3GPP}
	ans := func(req *d.Message) *d.Message {
		a := req.Answer()
		a.Add(d.VendorSpecificApplicationID.Group(d.VendorID.U32(d.Vendor3GPP), d.AuthApplicationID.U32(d.AppCx)), d.AuthSessionState.U32(1))
		return a
	}
	h.node.Handle(app, d.CmdUserAuthorization, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		impu := req.Str(d.PublicIdentity)
		h.mu.Lock()
		h.visited = append(h.visited, req.Str(d.VisitedNetworkIdentifier))
		h.mu.Unlock()
		imsi, _ := h.lookup(impu)
		if imsi == "" {
			return ans(req).Experimental(d.Vendor3GPP, d.ExpErrorUserUnknown)
		}
		h.mu.Lock()
		name := h.scscf[imsi]
		h.mu.Unlock()
		if name != "" {
			return ans(req).Experimental(d.Vendor3GPP, d.ExpSubsequentRegistration).Add(d.ServerName.Str(name))
		}
		return ans(req).Experimental(d.Vendor3GPP, d.ExpFirstRegistration).Add(d.ServerCapabilities.Group(d.ServerName.Str("sip:scscf." + testDomain + ":26060")))
	})
	h.node.Handle(app, d.CmdMultimediaAuth, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		imsi, _ := h.lookup(req.Str(d.PublicIdentity))
		if imsi == "" {
			return ans(req).Experimental(d.Vendor3GPP, d.ExpErrorUserUnknown)
		}
		k, _ := hex.DecodeString(testK)
		opc, _ := hex.DecodeString(testOPc)
		m, _ := aka.NewMilenage(k, opc, true)
		h.mu.Lock()
		h.sqn += 32
		sqn := h.sqn
		h.mu.Unlock()
		rand := make([]byte, 16)
		for i := range rand {
			rand[i] = byte(sqn) + byte(i*7)
		}
		sqnb := []byte{byte(sqn >> 40), byte(sqn >> 32), byte(sqn >> 24), byte(sqn >> 16), byte(sqn >> 8), byte(sqn)}
		amf := []byte{0x80, 0}
		res, ck, ik, ak := m.F2345(rand)
		autn := make([]byte, 0, 16)
		for i := 0; i < 6; i++ {
			autn = append(autn, sqnb[i]^ak[i])
		}
		autn = append(append(autn, amf...), m.F1(rand, sqnb, amf)...)
		return ans(req).Result(d.ResultSuccess).Add(d.UserName.Str(imsi+"@"+testDomain), d.SIPNumberAuthItems.U32(1),
			d.SIPAuthDataItem.Group(d.SIPItemNumber.U32(1), d.SIPAuthenticationScheme.Str("Digest-AKAv1-MD5"),
				d.SIPAuthenticate.Raw(append(rand, autn...)), d.SIPAuthorization.Raw(res), d.ConfidentialityKey.Raw(ck), d.IntegrityKey.Raw(ik)))
	})
	h.node.Handle(app, d.CmdServerAssignment, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		impu := req.Str(d.PublicIdentity)
		imsi, msisdn := h.lookup(impu)
		if imsi == "" {
			return ans(req).Experimental(d.Vendor3GPP, d.ExpErrorUserUnknown)
		}
		sat := req.U32(d.ServerAssignmentType)
		h.mu.Lock()
		h.sars = append(h.sars, sat)
		h.flags = append(h.flags, req.U32(d.SARFlags))
		if sat == 1 || sat == 2 {
			h.scscf[imsi] = req.Str(d.ServerName)
		} else if sat == 4 || sat == 5 {
			delete(h.scscf, imsi)
		}
		h.mu.Unlock()
		a := ans(req)
		if h.serving != nil && h.serving.answer(req, a, imsi, msisdn) {
			return a
		}
		f := req.Find(d.SupportedFeatures)
		if f != nil && h.restoreFeature {
			if f.Child(d.VendorID).Uint32() != d.Vendor3GPP || f.Child(d.FeatureListID).Uint32() != 1 || f.Child(d.FeatureList).Uint32() != 1<<3 {
				t.Errorf("invalid restoration feature sent")
			}
			if req.U32(d.SARFlags) == 0 && f.Flags&d.FlagMandatory != 0 {
				t.Errorf("capability discovery required an optional feature")
			}
			a.Add(d.SupportedFeatures.Group(d.VendorID.U32(d.Vendor3GPP), d.FeatureListID.U32(1), d.FeatureList.U32(1<<3)))
		}
		if req.U32(d.SARFlags) != 0 {
			if f == nil || f.Flags&d.FlagMandatory == 0 || sat != 3 || req.Str(d.DestinationHost) != "hss.test" {
				t.Errorf("invalid restoration SAR, assignment %d", sat)
			}
			if h.restoreServingUnsupported {
				return a.Experimental(d.Vendor3GPP, 5012)
			}
		}
		if sat == 0 && h.restoreSecondIMPI {
			a.Add(d.AssociatedIdentities.Group(d.UserName.Str("second-private-identity")))
		}
		return a.Result(d.ResultSuccess).Add(d.UserName.Str(imsi+"@"+testDomain), d.CxUserData.Str(profile(imsi, msisdn)))
	})
	h.node.Handle(app, d.CmdLocationInfo, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		impu := req.Str(d.PublicIdentity)
		imsi, _ := h.lookup(impu)
		if imsi == "" {
			return ans(req).Experimental(d.Vendor3GPP, d.ExpErrorUserUnknown)
		}
		h.mu.Lock()
		name := h.scscf[imsi]
		h.mu.Unlock()
		if name == "" {
			return ans(req).Experimental(d.Vendor3GPP, d.ExpErrorIdentityNotRegistered)
		}
		return ans(req).Result(d.ResultSuccess).Add(d.ServerName.Str(name))
	})
	// As the OCS: two seconds of credit for a call, then no more.
	h.node.Handle(d.AppSpec{ID: d.AppCreditControl}, d.CmdCreditControl, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		typ := req.U32(d.CCRequestType)
		h.mu.Lock()
		h.ccrs = append(h.ccrs, typ)
		h.mu.Unlock()
		h.charged("Ro", req, typ, req.U32(d.CCRequestNumber))
		a := req.Answer().Add(d.AuthApplicationID.U32(d.AppCreditControl), d.CCRequestType.U32(typ), d.CCRequestNumber.U32(req.U32(d.CCRequestNumber)))
		if grant := h.grant.Load(); grant > 0 && (typ == 1 || typ == 2) {
			return a.Result(d.ResultSuccess).Add(d.MultipleServicesCreditCtrl.Group(d.GrantedServiceUnit.Group(d.CCTime.U32(grant)), d.ResultCode.U32(d.ResultSuccess)))
		}
		switch typ {
		case 1: // INITIAL_REQUEST
			return a.Result(d.ResultSuccess).Add(d.MultipleServicesCreditCtrl.Group(d.GrantedServiceUnit.Group(d.CCTime.U32(2)), d.ResultCode.U32(d.ResultSuccess)))
		case 2: // UPDATE_REQUEST
			return a.Result(4012) // DIAMETER_CREDIT_LIMIT_REACHED
		case 4: // EVENT_REQUEST
			h.mu.Lock()
			deny := h.denyEvents
			h.mu.Unlock()
			if deny {
				return a.Result(4012)
			}
		}
		return a.Result(d.ResultSuccess)
	})
	// As the CDF (Rf): every accounting record is accepted.
	h.node.Handle(d.AppSpec{ID: d.AppBaseAccounting, Acct: true}, d.CmdAccounting, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		h.mu.Lock()
		h.acrs = append(h.acrs, req.U32(d.AccountingRecordType))
		h.mu.Unlock()
		h.charged("Rf", req, req.U32(d.AccountingRecordType), req.U32(d.AccountingRecordNumber))
		return req.Answer().Add(d.AccountingRecordType.U32(req.U32(d.AccountingRecordType)),
			d.AccountingRecordNumber.U32(req.U32(d.AccountingRecordNumber))).Result(d.ResultSuccess)
	})
	at := h.at
	if at == "" {
		at = "127.0.0.1:0"
	}
	a, err := h.node.Listen("tcp", at, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.addr = a.String()
	h.node.Start()
	t.Cleanup(func() { h.node.Close(context.Background()) })
}

// startIMS runs all three CSCFs against the fake HSS and returns the app
// and a factory for simulated handsets attached to its P-CSCF.
func startIMS(t *testing.T, hss *fakeHSS, tweak func(cfg *config.Config)) (*App, func(imsi string) *ua.UA) {
	t.Helper()
	return startIMSWith(t, hss, tweak, nil)
}

// startIMSWith is startIMS with a hook between creating the node and
// starting it.
func startIMSWith(t *testing.T, hss *fakeHSS, tweak func(cfg *config.Config), beforeStart func(a *App)) (*App, func(imsi string) *ua.UA) {
	t.Helper()
	cfg := config.Default()
	old := cfg.IMS.Domain
	cfg.IMS.Domain = testDomain
	cfg.RederiveDomain(old)
	cfg.Listeners = []config.Listener{
		{Name: "p", Proto: "udp", Address: "127.0.0.1:25060"},
		{Name: "i", Proto: "udp", Address: "127.0.0.1:24060"},
		{Name: "s", Proto: "udp", Address: "127.0.0.1:26060"},
	}
	cfg.PCSCF.Listeners, cfg.ICSCF.Listeners, cfg.SCSCF.Listeners = []string{"p"}, []string{"i"}, []string{"s"}
	cfg.SCSCF.Name = "sip:scscf." + testDomain + ":26060"
	cfg.Diameter.Peers = []config.DiameterPeer{{Host: "hss.test", Realm: testDomain, Address: hss.addr, Transport: "tcp", Applications: []string{"Cx"}}}
	cfg.PCSCF.Subscribe = true
	cfg.SCSCF.RegEvent = true
	cfg.Routing.OnNet = []string{"4477009"}
	cfg.HTTP.Listen = "127.0.0.1:0"
	cfg.Data.Dir = t.TempDir()
	cfg.Security.AdminPassword = "test"
	if tweak != nil {
		tweak(cfg)
	}
	cfg.ApplyDefaults()
	a, err := New(cfg, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	if err != nil {
		t.Fatal(err)
	}
	if beforeStart != nil {
		beforeStart(a)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := a.Start(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); cancel() })
	// Wait for the Diameter connections.
	deadline := time.Now().Add(5 * time.Second)
	for {
		ready := true
		for fn, n := range a.DiameterNodes() {
			if fn != "pcscf" { // the fake HSS has no Rx
				ready = ready && n.OpenPeers() > 0
			}
		}
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Diameter peers did not open")
		}
		time.Sleep(50 * time.Millisecond)
	}
	pcscf := netip.MustParseAddrPort("127.0.0.1:25060")
	newUE := func(imsi string) *ua.UA {
		tr, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tr.Close)
		u, err := ua.New(tr, ua.Config{IMSI: imsi, Domain: testDomain, K: testK, OPc: testOPc, PCSCF: pcscf})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	return a, newUE
}

func TestIMSEndToEnd(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, nil)
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer rcancel()
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(rctx, 600); err != nil {
			var b strings.Builder
			a.Env.M.Reg.WriteProm(&b)
			for _, l := range strings.Split(b.String(), "\n") {
				if strings.HasPrefix(l, "ims_diameter_requests_total") {
					t.Log(l)
				}
			}
			t.Fatalf("register %s: %v", u.IMPU, err)
		}
	}
	if len(alice.ServiceRoute) != 1 || !strings.Contains(alice.ServiceRoute[0], "orig@") {
		t.Fatalf("Service-Route %v", alice.ServiceRoute)
	}
	if len(alice.Associated) == 0 || strings.Contains(alice.Associated[0], "001010000000001") {
		t.Fatalf("P-Associated-URI must start with a non-barred identity: %v", alice.Associated)
	}
	if res, err := alice.SubscribeReg(rctx); err != nil || res.StatusCode != 200 {
		t.Fatalf("reg SUBSCRIBE: %v %+v", err, res)
	}
	time.Sleep(200 * time.Millisecond)
	if alice.Notifies.Load() == 0 {
		t.Fatal("no reg event NOTIFY")
	}
	// Alice calls Bob's number: P -> S(orig) -> I (LIR) -> S(term) -> P -> Bob.
	dlg, res, err := alice.Call(rctx, "tel:+447700900102")
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	if bye, err := alice.Hangup(rctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
	// The operator ends a call from the console: both handsets get a BYE
	// along the call's route, and every leg on the way is released.
	dlg2, res, err := alice.Call(rctx, "tel:+447700900102")
	if err != nil {
		t.Fatalf("second call: %v %+v", err, res)
	}
	bobDlg := bob.Dialog(dlg2.CallID)
	if bobDlg == nil {
		t.Fatal("the callee has no dialog")
	}
	if c, e, err := a.EndCall(calls.Key("scscf", dlg2.CallID, "orig"), "test"); err != nil || c != 200 || e != 200 {
		t.Fatalf("end call: %v (caller answered %d, callee %d)", err, c, e)
	}
	for who, ch := range map[string]chan struct{}{"caller": dlg2.Ended, "callee": bobDlg.Ended} {
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatalf("the %s got no BYE", who)
		}
	}
	if _, _, err := a.EndCall(calls.Key("scscf", dlg2.CallID, "orig"), "test"); err == nil {
		t.Fatal("ending an ended call must fail")
	}
	// Unknown numbers are refused by the home network.
	if _, res, err := alice.Call(rctx, "tel:+447700900999"); err == nil || res == nil || res.StatusCode != 404 {
		t.Fatalf("unknown number: %v %+v", err, res)
	}
	// Every call leg was recorded and released.
	time.Sleep(100 * time.Millisecond)
	if live, _ := a.Calls.Count(); live != 0 {
		for _, c := range a.Calls.Live() {
			t.Logf("live leg %s state %s caller %s callee %s", c.Key, c.State, c.Caller, c.Callee)
		}
		t.Fatalf("%d call legs still live", live)
	}
	legs := map[string]bool{}
	for _, c := range a.Calls.Recent(20, "") {
		legs[c.Function+"/"+c.Leg] = true
		if c.CallID == dlg2.CallID && c.State != "ended" {
			t.Errorf("leg %s of the call the operator ended: state %s", c.Key, c.State)
		}
		if c.CallID == dlg2.CallID && c.Function == "scscf" && c.Leg == "orig" && c.EndedBy != "operator" {
			t.Errorf("the S-CSCF leg must record who ended it, got %q", c.EndedBy)
		}
	}
	for _, want := range []string{"pcscf/orig", "pcscf/term", "scscf/orig", "scscf/term"} {
		if !legs[want] {
			t.Errorf("missing call record %s (have %v)", want, legs)
		}
	}
	// Deregistration tells the HSS.
	if err := bob.Register(rctx, 0); err != nil {
		t.Fatalf("deregister: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	hss.mu.Lock()
	sars := append([]uint32(nil), hss.sars...)
	hss.mu.Unlock()
	found := false
	for _, s := range sars {
		found = found || s == 5
	}
	if !found {
		t.Fatalf("no SAR USER_DEREGISTRATION, saw %v", sars)
	}
}

// TestOnlineChargingCutOff charges an on-net call (scope "all"); when the
// OCS refuses more credit the S-CSCF cuts the call off: BYE to both
// handsets, CCR-T, every leg released.
func TestOnlineChargingCutOff(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.Diameter.Peers[0].Applications = []string{"Cx", "Ro"}
		cfg.SCSCF.Charging.Enabled = true
		cfg.SCSCF.Charging.Scope = "all"
	})
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register %s: %v", u.IMPU, err)
		}
	}
	dlg, res, err := alice.Call(ctx, "tel:+447700900102")
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	bobDlg := bob.Dialog(dlg.CallID)
	if bobDlg == nil {
		t.Fatal("the callee has no dialog")
	}
	// Two seconds granted: more is asked for after one, refused, and the
	// call is cut off.
	start := time.Now()
	for who, ch := range map[string]chan struct{}{"caller": dlg.Ended, "callee": bobDlg.Ended} {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			hss.mu.Lock()
			ccrs := append([]uint32(nil), hss.ccrs...)
			hss.mu.Unlock()
			var m strings.Builder
			a.Env.M.Reg.WriteProm(&m)
			for _, l := range strings.Split(m.String(), "\n") {
				if strings.Contains(l, "Ro") || strings.Contains(l, "ims_ro") {
					t.Log(l)
				}
			}
			t.Fatalf("the %s was not cut off (OCS saw CCR types %v)", who, ccrs)
		}
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Errorf("cut off after %s; the granted time was two seconds", el)
	}
	time.Sleep(200 * time.Millisecond)
	hss.mu.Lock()
	ccrs := append([]uint32(nil), hss.ccrs...)
	hss.mu.Unlock()
	if len(ccrs) != 3 || ccrs[0] != 1 || ccrs[1] != 2 || ccrs[2] != 3 {
		t.Fatalf("CCR types %v, want INITIAL, UPDATE, TERMINATION", ccrs)
	}
	if live, _ := a.Calls.Count(); live != 0 {
		for _, c := range a.Calls.Live() {
			t.Logf("live leg %s state %s", c.Key, c.State)
		}
		t.Fatalf("%d call legs still live", live)
	}
	found := false
	for _, c := range a.Calls.Recent(10, "") {
		if c.Function == "pcscf" && c.CallID == dlg.CallID && c.Reason != "BYE: Credit exhausted" {
			t.Errorf("P-CSCF %s leg must record why the call ended, got %q", c.Leg, c.Reason)
		}
		if c.Function == "scscf" && c.Leg == "orig" && c.CallID == dlg.CallID {
			found = true
			if c.EndedBy != "ocs" || !c.Charged {
				t.Errorf("S-CSCF leg: ended by %q, charged %v", c.EndedBy, c.Charged)
			}
		}
	}
	if !found {
		t.Error("no record of the S-CSCF leg")
	}
}

// TestAllowedSubscribers: with ims.allowed_subscribers set, only matching
// subscribers can register; others get 403 from the P-CSCF.
func TestAllowedSubscribers(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.IMS.AllowedSubscribers = []string{"00101*0001"}
	})
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatalf("the allowed subscriber must register: %v", err)
	}
	err := bob.Register(ctx, 600)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("a subscriber outside the list must get 403, got %v", err)
	}
	hss.mu.Lock()
	sars := len(hss.sars)
	hss.mu.Unlock()
	if sars != 1 {
		t.Fatalf("the HSS must only see the allowed subscriber (SARs: %d)", sars)
	}
	_ = a
}
