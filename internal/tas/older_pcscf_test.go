package tas

import (
	"fmt"
	"log/slog"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/scscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// The Paths of olderRig's registrations: a P-CSCF of another cluster node
// that gives no proof of its handsets' transfers, and this node's.
const (
	olderPath = "<sip:term@192.0.2.2:5060;lr>"
	herePath  = "<sip:term@192.0.2.1:5060;lr>"
)

// olderRig is a TAS whose node's S-CSCF holds the registrations the test
// puts (state, and the Path of each binding: nil for none), with
// olderPath an older cluster node's P-CSCF (SetOlderPCSCF).
func olderRig(t *testing.T) (*TAS, func(impu, state string, paths ...[]string)) {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	eng := proxy.NewEngine(nil, nil, nil, log)
	reg := registrar.New()
	eng.NewNode(&scscf.SCSCF{Reg: reg}, proxy.NodeConfig{})
	c := config.Default()
	old := c.IMS.Domain
	c.IMS.Domain = "ims.example.test"
	c.RederiveDomain(old)
	c.ApplyDefaults()
	s := &TAS{Env: core.NewEnv(c, log, eng, nil, nil)}
	s.SetOlderPCSCF(func(path string) bool { return path == olderPath })
	put := func(impu, state string, paths ...[]string) {
		t.Helper()
		rec := &registrar.Record{IMPU: impu, State: state}
		for i, p := range paths {
			rec.Contacts = append(rec.Contacts, &registrar.Contact{URI: fmt.Sprintf("sip:handset%d@192.0.2.%d:5060", i, 60+i),
				Expires: time.Now().Add(time.Hour), Path: p, CallID: fmt.Sprintf("reg-%d", i), Since: time.Now()})
		}
		reg.ApplyRemote(rec)
		if _, got, ok := reg.Contacts(impu); !ok || got.State != state {
			t.Fatalf("%s not held as %s", impu, state)
		}
	}
	return s, put
}

// TestOlderPCSCFEveryBinding (V12A-3): the mixed-cluster exception is for
// a subscriber every one of whose handsets is registered through an older
// node's P-CSCF, in a registration that is registered: one binding
// through this node's P-CSCF, or one without a Path, or a record that is
// not registered, and the subscriber needs the proof. Each case fails if
// the rule took any binding for all, or did not look at the state.
func TestOlderPCSCFEveryBinding(t *testing.T) {
	s, put := olderRig(t)
	for i, c := range []struct {
		what  string
		state string
		paths [][]string
		want  bool
	}{
		{"every binding through the older node", "registered", [][]string{{olderPath}, {olderPath}}, true},
		{"one through the older node, one through this node", "registered", [][]string{{olderPath}, {herePath}}, false},
		{"one through this node, one through the older node", "registered", [][]string{{herePath}, {olderPath}}, false},
		{"one through the older node, one without a Path", "registered", [][]string{{olderPath}, nil}, false},
		{"through the older node, not registered", "unregistered", [][]string{{olderPath}}, false},
		{"through the older node, behind this node's P-CSCF first", "registered", [][]string{{herePath, olderPath}}, false},
	} {
		impu := fmt.Sprintf("sip:+4477009001%02d@ims.example.test", 50+i)
		put(impu, c.state, c.paths...)
		if got := s.olderPCSCFOnly(served{uri: impu, key: s.Key(impu)}); got != c.want {
			t.Errorf("%s: %v, want %v", c.what, got, c.want)
		}
	}
	if s.olderPCSCFOnly(served{uri: "sip:+447700900199@ims.example.test"}) {
		t.Error("a subscriber with no registration: true")
	}
}

// TestOlderNodeExceptionSide (V12A-2): the mixed-cluster exception takes
// a REFER without any proof, for a subscriber registered only through an
// older node's P-CSCF, only from the subscriber's side of the call: the
// Route it has left past the TAS's entry is the route set towards the
// other party (routeKey, as takeover.fromParty judges a party's
// requests). The other party's, with the subscriber's tag, goes on
// towards the subscriber, and is refused; so is any REFER when the two
// sides' route sets are not known apart. A valid proof for another
// identity is refused whatever the side.
func TestOlderNodeExceptionSide(t *testing.T) {
	s, put := olderRig(t)
	const dave = "sip:+447700900104@ims.example.test"
	put(dave, "registered", []string{olderPath})
	sv := served{uri: dave, key: s.Key(dave)}
	if !s.olderPCSCFOnly(sv) {
		t.Fatal("Dave is not registered through the older node only")
	}
	towardsCaller := []string{"<sip:192.0.2.30:5060;lr>", "<sip:192.0.2.31:5060;lr;ue=a1>"}
	towardsCallee := []string{"<sip:192.0.2.30:5060;lr>", "<sip:192.0.2.2:5060;lr;ue=d1>"}
	dialog := func(callerRoutes, calleeRoutes []string) *proxy.Dialog {
		return &proxy.Dialog{CallID: "c1",
			Caller: proxy.DialogSide{To: "<tel:+447700900101>;tag=a1", Routes: callerRoutes},
			Callee: proxy.DialogSide{To: "<tel:+447700900104>;tag=d1", Routes: calleeRoutes}}
	}
	refer := func(fromTag, toTag string) *sip.Message {
		m := &sip.Message{Method: sip.MethodRefer, RequestURI: "sip:192.0.2.7:5060"}
		m.Add(sip.HdrFrom, "<tel:+447700900104>;tag="+fromTag)
		m.Add(sip.HdrTo, "<tel:+447700900101>;tag="+toTag)
		m.Add(sip.HdrCallID, "c1")
		m.Add(sip.HdrCSeq, "5 REFER")
		return m
	}
	for _, c := range []struct {
		what   string
		caller bool // Dave is the caller
		pd     *proxy.Dialog
		route  []string
		want   string
	}{
		{"the callee's own, towards the caller", false, dialog(towardsCaller, towardsCallee), towardsCaller, ""},
		{"the callee's own, its route written another way", false, dialog(towardsCaller, towardsCallee),
			[]string{"<sip:192.0.2.30;LR>", "<sip:192.0.2.31:5060;ue=a1;lr>"}, ""},
		{"the caller's own, towards the callee", true, dialog(towardsCaller, towardsCallee), towardsCallee, ""},
		{"the other party's, towards the callee", false, dialog(towardsCaller, towardsCallee), towardsCallee, transferSubscriberUnproven},
		{"the other party's, towards the caller", true, dialog(towardsCaller, towardsCallee), towardsCaller, transferSubscriberUnproven},
		{"no Route left", false, dialog(towardsCaller, towardsCallee), nil, transferSubscriberUnproven},
		{"another route", false, dialog(towardsCaller, towardsCallee), []string{"<sip:192.0.2.30:5060;lr>"}, transferSubscriberUnproven},
		{"the two sides' route sets alike", false, dialog(towardsCaller, towardsCaller), towardsCaller, transferSubscriberUnproven},
		{"no route set towards the other party", false, dialog(nil, towardsCallee), nil, transferSubscriberUnproven},
		{"no dialog", false, nil, towardsCaller, transferSubscriberUnproven},
	} {
		pc := &proxiedCall{pd: c.pd, s: sv, caller: c.caller}
		before := transferCounted(s, transferUnprovenAllowed)
		if got := s.transferProof(refer("d1", "a1"), c.route, pc); got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
		want := 0.0
		if c.want == "" {
			want = 1
		}
		if n := transferCounted(s, transferUnprovenAllowed) - before; n != want {
			t.Errorf("%s: %v carried out without the proof counted, want %v", c.what, n, want)
		}
	}
	// A proof for another identity, from the subscriber's side too: a
	// handset of this node's in Dave's name.
	pc := &proxiedCall{pd: dialog(towardsCaller, towardsCallee), s: sv}
	m := refer("d1", "a1")
	m.Set(core.HdrAccount, s.SignTransfer("sip:+447700900101@ims.example.test", m))
	if got := s.transferProof(m, towardsCaller, pc); got != transferProofOther {
		t.Errorf("a proof for another identity from Dave's side: %q, want %q", got, transferProofOther)
	}
	// Registered through this node: the proof is needed from either side.
	const erin = "sip:+447700900105@ims.example.test"
	put(erin, "registered", []string{herePath})
	pc = &proxiedCall{pd: dialog(towardsCaller, towardsCallee), s: served{uri: erin, key: s.Key(erin)}}
	if got := s.transferProof(refer("d1", "a1"), towardsCaller, pc); got != transferSubscriberUnproven {
		t.Errorf("a subscriber registered through this node, from its side: %q, want %q", got, transferSubscriberUnproven)
	}
}
