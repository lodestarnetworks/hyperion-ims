package tas

import (
	"log/slog"
	"slices"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// The route sets past the TAS's entry in the call takeoverCall takes
// over: towards the transferor's side (a1), the side the TAS took over,
// and towards the transferee's (b1), the TAS's dialog's.
var (
	takeoverOnward = []string{"<sip:scscf.ims.example.test;lr>", "<sip:192.0.2.11:5062;lr;ue=a1>"}
	takeoverBack   = []string{"<sip:scscf.ims.example.test:6062;lr>", "<sip:192.0.2.12:5062;lr;ue=b1>"}
)

// takeoverCall is a proxied call taken over by a transfer, its takeover
// in the given state: the TAS's dialog with the transferee (tag b1), in
// the transferor's name (tag a1).
func takeoverCall(state int32) (*proxiedCall, *takeover) {
	d := &dialog{callID: "c1", local: "<sip:+447700900101@ims.example.test>;tag=a1", remote: "<sip:+447700900102@ims.example.test>;tag=b1",
		routes: takeoverBack}
	tk := newTakeover(d, "o", takeoverOnward)
	tk.state.Store(state)
	pc := &proxiedCall{}
	pc.held.Store(tk)
	pc.taken.Store(true)
	return pc, tk
}

// TestTakeoverRecords (R11-TRANSFEREE-REQUESTS): a BYE through the TAS's
// other entry in a call it took over leaves the call's record, which is
// the TAS's dialog's until that ends; a transfer that failed leaves an
// ordinary record, dropped as before. Only the record of the takeover is
// forgotten when it ends.
func TestTakeoverRecords(t *testing.T) {
	var p proxiedTable
	for _, state := range []int32{takeoverPending, takeoverReady, takeoverGone} {
		pc, _ := takeoverCall(state)
		other := &proxiedCall{}
		p.put("c1|o", pc)
		p.put("c1|t", other)
		p.drop("c1")
		if p.get("c1|o") != pc || p.get("c1|t") != nil {
			t.Fatalf("state %d: a BYE through the other entry left %v, %v", state, p.get("c1|o"), p.get("c1|t"))
		}
		p.forget("c1|o", &proxiedCall{})
		if p.get("c1|o") != pc {
			t.Fatalf("state %d: another record forgot the takeover's", state)
		}
		p.forget("c1|o", pc)
		if p.get("c1|o") != nil {
			t.Fatalf("state %d: the takeover's record kept", state)
		}
	}
	pc, _ := takeoverCall(takeoverDropped)
	p.put("c1|o", pc)
	p.drop("c1")
	if p.get("c1|o") != nil {
		t.Fatal("a failed transfer's record kept")
	}
}

// TestTakeoverParty (R11-TRANSFEREE-REQUESTS): the takeover answers only
// the party's own requests in the call: its Call-ID, the party's tag in
// From and the transferor's in To.
func TestTakeoverParty(t *testing.T) {
	_, tk := takeoverCall(takeoverReady)
	req := func(callID, from, to string) *sip.Message {
		m := &sip.Message{Method: sip.MethodBye, RequestURI: "sip:as1@127.0.0.1:27060"}
		m.Add(sip.HdrFrom, "<sip:+447700900102@ims.example.test>;tag="+from)
		m.Add(sip.HdrTo, "<sip:+447700900101@ims.example.test>;tag="+to)
		m.Add(sip.HdrCallID, callID)
		m.Add(sip.HdrCSeq, "7 BYE")
		return m
	}
	if !tk.of(req("c1", "b1", "a1")) {
		t.Fatal("the transferee's request is not the takeover's")
	}
	for what, m := range map[string]*sip.Message{
		"the transferor's":   req("c1", "a1", "b1"),
		"another call's":     req("c2", "b1", "a1"),
		"another From tag":   req("c1", "x1", "a1"),
		"another To tag":     req("c1", "b1", "x1"),
		"no To tag":          req("c1", "b1", ""),
		"another call, tags": req("c2", "x1", "x2"),
	} {
		if tk.of(m) {
			t.Errorf("%s request taken as the transferee's", what)
		}
	}
}

// TestTakeoverDirection (R11B-FORGED-TRANSFEREE): a request with the
// transferee's tags is the takeover's only when it comes from the
// transferee's side of the call: past the TAS's entry, its route leads on
// towards the transferor's side, as the transferee's route set does. The
// transferor's leads back towards the transferee, whatever tags it
// carries. A phone that writes the entries in another case, with their
// parameters in another order, the default port written out or in one
// Route header has the same route (as the P-CSCF holds it to).
func TestTakeoverDirection(t *testing.T) {
	pc, tk := takeoverCall(takeoverReady)
	s := &TAS{}
	req := func(from, to string, routes ...string) *sip.Message {
		m := &sip.Message{Method: sip.MethodBye, RequestURI: "sip:+447700900101@ims.example.test"}
		for _, r := range routes {
			m.Add(sip.HdrRoute, r)
		}
		m.Add(sip.HdrFrom, "<sip:+447700900102@ims.example.test>;tag="+from)
		m.Add(sip.HdrTo, "<sip:+447700900101@ims.example.test>;tag="+to)
		m.Add(sip.HdrCallID, "c1")
		m.Add(sip.HdrCSeq, "7 BYE")
		return m
	}
	for what, m := range map[string]*sip.Message{
		"as recorded":  req("b1", "a1", takeoverOnward...),
		"rewritten":    req("b1", "a1", "<sip:SCSCF.ims.example.test:5060;LR>", "<sip:192.0.2.11:5062;ue=a1;lr>"),
		"in one value": req("b1", "a1", takeoverOnward[0]+", "+takeoverOnward[1]),
	} {
		if s.takeoverOf(m, nil, pc) != tk {
			t.Errorf("the transferee's request from its side, its route %s, is not the takeover's", what)
		}
	}
	for what, m := range map[string]*sip.Message{
		"the transferor's, with the transferee's tags": req("b1", "a1", takeoverBack...),
		"the transferor's, with its own":               req("a1", "b1", takeoverBack...),
		"one with no route left":                       req("b1", "a1"),
		"one with part of the route":                   req("b1", "a1", takeoverOnward[0]),
		"one with more than the route":                 req("b1", "a1", append(slices.Clone(takeoverOnward), "<sip:192.0.2.13;lr>")...),
		"one with another last entry":                  req("b1", "a1", takeoverOnward[0], "<sip:192.0.2.11:5062;lr;ue=b1>"),
		"one with the entries the other way round":     req("b1", "a1", takeoverOnward[1], takeoverOnward[0]),
	} {
		if s.takeoverOf(m, nil, pc) != nil {
			t.Errorf("%s request taken as the transferee's", what)
		}
	}
	// When the two sides cannot be told apart by their routes, or the one
	// onward is not known, no request is taken as the party's: it ends at
	// the TAS as the transferor's late requests do.
	for what, onward := range map[string][]string{"the same route both ways": takeoverBack, "no route onward": nil} {
		d := &dialog{callID: "c1", local: "<sip:+447700900101@ims.example.test>;tag=a1", remote: "<sip:+447700900102@ims.example.test>;tag=b1",
			routes: takeoverBack}
		tk := newTakeover(d, "o", onward)
		if tk.fromParty(req("b1", "a1", onward...)) {
			t.Errorf("%s: a request taken as the transferee's", what)
		}
	}
}

// TestTransferPanicContained (R11B-RUNTRANSFER-RECOVER): a panic in the
// goroutine carrying out a transfer ends that transfer, and its call,
// only. The process goes on and the panic is counted once; the takeover
// is dropped, so that the TAS's dialog answers none of the transferee's
// requests; the call's record and its parties counted busy are released;
// the TAS's dialogs with the transferor and the transferee end; and the
// media the transfer opened is closed.
func TestTransferPanicContained(t *testing.T) {
	srv, err := mrf.NewServer("127.0.0.213", "", 47120, 47139)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"accepted", "endpoints"} {
		t.Run(step, func(t *testing.T) {
			tm := transport.NewManager(nil)
			t.Cleanup(tm.Close)
			eng := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), slog.New(slog.DiscardHandler))
			cfg := config.Default()
			s := &TAS{Env: core.NewEnv(cfg, slog.New(slog.DiscardHandler), eng, nil, nil)}
			s.Node = eng.NewNode(s, NodeConfig(cfg))
			s.busy.calls = map[string]busyEntry{}
			s.media.Store(srv)
			// The TAS's dialogs with the transferor and the transferee, with
			// no next hop: what they send goes nowhere.
			da, db := s.newDialog("leg"), s.newDialog("leg")
			da.callID, da.local, da.remote = "c1", "<sip:+447700900102@ims.example.test>;tag=b1", "<sip:+447700900101@ims.example.test>;tag=a1"
			db.callID, db.local, db.remote = "c1", "<sip:+447700900101@ims.example.test>;tag=a1", "<sip:+447700900102@ims.example.test>;tag=b1"
			pc := &proxiedCall{pd: &proxy.Dialog{CallID: "c1"}, caller: true, since: time.Now()}
			tk := newTakeover(db, "o", takeoverOnward)
			pc.held.Store(tk)
			pc.taken.Store(true)
			s.proxied.put("c1|o", pc)
			s.busy.start("c1", "447700900101")
			tk.hook = func(at string) {
				if at == step {
					panic("a test panic in the transfer at " + at)
				}
			}
			before := safe.Panics()
			s.runTransfer(pc, tk, da, db, "tel:+447700900103", "")
			if n := safe.Panics() - before; n != 1 {
				t.Errorf("%d panics recovered, want 1", n)
			}
			if st := tk.state.Load(); st != takeoverDropped {
				t.Errorf("the takeover is in state %d, want dropped", st)
			}
			if s.proxied.get("c1|o") != nil {
				t.Error("the call's record kept")
			}
			if n := s.busy.active("447700900101"); n != 0 {
				t.Errorf("the transferor counted busy %d times", n)
			}
			if !da.done() || !db.done() {
				t.Errorf("the TAS's dialogs not ended: the transferor's %t, the transferee's %t", da.done(), db.done())
			}
			if n := srv.Active(); n != 0 {
				t.Errorf("%d media endpoints left open", n)
			}
		})
	}
}
