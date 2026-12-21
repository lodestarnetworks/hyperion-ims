package app

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TS 24.229 §5.2.2.1: the P-CSCF requires Path of the registrar and names
// the visited network in every REGISTER (replacing whatever the UE put
// there); the I-CSCF passes that name to the HSS in the UAR, where
// Visited-Network-Identifier is mandatory (TS 29.229 §6.1.1).
func TestRegisterNamesVisitedNetwork(t *testing.T) {
	for _, c := range []struct {
		name, configured, want string
	}{
		{"default is the IMS domain", "", testDomain},
		{"configured name with a space", "Lodestar Test Network", "Lodestar Test Network"},
	} {
		t.Run(c.name, func(t *testing.T) {
			hss := &fakeHSS{}
			hss.start(t)
			_, newUE := startIMSWith(t, hss, func(cfg *config.Config) {
				if c.configured != "" {
					cfg.PCSCF.VisitedNetworkID = c.configured
				}
			}, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := newUE("001010000000001").Register(ctx, 600); err != nil {
				t.Fatal(err)
			}
			hss.mu.Lock()
			visited := append([]string(nil), hss.visited...)
			hss.mu.Unlock()
			if len(visited) == 0 {
				t.Fatal("the HSS received no UAR")
			}
			for i, v := range visited {
				if v != c.want {
					t.Errorf("UAR %d Visited-Network-Identifier %q, want %q", i, v, c.want)
				}
			}
		})
	}
}

// The REGISTER on the wire from the P-CSCF to an I-CSCF of its own (a
// separate node): Require: path and the P-CSCF's P-Visited-Network-ID, the
// UE's own value replaced.
func TestPCSCFRegisterOnTheWire(t *testing.T) {
	icscf, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(icscf.Close)
	got := make(chan *sip.Message, 4)
	icscf.SetHandler(func(m *sip.Message) {
		if m.Method == sip.MethodRegister {
			got <- m
			icscf.Respond(m, 403, "Forbidden", "")
		}
	})
	hss := &fakeHSS{}
	hss.start(t)
	startIMSWith(t, hss, func(cfg *config.Config) {
		cfg.PCSCF.ICSCF = "sip:" + icscf.Local().String()
		cfg.PCSCF.VisitedNetworkID = "Lodestar Test Network"
	}, nil)
	phone, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(phone.Close)
	impu := "sip:001010000000001@" + testDomain
	reg := &sip.Message{Method: sip.MethodRegister, RequestURI: "sip:" + testDomain}
	reg.Headers = []sip.Header{
		{Name: sip.HdrMaxForwards, Value: "70"},
		{Name: sip.HdrFrom, Value: "<" + impu + ">;tag=" + sip.NewTag()},
		{Name: sip.HdrTo, Value: "<" + impu + ">"},
		{Name: sip.HdrCallID, Value: sip.NewCallID("")},
		{Name: sip.HdrCSeq, Value: "1 REGISTER"},
		{Name: sip.HdrContact, Value: "<sip:001010000000001@" + phone.Local().String() + ">;expires=600"},
		{Name: sip.HdrSupported, Value: "path"},
		{Name: sip.HdrPVisitedNetworkID, Value: "made-up.example"},
		{Name: sip.HdrAuthorization, Value: `Digest username="001010000000001@` + testDomain + `",realm="` + testDomain + `",uri="sip:` + testDomain + `",nonce="",response=""`},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := phone.Do(ctx, reg, netip.MustParseAddrPort("127.0.0.1:25060"), nil); err != nil {
		t.Fatal(err)
	}
	var m *sip.Message
	select {
	case m = <-got:
	case <-ctx.Done():
		t.Fatal("the REGISTER never reached the I-CSCF")
	}
	if !m.HasOption(sip.HdrRequire, "path") {
		t.Errorf("Require %q, want path", m.GetAll(sip.HdrRequire))
	}
	if !m.Has(sip.HdrPath) {
		t.Error("no Path")
	}
	if v := m.GetAll(sip.HdrPVisitedNetworkID); len(v) != 1 || v[0] != `"Lodestar Test Network"` {
		t.Errorf("P-Visited-Network-ID %q, want the P-CSCF's only", v)
	}
}

const mmtelICSI = "urn:urn-7:3gpp-service.ims.icsi.mmtel"

// TS 24.229 §5.4.3.2 and RFC 6050: the originating S-CSCF asserts the
// service before the iFCs run, from P-Preferred-Service or the ICSI
// feature tag; a P-Asserted-Service from the handset is never trusted, and
// the asserted one does not reach the called handset.
func TestAssertedService(t *testing.T) {
	t.Run("application server sees the asserted service", func(t *testing.T) {
		as, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(as.Close)
		seen := make(chan *sip.Message, 8)
		as.SetHandler(func(m *sip.Message) {
			if m.Method == sip.MethodInvite {
				seen <- m
				as.Respond(m, 486, "Busy Here", "")
			}
		})
		extraIFCs.Store(`<InitialFilterCriteria><Priority>5</Priority><TriggerPoint><ConditionTypeCNF>0</ConditionTypeCNF>` +
			`<SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><Method>INVITE</Method></SPT>` +
			`<SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><SessionCase>0</SessionCase></SPT></TriggerPoint>` +
			`<ApplicationServer><ServerName>sip:` + as.Local().String() + `</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer></InitialFilterCriteria>`)
		t.Cleanup(func() { extraIFCs.Store("") })
		hss := &fakeHSS{}
		hss.start(t)
		_, newUE := startIMSWith(t, hss, func(cfg *config.Config) { cfg.SCSCF.ISC.Enabled = true }, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		alice := newUE("001010000000001")
		if err := alice.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
		feature := sip.Header{Name: sip.HdrAcceptContact, Value: `*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";explicit;require`}
		for _, c := range []struct {
			name  string
			extra []sip.Header
			want  string
		}{
			{"preferred MMTel", []sip.Header{{Name: sip.HdrPPreferredService, Value: mmtelICSI}}, mmtelICSI},
			{"feature tag only", []sip.Header{feature}, mmtelICSI},
			{"handset's own assertion ignored", []sip.Header{{Name: sip.HdrPAssertedService, Value: "urn:urn-7:3gpp-service.ims.icsi.forged"}}, ""},
			{"service not asserted here", []sip.Header{{Name: sip.HdrPPreferredService, Value: "urn:urn-7:3gpp-service.ims.icsi.oma.cpm.session"}}, ""},
		} {
			if _, _, err := alice.CallWith(ctx, "tel:+447700900102", c.extra...); err == nil {
				t.Fatalf("%s: the application server's 486 did not end the call", c.name)
			}
			var m *sip.Message
			select {
			case m = <-seen:
			case <-ctx.Done():
				t.Fatalf("%s: the INVITE never reached the application server", c.name)
			}
			got := m.GetAll(sip.HdrPAssertedService)
			if c.want == "" && len(got) != 0 || c.want != "" && (len(got) != 1 || got[0] != c.want) {
				t.Errorf("%s: P-Asserted-Service %q, want %q", c.name, got, c.want)
			}
			if m.Has(sip.HdrPPreferredService) {
				t.Errorf("%s: P-Preferred-Service went past the S-CSCF", c.name)
			}
		}
	})
	t.Run("called handset does not get it", func(t *testing.T) {
		hss := &fakeHSS{}
		hss.start(t)
		_, newUE := startIMSWith(t, hss, nil, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		alice, bob := newUE("001010000000001"), newUE("001010000000002")
		for _, u := range []*ua.UA{alice, bob} {
			if err := u.Register(ctx, 600); err != nil {
				t.Fatal(err)
			}
		}
		got := make(chan *sip.Message, 1)
		bob.SetOnInvite(func(d *ua.Dialog, m *sip.Message) (int, []byte) {
			got <- m
			return 200, pcmaSDP(41340)
		})
		d, _, err := alice.CallWith(ctx, "tel:+447700900102", sip.Header{Name: sip.HdrPPreferredService, Value: mmtelICSI})
		if err != nil {
			t.Fatal(err)
		}
		m := <-got
		if m.Has(sip.HdrPAssertedService) || m.Has(sip.HdrPPreferredService) {
			t.Errorf("the called handset got P-Asserted-Service %q / P-Preferred-Service %q", m.GetAll(sip.HdrPAssertedService), m.GetAll(sip.HdrPPreferredService))
		}
		_, _ = alice.Hangup(ctx, d)
	})
}

// requestTo builds a request the way a handset would, for sending to an
// address of the test's choosing (Transport.Do adds the Via).
func requestTo(u *ua.UA, method, ruri, to string) *sip.Message {
	m := &sip.Message{Method: method, RequestURI: ruri}
	m.Headers = []sip.Header{
		{Name: sip.HdrMaxForwards, Value: "70"},
		{Name: sip.HdrFrom, Value: "<" + u.IMPU + ">;tag=" + sip.NewTag()},
		{Name: sip.HdrTo, Value: "<" + to + ">"},
		{Name: sip.HdrCallID, Value: sip.NewCallID("")},
		{Name: sip.HdrCSeq, Value: "1 " + method},
		{Name: sip.HdrContact, Value: "<" + u.Contact + ">"},
	}
	return m
}

// inDialogTo is a request inside an existing dialog, for sending to an
// address of the test's choosing.
func inDialogTo(d *ua.Dialog, method string) *sip.Message {
	d.CSeq++
	m := &sip.Message{Method: method, RequestURI: d.Target}
	m.Headers = []sip.Header{{Name: sip.HdrMaxForwards, Value: "70"}}
	for _, r := range d.RouteSet {
		m.Headers = append(m.Headers, sip.Header{Name: sip.HdrRoute, Value: r})
	}
	remote := d.Remote
	if !strings.Contains(remote, "tag=") && d.RemoteTag != "" {
		remote += ";tag=" + d.RemoteTag
	}
	m.Headers = append(m.Headers, sip.Header{Name: sip.HdrFrom, Value: d.Local}, sip.Header{Name: sip.HdrTo, Value: remote},
		sip.Header{Name: sip.HdrCallID, Value: d.CallID}, sip.Header{Name: sip.HdrCSeq, Value: strconv.Itoa(d.CSeq) + " " + method})
	return m
}

// TS 33.203 §7, TS 24.229 §5.2.6.3: once a handset has registered over
// IPsec, its requests are only taken over its security associations. A
// request it sends to the unprotected port is refused (pcscf.unprotected:
// reject, the default), in a dialog too, except a BYE: a call must not
// outlive a lost association. pcscf.unprotected: allow keeps the earlier
// behaviour.
func TestUnprotectedRequestsAfterProtectedRegistration(t *testing.T) {
	unprotected := netip.MustParseAddrPort("127.0.0.1:25060")
	for _, mode := range []string{"", "allow"} {
		name := mode
		if name == "" {
			name = "default"
		}
		t.Run(name, func(t *testing.T) {
			hss := &fakeHSS{}
			hss.start(t)
			app, _ := startIMSWith(t, hss, func(cfg *config.Config) {
				cfg.PCSCF.Unprotected = mode
				cfg.PCSCF.IPsec = config.IPsec{Enabled: true, Addresses: []config.IPsecAddress{
					{Address: "127.0.0.1", PortC: 25100, PortS: 25101, SPIMin: 65536, SPIMax: 66535},
				}}
			}, func(a *App) { a.IPsec.Disabled = true })
			if got := app.Env.Cfg().PCSCF.Unprotected; mode == "" && got != "reject" {
				t.Fatalf("default pcscf.unprotected is %q, want reject", got)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			register := func(imsi, bind string) *ua.UA {
				t.Helper()
				tr, err := ua.Listen(bind)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(tr.Close)
				u, err := ua.New(tr, ua.Config{IMSI: imsi, Domain: testDomain, K: testK, OPc: testOPc, SecAgree: true, PCSCF: unprotected})
				if err != nil {
					t.Fatal(err)
				}
				if err := u.Register(ctx, 600); err != nil {
					t.Fatal(err)
				}
				return u
			}
			alice := register("001010000000001", "127.0.0.2:0")
			bob := register("001010000000002", "127.0.0.3:0")
			if n, secured := app.P.Count(); n != 2 || secured != 2 {
				t.Fatalf("expected two protected registrations, got %d/%d", n, secured)
			}
			refused := func(res *sip.Message) bool {
				return res.StatusCode == 403 && strings.Contains(res.Reason, "protected port")
			}

			// An initial request outside the association.
			res, err := alice.T.Do(ctx, requestTo(alice, sip.MethodOptions, "tel:+447700900102", "tel:+447700900102"), unprotected, nil)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "" && !refused(res) {
				t.Fatalf("unprotected OPTIONS answered %d %s, want 403 (use the protected port)", res.StatusCode, res.Reason)
			}
			if mode == "allow" && refused(res) {
				t.Fatalf("pcscf.unprotected: allow refused an unprotected request")
			}

			// A call over the association, then requests inside it.
			bob.SetOnInvite(func(d *ua.Dialog, m *sip.Message) (int, []byte) { return 200, pcmaSDP(41320) })
			d, _, err := alice.Call(ctx, "tel:+447700900102")
			if err != nil {
				t.Fatalf("protected call: %v", err)
			}
			res, err = alice.T.Do(ctx, inDialogTo(d, sip.MethodInfo), unprotected, nil)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "" && !refused(res) {
				t.Fatalf("unprotected INFO in a dialog answered %d %s, want 403", res.StatusCode, res.Reason)
			}
			if mode == "allow" && refused(res) {
				t.Fatal("pcscf.unprotected: allow refused an unprotected INFO")
			}
			res, err = alice.Send(ctx, d, sip.MethodInfo, "application/dtmf-relay", []byte("Signal=5\r\nDuration=160\r\n"))
			if err != nil || res.StatusCode != 200 {
				t.Fatalf("protected INFO: %v %v", res, err)
			}
			// A BYE still ends the call, protected or not.
			res, err = alice.T.Do(ctx, inDialogTo(d, sip.MethodBye), unprotected, nil)
			if err != nil {
				t.Fatal(err)
			}
			if res.StatusCode != 200 {
				t.Fatalf("unprotected BYE answered %d %s, want 200", res.StatusCode, res.Reason)
			}
		})
	}
}
