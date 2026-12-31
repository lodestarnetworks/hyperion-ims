package pcscf

import (
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func TestTemporaryAgreementVerification(t *testing.T) {
	p := &PCSCF{ues: newTable()}
	ue, local := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1")
	sa := &ipsec.SA{UE: ue, PCSCF: local, PortPS: 6100, PortUC: 4100}
	const client = "ipsec-3gpp;alg=hmac-sha-1-96;spi-c=1280;spi-s=1281"
	const server = "ipsec-3gpp;alg=hmac-sha-1-96;spi-c=2048;spi-s=2049"
	ch := &registrationChallenge{SA: sa, impi: "fixture@test.invalid", client: []string{client}, server: server, expires: time.Now().Add(time.Minute)}
	p.ues.pending[ue] = ch
	for _, tc := range []struct {
		name, client, verify, impi string
		port                       int
		valid                      bool
	}{
		{"matching agreement", client, server, ch.impi, 4100, true},
		{"equivalent parameters", client, "ipsec-3gpp;spi-s=2049;alg=hmac-sha-1-96;spi-c=2048", ch.impi, 4100, true},
		{"missing verification", client, "", ch.impi, 4100, false},
		{"different echoed values", client, client, ch.impi, 4100, false},
		{"changed offer", server, server, ch.impi, 4100, false},
		{"other identity", client, server, "other@test.invalid", 4100, false},
		{"other port", client, server, ch.impi, 4101, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &sip.Message{Recv: &sip.RecvInfo{Local: netip.AddrPortFrom(local, 6100), Src: netip.AddrPortFrom(ue, uint16(tc.port))}}
			m.Add(sip.HdrAuthorization, `Digest username="`+tc.impi+`",response="fixture"`)
			m.Add(sip.HdrSecurityClient, tc.client)
			if tc.verify != "" {
				m.Add(sip.HdrSecurityVerify, tc.verify)
			}
			_, pending, ok := p.registrationSecurity(m)
			if ok != tc.valid || (ok && pending != ch) {
				t.Fatalf("agreement accepted=%t, want %t", ok, tc.valid)
			}
		})
	}
}

func TestRekeyExpiryAndOldSocket(t *testing.T) {
	now := time.Now()
	const grace = 128 * time.Second
	old, next := &ipsec.SA{PortPC: 5100}, &ipsec.SA{PortPC: 5101}
	u := UE{SA: old, NextSA: next, AssociationUntil: now.Add(grace + time.Second)}
	if discard := u.advanceAssociations(now, grace); len(discard) != 0 || u.SA != old {
		t.Fatal("switched before the threshold")
	}
	if discard := u.advanceAssociations(now.Add(time.Second), grace); len(discard) != 0 || u.SA != next || u.RetiringSA != old {
		t.Fatal("failed to use new set when old lifetime approached 64*T1")
	}
	if got := u.advanceAssociations(u.RetireAt, grace); len(got) != 1 || got[0] != old || u.SA != next || u.RetiringSA != nil {
		t.Fatal("retiring old set disturbed the authenticated replacement")
	}
}

func TestRekeySnapshotRestoresOnlyAssociations(t *testing.T) {
	ue, local := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1")
	old := &ipsec.SA{UE: ue, PCSCF: local, PortUC: 4100, PortUS: 4101, PortPC: 5100, PortPS: 6100}
	next := *old
	next.PortUC = 4102
	next.PortPC = 5101
	row := &UE{Contact: "sip:fixture@192.0.2.2:4101", Src: netip.AddrPortFrom(ue, 4100), SA: old, NextSA: &next, Expires: time.Now().Add(time.Hour), AssociationUntil: time.Now().Add(time.Hour)}
	root := t.TempDir() + "/registrations.json"
	p := &PCSCF{ues: newTable()}
	p.ues.byIP[ue] = []*UE{row}
	if err := p.SaveFile(root); err != nil {
		t.Fatal(err)
	}
	sec, err := ipsec.NewManager(34000, 35000)
	if err != nil {
		t.Fatal(err)
	}
	sec.Disabled = true
	restarted := &PCSCF{ues: newTable(), IPsec: sec}
	if n, err := restarted.LoadFile(root); err != nil || n != 1 {
		t.Fatalf("restored %d rows: %v", n, err)
	}
	restored := restarted.ues.byIP[ue][0]
	if restored.NextSA == nil || restored.SA.PortPC != 5100 || restored.NextSA.PortPC != 5101 {
		t.Fatal("lost in-progress association transition")
	}
	restarted.ObserveProtected(&sip.Message{StatusCode: 200, Recv: &sip.RecvInfo{Local: netip.AddrPortFrom(local, 5101), Src: netip.AddrPortFrom(ue, 4101)}})
	if restored.NextSA != nil || restored.SA.PortPC != 5101 || restored.RetiringSA.PortPC != 5100 {
		t.Fatal("first response on new set did not take it into use")
	}
}

// TestAttachedAgainAndAgain: a handset that is switched off and on registers from
// scratch, each time with the same contact. What it had last goes on beside the new
// association for a while. The ones before that are gone, and others can have their
// SPIs. So can they when a new one is taken into use while an old one is retiring.
func TestAttachedAgainAndAgain(t *testing.T) {
	sec, _ := ipsec.NewManager(4096, 4104) // for four associations
	sec.Disabled = true
	p := &PCSCF{Env: core.NewEnv(config.Default(), slog.New(slog.DiscardHandler), nil, events.NewBus(8), nil), ues: newTable(), IPsec: sec}
	ue, local := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1")
	register := func(n int) *ipsec.SA {
		t.Helper()
		pc, ps, err := sec.AllocSPIs()
		if err != nil {
			t.Fatalf("no SPIs for registration %d: %v", n, err)
		}
		sa := &ipsec.SA{UE: ue, PCSCF: local, PortUC: 4100 + n, PortUS: 4101, PortPC: 5100, PortPS: 6100, SPIUC: uint32(100 + n), SPIUS: uint32(200 + n), SPIPC: pc, SPIPS: ps}
		p.ues.pending[ue] = &registrationChallenge{SA: sa}
		m := &sip.Message{Recv: &sip.RecvInfo{Src: netip.AddrPortFrom(ue, uint16(sa.PortUC))}}
		m.Add(sip.HdrContact, "<sip:a@192.0.2.2:4101>")
		r := &sip.Message{StatusCode: 200}
		r.Add(sip.HdrContact, "<sip:a@192.0.2.2:4101>;expires=3600")
		r.Add(sip.HdrPAssociatedURI, "<sip:a@example.test>")
		p.on200(&proxy.Request{In: m}, r, true, nil, false)
		return sa
	}
	var last, now *ipsec.SA
	for n := range 10 {
		last, now = now, register(n)
		if u := p.ues.byIP[ue][0]; u.SA != now || u.RetiringSA != last || sec.Count() != min(2*n+2, 4) {
			t.Fatalf("registered %d times: %d SPIs taken, in use is %v, retiring %v", n+1, sec.Count(), u.SA, u.RetiringSA)
		}
	}
	u := p.ues.byIP[ue][0]
	pc, ps, _ := sec.AllocSPIs()
	u.NextSA = &ipsec.SA{UE: ue, PCSCF: local, PortUC: 4200, PortUS: 4101, PortPC: 5101, PortPS: 6100, SPIPC: pc, SPIPS: ps}
	p.ObserveProtected(&sip.Message{StatusCode: 200, Recv: &sip.RecvInfo{Local: netip.AddrPortFrom(local, 5101), Src: netip.AddrPortFrom(ue, 4101)}})
	eventually(t, "the SPIs of the one that was retiring", func() bool { return sec.Count() == 4 })
	if u.RetiringSA != now || u.SA.SPIPS != ps {
		t.Errorf("in use is %v, retiring %v", u.SA, u.RetiringSA)
	}
}
