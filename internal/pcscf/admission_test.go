package pcscf

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

func TestEdgeReserveRenewal(t *testing.T) {
	p := routeTestPCSCF(t)
	src := netip.MustParseAddrPort("192.0.2.23:40000")
	dst := netip.MustParseAddrPort("198.51.100.6:5061")
	const contact = "sip:device@192.0.2.23:40000"
	const id = "sip:device@lab.invalid"
	conn := &transport.Conn{}
	u := &UE{IMPI: "device@lab.invalid", IMPUs: []string{id}, Contact: contact, ContactKey: contactKey(contact), Expires: time.Now().Add(time.Hour), conn: conn, Src: src, Proto: "TLS"}
	p.ues.byContact[u.ContactKey] = u
	m := &sip.Message{Method: sip.MethodRegister, RequestURI: "sip:lab.invalid", Recv: &sip.RecvInfo{Src: src, Local: dst, Secure: true, Conn: conn, Proto: "TLS"}}
	m.Set(sip.HdrFrom, "<"+id+">;tag=one")
	m.Set(sip.HdrTo, "<"+id+">")
	m.Set(sip.HdrCallID, "reg")
	m.Set(sip.HdrContact, "<"+contact+">;expires=3600")
	m.Set(sip.HdrAuthorization, `Digest username="device@lab.invalid", integrity-protected="yes"`)
	m.Set("Priority", "urgent")
	if !p.EdgeReserve(m) {
		t.Fatal("same authenticated stream refused")
	}
	for name, change := range map[string]func(*sip.Message){
		"other connection": func(x *sip.Message) { x.Recv.Conn = &transport.Conn{} },
		"new port":         func(x *sip.Message) { x.Recv.Src = netip.AddrPortFrom(src.Addr(), 43000) },
		"plain":            func(x *sip.Message) { x.Recv.Secure = false },
		"withdrawal":       func(x *sip.Message) { x.Set(sip.HdrContact, "<"+contact+">;expires=0") },
		"new binding":      func(x *sip.Message) { x.Set(sip.HdrContact, "<sip:other@192.0.2.23:40000>;expires=3600") },
		"extra contact":    func(x *sip.Message) { x.Add(sip.HdrContact, "<sip:extra@192.0.2.23:40000>") },
		"private identity": func(x *sip.Message) { x.Set(sip.HdrAuthorization, `Digest username="other@lab.invalid"`) },
		"public identity": func(x *sip.Message) {
			x.Set(sip.HdrTo, "<sip:other@lab.invalid>")
			x.Set(sip.HdrFrom, "<sip:other@lab.invalid>;tag=one")
		},
		"oversize": func(x *sip.Message) { x.Set("X-Test", strings.Repeat("x", 8193)) },
	} {
		x := m.Clone()
		r := *m.Recv
		x.Recv = &r
		change(x)
		if p.EdgeReserve(x) {
			t.Errorf("%s got extra capacity", name)
		}
	}
	p.ues.mu.Lock()
	admitted := p.EdgeReserve(m)
	p.ues.mu.Unlock()
	if admitted {
		t.Fatal("busy table allowed extra capacity")
	}
	u.Expires = time.Now().Add(-time.Second)
	if p.EdgeReserve(m) {
		t.Fatal("expired binding privileged")
	}
	u.Expires = time.Now().Add(time.Hour)
	// Exercise classification with synthetic transport state only. No
	// security association is installed on the machine.
	u.Proto = "UDP"
	l := &transport.Listener{}
	p.IPsec = &ipsec.Manager{}
	p.SetProtected(map[string][]*transport.Listener{"UDP": {l}}, nil)
	m.Recv = &sip.RecvInfo{Src: src, Local: dst, Socket: l, Proto: "UDP"}
	sa := &ipsec.SA{UE: src.Addr(), PCSCF: dst.Addr(), PortUC: 40000, PortPS: 5061, Kernel: true}
	u.RetiringSA = sa
	if p.EdgeReserve(m) {
		t.Fatal("retiring association privileged")
	}
	u.SA, u.RetiringSA = sa, nil
	if !p.EdgeReserve(m) {
		t.Fatal("active association refused")
	}
	sa.Kernel = false
	if p.EdgeReserve(m) {
		t.Fatal("simulated association privileged")
	}
	sa.Kernel = true
	m.Recv.Socket = &transport.Listener{}
	if p.EdgeReserve(m) {
		t.Fatal("unprotected listener privileged")
	}
}

func TestEdgeReserveRelease(t *testing.T) {
	p := routeTestPCSCF(t)
	p.Calls = calls.NewTable(4, "")
	defer p.Calls.Close()
	for _, leg := range []string{"orig", "term"} {
		key := calls.Key("pcscf", "call", leg)
		p.Calls.Start(&calls.Call{Key: key, CallID: "call", FromTag: "first", UE: "192.0.2.15"})
		entry := p.signedEntry("sip:10.0.0.1:5060;lr;ue;"+leg, "call", []string{"<sip:p.test:5060;lr>", "<sip:s.test:6060;lr>"}, "")
		m := &sip.Message{Method: sip.MethodBye, RequestURI: "sip:other@lab.invalid", Recv: &sip.RecvInfo{Src: netip.MustParseAddrPort("192.0.2.15:5060")}}
		m.Set(sip.HdrCallID, "call")
		from, to := "first", "second"
		if leg == "term" {
			from, to = to, from
		}
		m.Set(sip.HdrFrom, "<sip:device@lab.invalid>;tag="+from)
		m.Set(sip.HdrTo, "<sip:other@lab.invalid>;tag="+to)
		m.Add(sip.HdrRoute, "<"+entry+">")
		m.Add(sip.HdrRoute, "<sip:p.test:5060;lr>, <sip:s.test:6060;lr>")
		if p.EdgeReserve(m) {
			t.Fatal("unanswered dialog accepted")
		}
		p.Calls.Answer(key, "second")
		wire := string(m.Bytes())
		if !p.EdgeReserve(m) || string(m.Bytes()) != wire {
			t.Fatalf("valid %s teardown refused or rewritten", leg)
		}
		for name, change := range map[string]func(*sip.Message){
			"route":        func(x *sip.Message) { x.Add(sip.HdrRoute, "<sip:other.invalid;lr>") },
			"tag":          func(x *sip.Message) { x.Set(sip.HdrTo, "<sip:other@lab.invalid>;tag=different") },
			"unsigned":     func(x *sip.Message) { x.Set(sip.HdrRoute, "<sip:10.0.0.1:5060;lr;ue;"+leg+">") },
			"wrong source": func(x *sip.Message) { x.Recv = &sip.RecvInfo{Src: netip.MustParseAddrPort("192.0.2.18:5060")} },
		} {
			x := m.Clone()
			change(x)
			if p.EdgeReserve(x) {
				t.Fatalf("%s accepted for %s", name, leg)
			}
		}
		p.Calls.End(key, 200, "OK", "test")
		if p.EdgeReserve(m) {
			t.Fatal("ended leg privileged")
		}
	}
}
