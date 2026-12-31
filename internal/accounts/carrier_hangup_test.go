package accounts

import (
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

func carrierDialogFixture() CarrierDialog {
	local := releaseFixture()
	c, p := local.Calls[0], local.Phones[0]
	c.Caller, c.Callee = "+441632960747", "tel:+441632960748"
	p.From = "<tel:+441632960748>;tag=two-tag"
	s := c
	s.Key, s.Function, s.Caller, s.UE = calls.Key("scscf", c.CallID, "orig"), "scscf", "tel:"+c.Caller, ""
	s.Charged, s.Trunk = true, "carrier"
	return CarrierDialog{
		Account: c, Core: s, Phone: p, TAS: true,
		Far:        ReleasePhone{From: p.To, To: "<sip:441632960748@198.51.100.9>;tag=two-tag", Target: "sip:peer@198.51.100.9:5060"},
		TrunkLocal: netip.MustParseAddrPort("192.0.2.1:5080"), Highest: [2]uint32{3, 0},
	}
}

func TestCarrierDialogValidation(t *testing.T) {
	d := carrierDialogFixture()
	for _, tas := range []bool{true, false} {
		for _, anchor := range []string{"", "builtin"} {
			v := d
			v.TAS, v.Account.Media = tas, anchor
			if !v.Valid("one") || v.Valid("another") {
				t.Fatalf("bad baseline for TAS=%v account media=%q", tas, anchor)
			}
		}
	}
	for name, change := range map[string]func(*CarrierDialog){
		"wrong core call":          func(v *CarrierDialog) { v.Core.CallID = "other" },
		"forked core key":          func(v *CarrierDialog) { v.Core.Key += "-branch" },
		"terminating leg":          func(v *CarrierDialog) { v.Core.Leg = "term" },
		"other account":            func(v *CarrierDialog) { v.Account.Key = calls.Key("accounts", "one", "t") },
		"charged account":          func(v *CarrierDialog) { v.Account.Charged = true },
		"external account relay":   func(v *CarrierDialog) { v.Account.Media = "rtpengine" },
		"unanchored core":          func(v *CarrierDialog) { v.Core.Media = "" },
		"unanswered":               func(v *CarrierDialog) { v.Account.State = "early" },
		"ended":                    func(v *CarrierDialog) { v.Core.Ended = time.Now() },
		"guest":                    func(v *CarrierDialog) { v.Core.Guest = "elsewhere" },
		"adopted":                  func(v *CarrierDialog) { v.Account.Adopted = true },
		"nested leg":               func(v *CarrierDialog) { v.Core.Within = "another" },
		"changed number":           func(v *CarrierDialog) { v.Core.Caller = v.Core.Callee },
		"answer tag":               func(v *CarrierDialog) { v.Core.ToTag = "another" },
		"header tag":               func(v *CarrierDialog) { v.Far.To = v.Far.From },
		"changed identity":         func(v *CarrierDialog) { v.Far.From = "<sip:other@ims.example>;tag=one-tag" },
		"header injection":         func(v *CarrierDialog) { v.Phone.From += "\r\nRoute: elsewhere" },
		"trunk parameter":          func(v *CarrierDialog) { v.Core.Trunk += ";sleg=other" },
		"foreign listener":         func(v *CarrierDialog) { v.TrunkLocal = v.Phone.Remote },
		"same listener":            func(v *CarrierDialog) { v.TrunkLocal = v.Phone.Local },
		"unexpected far flow":      func(v *CarrierDialog) { v.Far.Remote = v.Phone.Remote },
		"carrier at phone":         func(v *CarrierDialog) { v.Far.Target = v.Phone.Target },
		"registration sequence":    func(v *CarrierDialog) { v.Phone.Sequence = 0 },
		"invalid forward sequence": func(v *CarrierDialog) { v.Highest[0] = 0 },
		"invalid reverse sequence": func(v *CarrierDialog) { v.Highest[1] = 1 << 31 },
	} {
		v := d
		change(&v)
		if v.Valid("one") {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestCarrierDialogPeer(t *testing.T) {
	d := carrierDialogFixture()
	for target, want := range map[string]string{
		"sip:peer@198.51.100.9":                     "198.51.100.9:5060",
		"sip:peer@[2001:db8::9]:5080;transport=udp": "[2001:db8::9]:5080",
	} {
		d.Far.Target = target
		if ap, ok := d.CarrierPeer(); !ok || ap.String() != want {
			t.Errorf("target %q gave %v, %v", target, ap, ok)
		}
	}
	for _, target := range []string{"", "sip:peer@trunk.example", "sip:peer@127.0.0.1", "sip:peer@0.0.0.0",
		"sip:peer@198.51.100.9:0", "sips:peer@198.51.100.9", "sip:peer:pw@198.51.100.9",
		"sip:peer@198.51.100.9;transport=tcp", "sip:peer@198.51.100.9?Route=other", "sip:peer@198.51.100.9;lr"} {
		d.Far.Target = target
		if _, ok := d.CarrierPeer(); ok || d.Valid("one") {
			t.Errorf("accepted carrier target %q", target)
		}
	}
}

func TestCarrierDialogBye(t *testing.T) {
	d := carrierDialogFixture()
	for _, side := range []struct {
		carrier               bool
		from, to, next, stale string
		want                  uint32
	}{
		{false, d.Phone.To, d.Phone.From, "4 BYE", "3 BYE", 4},
		{true, d.Far.To, d.Far.From, "1 BYE", "0 BYE", 1},
	} {
		m := &sip.Message{Method: sip.MethodBye}
		m.Add(sip.HdrCallID, d.Account.CallID)
		m.Add(sip.HdrFrom, side.from)
		m.Add(sip.HdrTo, side.to)
		m.Add(sip.HdrCSeq, side.next)
		if seq, ok := d.bye(m, side.carrier); !ok || seq != side.want {
			t.Fatalf("valid BYE from carrier=%v gave %d, %v", side.carrier, seq, ok)
		}
		for _, h := range []string{sip.HdrCSeq, sip.HdrFrom, sip.HdrTo, sip.HdrCallID} {
			dup := m.Clone()
			dup.Add(h, m.Get(h))
			if _, ok := d.bye(dup, side.carrier); ok {
				t.Errorf("accepted duplicate %s", h)
			}
		}
		if _, ok := d.bye(m, !side.carrier); ok {
			t.Error("accepted reversed tags")
		}
		for _, seq := range []string{side.stale, "2147483648 BYE", "-1 BYE", "bad", "5 INVITE"} {
			m.Set(sip.HdrCSeq, seq)
			if _, ok := d.bye(m, side.carrier); ok {
				t.Errorf("accepted %q from carrier=%v", seq, side.carrier)
			}
		}
		m.Set(sip.HdrCSeq, side.next)
		m.Method = sip.MethodInfo
		if _, ok := d.bye(m, side.carrier); ok {
			t.Error("accepted another method")
		}
		m.Method = sip.MethodBye
		m.Set(sip.HdrCallID, "other")
		if _, ok := d.bye(m, side.carrier); ok {
			t.Error("accepted another call")
		}
	}
}

func TestCarrierDialogPhoneSource(t *testing.T) {
	p := carrierDialogFixture().Phone
	l := &transport.Listener{Cfg: transport.ListenerConfig{Name: p.Listener, Addr: p.Local, Proto: "UDP"}}
	rv := sip.RecvInfo{Proto: "UDP", Src: p.Remote, Local: p.Local, Socket: l}
	if !p.source(&rv) || p.source(nil) {
		t.Fatal("wrong baseline source")
	}
	for name, change := range map[string]func(*sip.RecvInfo){
		"other source port": func(v *sip.RecvInfo) { v.Src = netip.AddrPortFrom(p.Remote.Addr(), 5061) },
		"other listener":    func(v *sip.RecvInfo) { v.Local = netip.AddrPortFrom(p.Local.Addr(), 5080) },
		"no listener":       func(v *sip.RecvInfo) { v.Socket = nil },
		"forwarded":         func(v *sip.RecvInfo) { v.Loopback = true },
		"stream":            func(v *sip.RecvInfo) { v.Proto = "TCP" },
	} {
		v := rv
		change(&v)
		if p.source(&v) {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestCarrierDialogPolicy(t *testing.T) {
	d := carrierDialogFixture()
	u := User{Username: d.Account.UE, Number: "441632960747", Enabled: true, PSTN: true}
	p := d.Phone
	b := Binding{User: u.Username, Contact: p.Contact, Received: p.Remote.String(), Listener: p.Listener,
		Proto: "udp", CallID: p.Registration, CSeq: p.Sequence, Expires: time.Now().Add(time.Hour)}
	a := &Accounts{Users: &Users{byName: map[string]User{u.Username: u}},
		remote: map[string]map[string][]Binding{u.Username: {"owner": {b}}}}
	if !a.carrierUser(d.Account) || !a.carrierBinding(&d, "owner") || a.carrierBinding(&d, "other") {
		t.Fatal("wrong baseline policy or binding")
	}
	for name, change := range map[string]func(*User){
		"disabled":         func(v *User) { v.Enabled = false },
		"no PSTN":          func(v *User) { v.PSTN = false },
		"recorded":         func(v *User) { v.Record = true },
		"rated":            func(v *User) { v.Rated = true },
		"another number":   func(v *User) { v.Number = "441632960748" },
		"changed username": func(v *User) { v.Username = "other" },
	} {
		v := u
		change(&v)
		a.Users.byName[u.Username] = v
		if a.carrierUser(d.Account) || a.carrierBinding(&d, "owner") {
			t.Errorf("accepted %s", name)
		}
	}
	a.Users.byName[u.Username] = u
	for name, change := range map[string]func(*Binding){
		"expired":          func(v *Binding) { v.Expires = time.Now().Add(-time.Minute) },
		"registered again": func(v *Binding) { v.CallID = "new" },
		"older binding":    func(v *Binding) { v.CSeq-- },
		"changed contact":  func(v *Binding) { v.Contact += ";transport=udp" },
		"changed port":     func(v *Binding) { v.Received = "192.0.2.11:5061" },
	} {
		v := b
		change(&v)
		a.remote[u.Username]["owner"][0] = v
		if a.carrierBinding(&d, "owner") {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestCarrierDialogNationalDialling(t *testing.T) {
	d := carrierDialogFixture()
	d.Account.Callee = "sip:02079460000@voice.test"
	d.Core.Callee = "sip:02079460000@home.test;user=phone"
	if !d.Valid("one") {
		t.Fatal("refused the same national dial string in the home domain")
	}
	for _, v := range []string{"sip:02079460001@home.test;user=phone", "sip:02079460000@home.test", "sip:02079460000@home.test;user=phone;lr", "sip:02079460000@home.test;user=phone?Route=elsewhere"} {
		d.Core.Callee = v
		if d.Valid("one") {
			t.Errorf("accepted a different serving address %q", v)
		}
	}
}
