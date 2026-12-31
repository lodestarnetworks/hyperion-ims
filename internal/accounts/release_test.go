package accounts

import (
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func releaseFixture() ReleaseDialog {
	now := time.Now()
	d := ReleaseDialog{CoreSteps: []string{"as", "tas=o", "term"}, CoreCreated: now, Highest: [2]uint32{3, 0}}
	for i, user := range []string{"alice", "bob"} {
		c := calls.Call{Function: "accounts", Key: calls.Key("accounts", "one", []string{"o", "t"}[i]), CallID: "one", Leg: []string{"orig", "term"}[i],
			FromTag: "one-tag", ToTag: "two-tag", State: "answered", Created: now, Answered: now, Caller: "alice", Callee: "bob", UE: user, Media: "builtin"}
		d.Calls[i] = c
		addr := []string{"192.0.2.11:5060", "192.0.2.12:5060"}[i]
		headers := [2]string{"<sip:alice@ims.example>;tag=one-tag", "<sip:bob@ims.example>;tag=two-tag"}
		d.Phones[i] = ReleasePhone{Local: netip.MustParseAddrPort("192.0.2.1:5060"), Remote: netip.MustParseAddrPort(addr), Contact: "sip:" + user + "@" + addr,
			Registration: "r-" + user, Sequence: 4, Listener: "edge", From: headers[1-i], To: headers[i], Target: "sip:" + user + "@" + addr}
	}
	return d
}

func TestReleaseRecordBoundaries(t *testing.T) {
	d := releaseFixture()
	if !d.Valid("one") || d.Valid("another") {
		t.Fatal("bad baseline")
	}
	for name, alter := range map[string]func(*ReleaseDialog){
		"duplicate party": func(d *ReleaseDialog) { d.Phones[0].Remote = d.Phones[1].Remote },
		"forged header":   func(d *ReleaseDialog) { d.Phones[0].From += "\r\nRoute: example" },
		"bad contact":     func(d *ReleaseDialog) { d.Phones[1].Contact = "sip:user:pw@ims.example" },
		"target headers":  func(d *ReleaseDialog) { d.Phones[1].Target += "?Route=alice" },
		"wrong tag":       func(d *ReleaseDialog) { d.Phones[0].To = d.Phones[1].To },
		"seq":             func(d *ReleaseDialog) { d.Highest[0] = 1 << 31 },
		"trunk":           func(d *ReleaseDialog) { d.Calls[0].Trunk = "external" },
		"rated":           func(d *ReleaseDialog) { d.Calls[1].Charged = true },
		"unknown path":    func(d *ReleaseDialog) { d.CoreSteps = []string{"as", "term"} },
		"already ended":   func(d *ReleaseDialog) { d.Calls[0].Ended = time.Now() },
		"old state":       func(d *ReleaseDialog) { d.Calls[0].State = "early" },
	} {
		v := d
		alter(&v)
		if v.Valid("one") {
			t.Errorf("accepted %s", name)
		}
	}
	m := &sip.Message{Method: sip.MethodBye}
	m.Add(sip.HdrFrom, d.Phones[0].To)
	m.Add(sip.HdrTo, d.Phones[0].From)
	m.Add(sip.HdrCSeq, "4 BYE")
	if _, _, code := d.sender(m, "t"); code != 481 {
		t.Error("accepted wrong leg")
	}
	if _, _, code := d.sender(m, "o"); code != 403 {
		t.Error("accepted missing flow")
	}
}

func TestReleaseBindingOwnership(t *testing.T) {
	d := releaseFixture()
	a := &Accounts{Users: &Users{byName: map[string]User{}}, remote: map[string]map[string][]Binding{}, binds: map[string][]*Binding{}}
	for i, c := range d.Calls {
		name, p := c.UE, d.Phones[i]
		a.Users.byName[name] = User{Username: name, Enabled: true}
		a.remote[name] = map[string][]Binding{"source": {{User: name, Expires: time.Now().Add(time.Hour), Contact: p.Contact, Received: p.Remote.String(),
			Proto: "udp", Listener: p.Listener, CallID: p.Registration, CSeq: p.Sequence}}}
	}
	ok := func() bool { return a.releaseBindings(&d, "source") }
	if !ok() || a.releaseBindings(&d, "other") {
		t.Fatal("bad baseline owner")
	}
	b := &a.remote["bob"]["source"][0]
	before := *b
	for name, alter := range map[string]func(*Binding){
		"old serial":         func(b *Binding) { b.CSeq-- },
		"other registration": func(b *Binding) { b.CallID = "new" },
		"expired":            func(b *Binding) { b.Expires = time.Now().Add(-time.Second) },
		"contact change":     func(b *Binding) { b.Contact += ";transport=udp" },
		"flow change":        func(b *Binding) { b.Received = "192.0.2.12:5789" },
		"changed listener":   func(b *Binding) { b.Listener = "other" },
	} {
		alter(b)
		if ok() {
			t.Errorf("accepted %s", name)
		}
		*b = before
	}
	a.binds["bob"] = []*Binding{b}
	if ok() {
		t.Error("accepted displaced binding")
	}
	delete(a.binds, "bob")
	a.remote["bob"]["other"] = []Binding{*b}
	if ok() {
		t.Error("accepted conflicting owners")
	}
	delete(a.remote["bob"], "other")
	a.Users.byName["alice"] = User{Username: "alice", Enabled: true, Rated: true}
	if ok() {
		t.Error("accepted rated participant")
	}
}

func TestReleaseWithdrawal(t *testing.T) {
	a := &Accounts{Env: &core.Env{Calls: calls.NewTable(2, "")}}
	d := releaseFixture()
	leg := d.Calls[0]
	leg.State = "early"
	a.Calls.Start(&leg)
	removed := 0
	a.SetReleaseHooks(&ReleaseHooks{Withdraw: func(c calls.Call) {
		if c.Key != leg.Key || !a.ReleaseDisabled(leg.Key) {
			t.Error("wrong withdrawal")
		}
		removed++
	}})
	a.disableRelease("one")
	if removed != 0 || a.ReleaseDisabled(leg.Key) {
		t.Fatal("early request blocked release")
	}
	a.Calls.Update(leg.Key, func(c *calls.Call) { c.State = "answered" })
	a.disableRelease("one")
	a.disableRelease("one")
	if removed != 1 || !a.ReleaseDisabled(leg.Key) {
		t.Fatal("change after answer must fence delayed ACKs")
	}
}

func FuzzReleaseDialog(f *testing.F) {
	f.Add("sip:bob@192.0.2.12:5060", "<sip:alice@ims.example>;tag=one-tag")
	f.Add("bad\r\n", "\x00")
	f.Fuzz(func(t *testing.T, target, from string) {
		d := releaseFixture()
		d.Phones[1].Target = target
		d.Phones[1].From = from
		if d.Valid("one") && (!releaseText(target, 1024) || !releaseText(from, 1024)) {
			t.Fatal("accepted unsafe request text")
		}
	})
}
