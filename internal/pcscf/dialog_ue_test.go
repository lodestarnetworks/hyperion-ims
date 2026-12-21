package pcscf

import (
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Pixel REGISTER uses an opaque user, while the same phone uses a telephone
// identity as the Contact of its INVITE and answered terminating calls.
func TestDialogContactUsesNegotiatedServerPort(t *testing.T) {
	for _, host := range []string{"127.0.0.2", "[::1]"} {
		t.Run(host, func(t *testing.T) {
			p := &PCSCF{ues: newTable()}
			add := func(user, client string, server int) *UE {
				src := netip.MustParseAddrPort(host + ":" + client)
				uri := "sip:" + user + "@" + netip.AddrPortFrom(src.Addr(), uint16(server)).String()
				u := &UE{IMPI: "private-user", Contact: uri, ContactKey: contactKey(uri), Src: src,
					Proto: "TCP", Refreshed: time.Now(), SA: &ipsec.SA{UE: src.Addr(), PortUS: server}}
				p.ues.byContact[u.ContactKey] = u
				p.ues.byIP[src.Addr()] = append(p.ues.byIP[src.Addr()], u)
				return u
			}
			old := add("opaque-old", "49184", 49185)
			current := add("opaque-current", "49168", 49169)
			if got := p.ueByContact("sip:5550123@" + host + ":49169"); got == nil || got.ContactKey != current.ContactKey {
				t.Fatal("dialog Contact selected a different protected server port")
			}
			if got := p.ueByContact(old.Contact); got == nil || got.ContactKey != old.ContactKey {
				t.Fatal("lost the exact independent registration")
			}
			if got := p.ueByContact("sip:5550123@" + host + ":49444"); got != nil {
				t.Fatal("guessed a registration from a shared address without a matching server port")
			}
		})
	}
}

func TestHandsetDialogTargets(t *testing.T) {
	for _, leg := range []string{"orig", "term"} {
		t.Run(leg, func(t *testing.T) {
			p := &PCSCF{Env: &core.Env{Calls: calls.NewTable(10, "")}, ues: newTable()}
			key := calls.Key("pcscf", "test", leg)
			p.Calls.Start(&calls.Call{Key: key, CallID: "test", Leg: leg, FromTag: "invite-caller"})
			p.Calls.Answer(key, "answer-callee")
			src := netip.MustParseAddrPort("127.0.0.2:49168")
			add := func(id, name string, port int, stamp int64) *UE {
				contact := "sip:" + name + "@" + netip.AddrPortFrom(src.Addr(), uint16(port)).String()
				u := &UE{IMPI: id, Contact: contact, ContactKey: contactKey(contact), Src: src, SA: &ipsec.SA{UE: src.Addr(), PortUS: port}, Refreshed: time.Unix(stamp, 0)}
				p.ues.byContact[u.ContactKey] = u
				p.ues.byIP[src.Addr()] = append(p.ues.byIP[src.Addr()], u)
				return u
			}
			original := add("a", "first", 49169, 100)
			refreshed := add("a", "second", 49185, 200)
			other := add("b", "other", 49189, 300)
			reg := p.dialogRegistration(original)
			p.Calls.Update(key, func(c *calls.Call) { c.Data["ue_dialog/answer-callee"] = handsetDialog{"invite-caller", reg} })
			m := &sip.Message{Method: sip.MethodBye}
			from, to := "invite-caller", "answer-callee"
			if leg == "orig" {
				from, to = to, from
			}
			m.Set(sip.HdrFrom, "<sip:from@test>;tag="+from)
			m.Set(sip.HdrTo, "<sip:to@test>;tag="+to)
			for _, tc := range []struct{ uri, want string }{
				{"sip:number@127.0.0.2:49169", original.ContactKey},
				{"sip:number@127.0.0.2:49185", refreshed.ContactKey},
				{"sip:rewritten@127.0.0.2:49442", original.ContactKey},
				{other.Contact, original.ContactKey},
			} {
				if got := p.dialogUE(key, m, tc.uri); got == nil || got.ContactKey != tc.want {
					t.Fatalf("wrong dialog target for %s", tc.uri)
				}
			}
			m.Set(sip.HdrFrom, "<sip:from@test>;tag=unrelated")
			if p.dialogUE(key, m, original.Contact) != nil {
				t.Fatal("foreign dialog tags selected a registration")
			}
			delete(p.ues.byContact, original.ContactKey)
			p.ues.byIP[src.Addr()] = []*UE{refreshed}
			// The registration the dialog began on is gone and the target
			// names none: the handset re-authenticated with other ports
			// and the earlier registration was removed. The dialog goes on
			// over the same subscriber's latest registration from that
			// address (TS 33.203: once new security associations are in
			// use they carry everything), or a far-end BYE would be lost.
			if got := p.resolveRegistration(reg, "sip:unmatched@127.0.0.2:49442"); got == nil || got.ContactKey != refreshed.ContactKey {
				t.Fatalf("after the pinned registration disappeared the dialog did not move to the subscriber's latest one: %+v", got)
			}
			p.ues.byIP[src.Addr()] = []*UE{other}
			if p.resolveRegistration(reg, other.Contact) != nil {
				t.Fatal("recycled address reached another subscriber")
			}
		})
	}
}
