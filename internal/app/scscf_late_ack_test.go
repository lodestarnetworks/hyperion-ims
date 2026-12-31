package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// A carrier that missed the ACK can repeat its 200 even after a BYE.
// The phone's repeated ACK must still acknowledge the authenticated
// INVITE at the Contact the carrier gave when answering.
func TestSCSCFLateCarrierAck(t *testing.T) {
	for _, endpoint := range []string{"trunk", "separate-contact"} {
		t.Run(endpoint, func(t *testing.T) {
			carrier := listenOn(t, "127.0.0.2")
			contact := carrier
			if endpoint == "separate-contact" {
				contact = listenOn(t, "127.0.0.94")
			}
			target := "sip:answered@" + contact.Local().String()
			got := make(chan *sip.Message, 16)
			serve := func(tr *ua.Transport) {
				tr.SetHandler(func(m *sip.Message) {
					if m.Method == sip.MethodInvite && m.Get(sip.HdrProxyAuthorization) == "" {
						r := sip.NewResponse(m, 407, "Proxy Authentication Required", "challenge")
						r.Set(sip.HdrProxyAuthenticate, `Digest realm="carrier.example", nonce="n", algorithm=MD5, qop="auth"`)
						_ = tr.Send(r, m.Recv.Src)
						return
					}
					if m.Method == sip.MethodAck && m.ToTag() == "challenge" {
						return
					}
					select {
					case got <- m:
					default:
					}
					switch m.Method {
					case sip.MethodInvite:
						r := sip.NewResponse(m, 200, "OK", "answered")
						for _, v := range m.GetAll(sip.HdrRecordRoute) {
							r.Add(sip.HdrRecordRoute, v)
						}
						r.Add(sip.HdrContact, "<"+target+">")
						r.SetBody("application/sdp", pcmaSDP(41500))
						_ = tr.Send(r, m.Recv.Src)
					case sip.MethodBye:
						tr.Respond(m, 200, "OK", "")
					}
				})
			}
			serve(carrier)
			if contact != carrier {
				serve(contact)
			}

			a, _ := startTAS(t, func(c *config.Config) {
				c.Listeners = append(c.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: "127.0.0.81:0"})
				c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: "test"}
				c.TAS.Attach = "all"
				c.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.Local().String(), Transport: "udp",
					Username: "u", Password: "p", FromDomain: "out.carrier.example", InboundIPs: []string{"127.0.0.2/32"}}}
				c.Routing.Rules = []config.Rule{{ID: "uk", Name: "UK", Enabled: true, Priority: 100, Action: "route", Trunks: []string{"carrier"},
					Match: config.Match{Direction: "originating", Prefixes: []string{"44"}}}}
			})
			if err := a.A.Users.Put(accounts.User{Username: relayA, Number: relayA, HA1: accounts.HA1(relayA, "test", deskPass), Enabled: true, PSTN: true}); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			rg := &relayRig{t: t, app: a, edge: a.A.Node.DefaultListener().LocalAddr()}
			phone := rg.phone(ctx, relayA, "127.0.0.83")
			d, res, err := phone.Call(ctx, "tel:+442079460099")
			if err != nil {
				t.Fatalf("call: %v %s", err, statusOf(res))
			}
			again := dialogRequest(d, sip.MethodAck, d.CSeq)
			inv := nextRequest(got, sip.MethodInvite, 2*time.Second)
			if inv == nil || !strings.Contains(inv.Get(sip.HdrFrom), "@out.carrier.example") {
				t.Fatal("missing authenticated INVITE with the trunk From")
			}
			seq, _, ok := inv.CSeq()
			if !ok || int(seq) != d.CSeq+1 {
				t.Fatalf("carrier INVITE CSeq %d, want phone CSeq %d plus one", seq, d.CSeq)
			}
			checkAck := func(when string) {
				t.Helper()
				ack := nextRequest(got, sip.MethodAck, 2*time.Second)
				if ack == nil {
					t.Fatalf("%s BYE: no ACK at the carrier", when)
				}
				if ack.Recv.Local != contact.Local() || ack.RequestURI != target {
					t.Errorf("%s BYE: ACK reached %s for %q, want %s for %q", when, ack.Recv.Local, ack.RequestURI, contact.Local(), target)
				}
				if n, method, ok := ack.CSeq(); !ok || n != seq || method != sip.MethodAck {
					t.Errorf("%s BYE: ACK CSeq %q, want %d ACK", when, ack.Get(sip.HdrCSeq), seq)
				}
				if ack.CallID() != inv.CallID() || ack.ToTag() != "answered" || ack.Get(sip.HdrFrom) != inv.Get(sip.HdrFrom) {
					t.Errorf("%s BYE: ACK lost the carrier dialog identity", when)
				}
			}
			checkAck("before")
			if len(a.Calls.LegsOf("scscf", d.CallID)) == 0 || len(a.Calls.LegsOf("accounts", d.CallID)) == 0 {
				t.Fatal("missing established call before BYE")
			}
			if bye, err := phone.Hangup(ctx, d); err != nil || bye == nil || bye.StatusCode != 200 {
				t.Fatalf("hang-up: %v %s", err, statusOf(bye))
			}
			if bye := nextRequest(got, sip.MethodBye, 2*time.Second); bye == nil || bye.Recv.Local != contact.Local() {
				t.Fatal("no BYE at the carrier Contact")
			}
			over := func() bool {
				return len(a.Calls.LegsOf("scscf", d.CallID)) == 0 && len(a.Calls.LegsOf("accounts", d.CallID)) == 0
			}
			eventuallyApp(t, "both call records removed", over)
			rg.ack(phone.T, again)
			checkAck("after")
			if !over() {
				t.Error("late ACK reopened the call")
			}
		})
	}
}
