package app

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/enum"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// enumServer answers NAPTR questions under e164.test from a table of
// numbers to a record's service and regexp, and counts the questions.
func enumServer(t *testing.T, numbers map[string][2]string) (addr string, asked *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	zone := map[string][2]string{}
	for n, rec := range numbers {
		zone[enum.Domain(n, "e164.test")] = rec
	}
	asked = &atomic.Int32{}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			asked.Add(1)
			rec, found := zone[q.Name.String()]
			rh := dnsmessage.Header{ID: h.ID, Response: true}
			if !found {
				rh.RCode = dnsmessage.RCodeNameError
			}
			b := dnsmessage.NewBuilder(nil, rh)
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			if found {
				data := []byte{0, 10, 0, 10, 1, 'u', byte(len(rec[0]))}
				data = append(append(data, rec[0]...), byte(len(rec[1])))
				data = append(append(data, rec[1]...), 0)
				_ = b.UnknownResource(dnsmessage.ResourceHeader{Name: q.Name, Type: 35, Class: dnsmessage.ClassINET, TTL: 60},
					dnsmessage.UnknownResource{Type: 35, Data: data})
			}
			if out, err := b.Finish(); err == nil {
				_, _ = conn.WriteToUDP(out, from)
			}
		}
	}()
	return conn.LocalAddr().String(), asked
}

// TestENUMAndNumberPortability: before the routing rules the S-CSCF asks
// ENUM about a number that is not its own (TS 24.229 §5.4.3.2). A number
// with a SIP address there is called at that address, its own network's;
// a ported number goes through the rules with its routing number, which
// a rule can match and a carrier is given as it takes it (RFC 4694); a
// number ENUM does not know goes through the rules as before; and a
// request that says the portability database has been asked is not
// looked up again.
func TestENUMAndNumberPortability(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	carrier := newCarrier(t)
	// The network a number has moved to over IP.
	other, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Close)
	reached := make(chan *sip.Message, 4)
	other.SetHandler(func(m *sip.Message) {
		switch m.Method {
		case sip.MethodInvite:
			reached <- m
			resp := sip.NewResponse(m, 200, "OK", "other1")
			for _, v := range m.GetAll(sip.HdrRecordRoute) {
				resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: v})
			}
			resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrContact, Value: "<sip:other@" + other.Local().String() + ">"})
			resp.SetBody("application/sdp", pcmaSDP(42000))
			_ = other.Send(resp, m.Recv.Src)
		case sip.MethodAck:
		default:
			other.Respond(m, 200, "OK", "")
		}
	})
	dns, asked := enumServer(t, map[string][2]string{
		"442079460001": {"E2U+sip", fmt.Sprintf(`!^(.*)$!sip:\1@%s;user=phone!`, other.Local().String())},
		"442079460002": {"E2U+pstn:tel", `!^(.*)$!tel:\1;npdi;rn=+447999000111!`},
		"442079460006": {"E2U+pstn:tel", `!^(.*)$!tel:\1;npdi;rn=+447888000222!`},
	})
	_, newUE := startIMS(t, hss, func(cfg *config.Config) {
		trunk := func(id, np string) config.Trunk {
			return config.Trunk{ID: id, Name: id, Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp",
				DialFormat: "e164", CLIFormat: "e164", NumberPortability: np}
		}
		cfg.Routing.Trunks = []config.Trunk{trunk("plain", ""), trunk("ported", "parameters"), trunk("moved", "replace")}
		rule := func(id string, priority int, m config.Match, trunk string) config.Rule {
			m.Direction = "originating"
			return config.Rule{ID: id, Name: id, Enabled: true, Priority: priority, Match: m, Action: "route", Trunks: []string{trunk}}
		}
		cfg.Routing.Rules = []config.Rule{
			rule("ported-replace", 10, config.Match{RoutingNumber: "^447888"}, "moved"),
			rule("ported", 20, config.Match{RoutingNumber: "^4479"}, "ported"),
			rule("asked", 30, config.Match{Number: "^4420794600(04|05)$"}, "ported"),
			rule("pstn", 100, config.Match{}, "plain"),
		}
		cfg.Routing.ENUM = config.ENUM{Enabled: true, Suffixes: []string{"e164.test"}, Servers: []string{dns}, Timeout: config.D(time.Second)}
	})
	alice := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	call := func(what, target string) {
		t.Helper()
		dlg, res, err := alice.Call(ctx, target)
		if err != nil {
			t.Fatalf("%s: %v %+v", what, err, res)
		}
		if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
			t.Fatalf("%s: BYE %v %+v", what, err, bye)
		}
	}
	atCarrier := func(what string) string {
		t.Helper()
		inv := carrier.lastInvite()
		if inv == nil {
			t.Fatalf("%s: nothing reached the carrier", what)
		}
		return inv.RequestURI
	}

	// 1. A number with a SIP address in ENUM: called there, not at a carrier.
	call("a number ENUM gives a SIP address for", "tel:+442079460001")
	select {
	case inv := <-reached:
		if !strings.HasPrefix(inv.RequestURI, "sip:+442079460001@"+other.Local().String()) {
			t.Fatalf("at the number's own network: %s", inv.RequestURI)
		}
		for _, h := range []string{sip.HdrPServedUser, sip.HdrPChargingFunctionAddresses} {
			if inv.Has(h) {
				t.Errorf("%s left the network", h)
			}
		}
	default:
		t.Fatal("the call did not reach the address ENUM gave")
	}
	if carrier.inviteCount() != 0 {
		t.Fatal("a number with a SIP address in ENUM went to a carrier")
	}

	// 2. A ported number: the rule for its routing number, and the
	// carrier is told both.
	call("a ported number", "tel:+442079460002")
	if ru := atCarrier("a ported number"); !strings.HasPrefix(ru, "sip:442079460002;npdi;rn=+447999000111@") || !strings.Contains(ru, ";user=phone") {
		t.Fatalf("a ported number at the carrier: %s", ru)
	}

	// 3. A number ENUM does not know: the rules, as before.
	call("a number ENUM does not know", "tel:+442079460003")
	if ru := atCarrier("a number ENUM does not know"); !strings.HasPrefix(ru, "sip:442079460003@") || strings.Contains(ru, "npdi") {
		t.Fatalf("an ordinary number at the carrier: %s", ru)
	}

	// 4. A handset that says the number has been looked up (npdi) is not
	// believed: ENUM is asked, and the carrier is not told so.
	before := asked.Load()
	call("a number the handset says is looked up", "tel:+442079460004;npdi")
	if ru := atCarrier("a number the handset says is looked up"); !strings.HasPrefix(ru, "sip:442079460004@") || strings.Contains(ru, "npdi") {
		t.Fatalf("a handset's npdi, at the carrier: %s", ru)
	}
	if asked.Load() == before {
		t.Fatal("ENUM was not asked about a number only the handset says has been looked up")
	}
	// 5. Nor is a routing number from the handset: the number it dialled
	// is what the rules and the carrier see.
	call("a routing number from the handset", "tel:+442079460005;npdi;rn=+447888000222")
	if ru := atCarrier("a routing number from the handset"); !strings.HasPrefix(ru, "sip:442079460005@") || strings.Contains(ru, "447888000222") {
		t.Fatalf("a handset's routing number, at the carrier: %s", ru)
	}
	// 6. A number ENUM says is ported, to a carrier that dials the routing
	// number itself.
	call("a ported number for a carrier that dials routing numbers", "tel:+442079460006")
	if ru := atCarrier("a carrier that dials routing numbers"); !strings.HasPrefix(ru, "sip:447888000222@") {
		t.Fatalf("at a carrier that dials routing numbers: %s", ru)
	}
}
