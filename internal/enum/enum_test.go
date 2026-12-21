package enum

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// FakeDNS answers NAPTR questions from a table (domain name, with its
// final dot, to records) and counts them.
type fakeDNS struct {
	conn    *net.UDPConn
	zone    map[string][]Record
	asked   atomic.Int32
	servers []string
}

func rdata(r Record) []byte {
	b := []byte{byte(r.Order >> 8), byte(r.Order), byte(r.Preference >> 8), byte(r.Preference)}
	for _, s := range []string{r.Flags, r.Service, r.Regexp} {
		b = append(b, byte(len(s)))
		b = append(b, s...)
	}
	return append(b, 0) // the root: no replacement
}

func newFakeDNS(t *testing.T, zone map[string][]Record) *fakeDNS {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	f := &fakeDNS{conn: conn, zone: zone, servers: []string{conn.LocalAddr().String()}}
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
			f.asked.Add(1)
			recs, found := f.zone[q.Name.String()]
			rh := dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true}
			if !found {
				rh.RCode = dnsmessage.RCodeNameError
			}
			b := dnsmessage.NewBuilder(nil, rh)
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			for _, r := range recs {
				_ = b.UnknownResource(dnsmessage.ResourceHeader{Name: q.Name, Type: typeNAPTR, Class: dnsmessage.ClassINET, TTL: 300},
					dnsmessage.UnknownResource{Type: typeNAPTR, Data: rdata(r)})
			}
			if out, err := b.Finish(); err == nil {
				_, _ = conn.WriteToUDP(out, from)
			}
		}
	}()
	return f
}

func TestDomainAndRegexp(t *testing.T) {
	if d := Domain("+442079460000", "e164.arpa"); d != "0.0.0.0.6.4.9.7.0.2.4.4.e164.arpa." {
		t.Fatalf("domain %q", d)
	}
	for _, c := range []struct{ in, field, want string }{
		{"+442079460000", "!^.*$!sip:info@example.com!", "sip:info@example.com"},
		{"+442079460000", `!^\+44(.*)$!sip:0\1@uk.example.net;user=phone!`, "sip:02079460000@uk.example.net;user=phone"},
		{"+442079460000", `/^(.*)$/tel:\1;npdi;rn=+447999000111/`, "tel:+442079460000;npdi;rn=+447999000111"},
		{"+442079460000", `!^\+44(.*)$!SIP:\1@EXAMPLE.net!i`, "SIP:2079460000@EXAMPLE.net"},
	} {
		if got, ok := Apply(c.in, c.field); !ok || got != c.want {
			t.Errorf("Apply(%q, %q) = %q, %v; want %q", c.in, c.field, got, ok, c.want)
		}
	}
	if _, ok := Apply("+33123", `!^\+44(.*)$!sip:\1@example.net!`); ok {
		t.Error("a regexp that does not match the number gave a result")
	}
}

// TestResolve: the record with the lowest order and preference among the
// usable ones is applied; records that are not terminal or not for SIP or
// the telephone network are passed over; a number without records has no
// result; answers are remembered.
func TestResolve(t *testing.T) {
	dns := newFakeDNS(t, map[string][]Record{
		Domain("442079460001", "e164.test"): {
			{Order: 100, Preference: 20, Flags: "u", Service: "E2U+sip", Regexp: "!^.*$!sip:second@b.example!"},
			{Order: 100, Preference: 10, Flags: "u", Service: "E2U+sip", Regexp: `!^\+(.*)$!sip:+\1@a.example;user=phone!`},
			{Order: 50, Preference: 10, Flags: "u", Service: "E2U+email:mailto", Regexp: "!^.*$!mailto:x@a.example!"},
			{Order: 10, Preference: 10, Flags: "", Service: "E2U+sip", Regexp: "!^.*$!sip:not-terminal@a.example!"},
		},
		Domain("442079460002", "e164.test"): {
			{Order: 10, Preference: 10, Flags: "u", Service: "E2U+pstn:tel", Regexp: `!^(.*)$!tel:\1;npdi;rn=+447999000111!`},
		},
		Domain("442079460003", "private.test"): {
			{Order: 10, Preference: 10, Flags: "U", Service: "e2u+SIP", Regexp: "!^.*$!sip:third@c.example!"},
		},
	})
	r := &Resolver{Servers: dns.servers, Suffixes: []string{"e164.test", "private.test"}, Timeout: time.Second}
	ctx := context.Background()
	if res, ok := r.Resolve(ctx, "+442079460001"); !ok || res.Service != "sip" || res.URI != "sip:+442079460001@a.example;user=phone" {
		t.Fatalf("a SIP address: %+v %v", res, ok)
	}
	if res, ok := r.Resolve(ctx, "442079460002"); !ok || res.Service != "pstn" || res.URI != "tel:+442079460002;npdi;rn=+447999000111" {
		t.Fatalf("number portability data: %+v %v", res, ok)
	}
	if res, ok := r.Resolve(ctx, "442079460003"); !ok || res.URI != "sip:third@c.example" {
		t.Fatalf("a number in the second tree: %+v %v", res, ok)
	}
	if _, ok := r.Resolve(ctx, "442079460009"); ok {
		t.Fatal("a number without records resolved")
	}
	asked := dns.asked.Load()
	for i := 0; i < 3; i++ {
		r.Resolve(ctx, "442079460001")
		r.Resolve(ctx, "442079460009")
	}
	if dns.asked.Load() != asked {
		t.Fatalf("answers were not remembered: %d more questions", dns.asked.Load()-asked)
	}
	// A server that does not answer: no result, and soon asked again.
	dead := &Resolver{Servers: []string{"127.0.0.1:1"}, Suffixes: []string{"e164.test"}, Timeout: 300 * time.Millisecond}
	if _, ok := dead.Resolve(ctx, "442079460001"); ok {
		t.Fatal("a result without a server")
	}
}
