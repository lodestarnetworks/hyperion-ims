package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/enum"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// fakeDNS answers NAPTR, SRV and A/AAAA queries from tables.
type fakeDNS struct {
	naptr  map[string][]enum.Record
	srv    map[string][]*net.SRV
	ip     map[string][]netip.Addr
	naptrQ int
	srvQ   []string
}

func (f *fakeDNS) install(r *Resolver) {
	r.lookupNAPTR = func(_ context.Context, domain string) ([]enum.Record, error) {
		f.naptrQ++
		return append([]enum.Record(nil), f.naptr[domain]...), nil
	}
	r.lookupSRV = func(_ context.Context, service, proto, name string) (string, []*net.SRV, error) {
		if service != "" || proto != "" {
			name = "_" + service + "._" + proto + "." + name
		}
		f.srvQ = append(f.srvQ, name)
		if s, ok := f.srv[name]; ok {
			return "", s, nil
		}
		return "", nil, errors.New("no such SRV")
	}
	r.lookupIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if a, ok := f.ip[host]; ok {
			return a, nil
		}
		return nil, errors.New("no such host")
	}
}

func newFakeDNS() *fakeDNS {
	return &fakeDNS{
		naptr: map[string][]enum.Record{
			"example.net": {
				{Order: 20, Preference: 10, Flags: "s", Service: "SIPS+D2T", Replacement: "_sips._tcp.core.example.net"},
				{Order: 10, Preference: 60, Flags: "s", Service: "SIP+D2U", Replacement: "_sip._udp.core.example.net"},
				{Order: 10, Preference: 50, Flags: "s", Service: "SIP+D2T", Replacement: "_sip._tcp.core.example.net"},
				{Order: 30, Preference: 10, Flags: "s", Service: "SIP+D2U", Replacement: "_sip._udp.backup.example.net"},
			},
			"broken.example.net": {
				{Order: 10, Preference: 10, Flags: "s", Service: "SIP+D2U", Replacement: "_sip._udp.missing.example.net"},
				{Order: 20, Preference: 10, Flags: "s", Service: "SIP+D2U", Replacement: "_sip._udp.backup.example.net"},
			},
			"sctp-only.example.net": {
				{Order: 10, Preference: 10, Flags: "s", Service: "SIP+D2S", Replacement: "_sip._sctp.core.example.net"},
			},
		},
		srv: map[string][]*net.SRV{
			"_sip._udp.core.example.net":   {{Target: "a.example.net.", Port: 5060, Priority: 10, Weight: 1}, {Target: "b.example.net.", Port: 5070, Priority: 10, Weight: 100}},
			"_sip._tcp.core.example.net":   {{Target: "a.example.net.", Port: 5062, Priority: 10, Weight: 1}},
			"_sips._tcp.core.example.net":  {{Target: "a.example.net.", Port: 5063, Priority: 10, Weight: 1}},
			"_sip._udp.backup.example.net": {{Target: "c.example.net.", Port: 5080, Priority: 10, Weight: 1}},
			"_sip._tcp.example.net":        {{Target: "c.example.net.", Port: 5090, Priority: 10, Weight: 1}},
			"_sip._udp.sctp-only.example.net": {
				{Target: ".", Port: 0, Priority: 0, Weight: 0}, // RFC 2782: no service here
			},
		},
		ip: map[string][]netip.Addr{
			"a.example.net":         {netip.MustParseAddr("192.0.2.1")},
			"b.example.net":         {netip.MustParseAddr("192.0.2.2")},
			"c.example.net":         {netip.MustParseAddr("192.0.2.3")},
			"example.net":           {netip.MustParseAddr("192.0.2.9")},
			"sctp-only.example.net": {netip.MustParseAddr("192.0.2.10")},
		},
	}
}

func TestResolveRFC3263(t *testing.T) {
	for _, c := range []struct {
		name, uri, proto string
		want             []string
		naptr            bool // whether NAPTR is asked
	}{
		{"NAPTR picks the UDP record", "sip:example.net", "UDP", []string{"UDP 192.0.2.1:5060", "UDP 192.0.2.2:5070"}, true},
		{"NAPTR picks the TCP record", "sip:example.net", "TCP", []string{"TCP 192.0.2.1:5062"}, true},
		{"sips URI: the SIPS record", "sips:example.net", "UDP", []string{"TLS 192.0.2.1:5063"}, true},
		{"transport given: SRV only", "sip:example.net;transport=tcp", "UDP", []string{"TCP 192.0.2.3:5090"}, false},
		{"port given: A/AAAA only", "sip:example.net:5099", "UDP", []string{"UDP 192.0.2.9:5099"}, false},
		{"first record's SRV missing: the next record", "sip:broken.example.net", "UDP", []string{"UDP 192.0.2.3:5080"}, true},
		{"no record for the transport: SRV, then A", "sip:sctp-only.example.net", "UDP", []string{"UDP 192.0.2.10:5060"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := NewResolver()
			f := newFakeDNS()
			f.install(r)
			u, err := sip.ParseURI(c.uri)
			if err != nil {
				t.Fatal(err)
			}
			ts, err := r.Resolve(context.Background(), &u, c.proto)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, x := range ts {
				got = append(got, x.Proto+" "+x.Addr.String())
			}
			if strings.Join(got, ",") != strings.Join(c.want, ",") {
				t.Fatalf("targets %q, want %q (SRV asked: %q)", got, c.want, f.srvQ)
			}
			if (f.naptrQ > 0) != c.naptr {
				t.Fatalf("NAPTR asked %d times, want asked=%t", f.naptrQ, c.naptr)
			}
		})
	}
}
