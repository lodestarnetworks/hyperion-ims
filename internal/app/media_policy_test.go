package app

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

func endpoint(prefix string, port uint16) media.Endpoint {
	return media.Endpoint{Net: netip.MustParsePrefix(prefix), Port: port}
}

// The trunks' signalling endpoints: their address on their port and on
// SIP's default ones, and the addresses they call from on those ports.
func TestSignallingEndpoints(t *testing.T) {
	cfg := config.Default()
	cfg.Hosts = []config.HostEntry{{Host: "carrier.example.net", Addresses: []string{"192.0.2.20"}}}
	cfg.Routing.Trunks = []config.Trunk{
		{ID: "a", Address: "192.0.2.10"},
		{ID: "b", Address: "sip:carrier.example.net:5080;transport=tcp", InboundIPs: []string{"198.51.100.0/28", "203.0.113.9:5070", "0.0.0.0/0"}},
		{ID: "c", Address: "sips:[2001:db8::5]", Transport: "tls"},
		{ID: "d", Address: "unlisted.example.org", Transport: "tls", InboundIPs: []string{"203.0.113.40"}},
	}
	cfg.Cluster.Enabled = true
	cfg.Cluster.Peers = []string{"192.0.2.30:7946", "peer.example.net:7946"}
	got := signallingEndpoints(cfg)
	for _, w := range []media.Endpoint{
		endpoint("192.0.2.10/32", 5060), endpoint("192.0.2.10/32", 5061),
		endpoint("192.0.2.20/32", 5080), endpoint("192.0.2.20/32", 5060), endpoint("192.0.2.20/32", 5061),
		endpoint("198.51.100.0/28", 5080), endpoint("198.51.100.0/28", 5060), endpoint("198.51.100.0/28", 5061),
		endpoint("203.0.113.9/32", 5070), endpoint("203.0.113.9/32", 5080), endpoint("203.0.113.9/32", 5060),
		endpoint("2001:db8::5/128", 5061), endpoint("2001:db8::5/128", 5060),
		endpoint("203.0.113.40/32", 5061), endpoint("203.0.113.40/32", 5060),
		endpoint("192.0.2.30/32", 5060), endpoint("192.0.2.30/32", 5061),
	} {
		if !slices.Contains(got, w) {
			t.Errorf("%v not a signalling endpoint (have %v)", w, got)
		}
	}
	for _, e := range got {
		if e.Net.Bits() == 0 {
			t.Errorf("a trunk's catch-all %v would keep media off SIP ports everywhere", e)
		}
	}
	cfg.Cluster.Enabled = false
	if got := signallingEndpoints(cfg); slices.Contains(got, endpoint("192.0.2.30/32", 5060)) {
		t.Error("cluster peers counted with the cluster off")
	}
}

// The cluster's nodes' SIP listeners as they announce them, and SIP's
// default ports on their addresses.
func TestMemberSignalling(t *testing.T) {
	got := memberSignalling([]cluster.Member{
		{Name: "a", Self: true, Addr: "192.0.2.1:7946", SIP: map[string][]string{"pcscf": {"udp:192.0.2.1:5060"}}},
		{Name: "b", Addr: "192.0.2.2:7946", SIP: map[string][]string{"icscf": {"udp:192.0.2.2:4060", "tcp:192.0.2.2:4060"}, "tas": {"udp:[2001:db8::2]:7080"}}},
		{Name: "c", Addr: "node-c.example.net:7946", SIP: map[string][]string{"scscf": {"udp:node-c.example.net:6060"}}},
	})
	for _, w := range []media.Endpoint{
		endpoint("192.0.2.2/32", 4060), endpoint("192.0.2.2/32", 5060), endpoint("192.0.2.2/32", 5061),
		endpoint("2001:db8::2/128", 7080), endpoint("2001:db8::2/128", 5060),
		endpoint("192.0.2.1/32", 5060),
	} {
		if !slices.Contains(got, w) {
			t.Errorf("%v not a signalling endpoint (have %v)", w, got)
		}
	}
	if slices.Contains(got, endpoint("192.0.2.2/32", 7946)) {
		t.Error("the cluster's own port is not SIP")
	}
}

// reconcileMediaPolicy gives the relay the trunks' signalling endpoints:
// an SDP naming one has nothing sent there.
func TestMediaPolicyRefusesTrunkSignalling(t *testing.T) {
	r, err := media.NewRelay([]media.Interface{{Bind: netip.MustParseAddr("127.0.0.1")}}, 44100, 44199, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	a := &App{Log: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))}
	a.relay.Store(r)
	cfg := config.Default()
	cfg.Routing.Trunks = []config.Trunk{{ID: "a", Address: "192.0.2.10:5060"}}
	a.reconcileMediaPolicy(cfg)
	ctx := context.Background()
	defer r.Delete(ctx, "k")
	body := fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=image %d udptl t38\r\n", 5060)
	if _, err := r.Offer(ctx, media.SDP{Key: "k", FromCaller: true, Body: []byte(body)}); err != nil {
		t.Fatal(err)
	}
	if n := r.Traffic()[0].DestinationRefused; n != 2 {
		t.Fatalf("%d media addresses refused, want the trunk's 5060 and 5061", n)
	}
	var w strings.Builder
	writeRelayTraffic(&w, r.Traffic())
	for _, want := range []string{`ims_media_destination_refused_total{pool="default"} 2`, `ims_media_non_media_drops_total{pool="default"} 0`} {
		if !strings.Contains(w.String(), want) {
			t.Errorf("no %q in\n%s", want, w.String())
		}
	}
}
