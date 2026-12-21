package proxy

import (
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestOCDirectionAndPriority(t *testing.T) {
	const top = `SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKtest;oc;oc-algo="loss,rate";octet="a;b"`
	peer := netip.MustParseAddrPort("192.0.2.1:5060")
	trusted := func(ip netip.Addr) bool { return ip == peer.Addr() }
	n := &Node{E: &Engine{TM: transport.NewManager(nil)}}
	dst := transport.Target{Proto: "UDP", Addr: peer}
	req := &sip.Message{Method: sip.MethodInvite, Recv: &sip.RecvInfo{Src: peer, Proto: "UDP"}}
	req.Add(sip.HdrVia, top)
	active := int64(100)
	o := &Overload{MaxActive: 100, Active: func() int64 { return active }, Peer: trusted}
	response := func() *sip.Message { m := ocResponse(top); o.ask(req, m); return m }
	good := response()
	if !strings.Contains(good.First(sip.HdrVia), `;oc=0;oc-algo="loss";oc-validity=0;oc-seq=`) {
		t.Fatal("missing healthy feedback")
	}
	active = 400
	busy := response()
	if !strings.Contains(busy.First(sip.HdrVia), `;oc=75;oc-algo="loss";oc-validity=2000;oc-seq=`) || !strings.Contains(busy.First(sip.HdrVia), `;octet="a;b"`) || busy.Values(sip.HdrVia)[1] != ocResponse(top).Values(sip.HdrVia)[1] {
		t.Fatal("invalid top Via negotiation", busy.First(sip.HdrVia))
	}
	req.Recv.Loopback = true
	if response().First(sip.HdrVia) != top {
		t.Fatal("local feedback")
	}
	req.Recv.Loopback = false
	req.Set(sip.HdrVia, strings.Replace(top, "loss,rate", "rate", 1))
	if response().First(sip.HdrVia) != top {
		t.Fatal("unsupported algorithm negotiated")
	}
	busy.Recv = &sip.RecvInfo{Src: peer, Proto: "UDP"}
	if !o.feedback(n, dst, busy) {
		t.Fatal("ignored matching peer")
	}
	busy.Recv.Src = netip.MustParseAddrPort("192.0.2.1:5061")
	if o.feedback(n, dst, busy) {
		t.Fatal("learned from wrong port")
	}
	busy.Recv.Src = netip.MustParseAddrPort("192.0.2.2:5060")
	dst.Addr = busy.Recv.Src
	if o.feedback(n, dst, busy) {
		t.Fatal("learned from non-peer")
	}
	const hop = "udp|192.0.2.1:5060"
	load := func(seq string, rate string) {
		o.learn(hop, ocResponse("SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKtest;oc="+rate+`;oc-algo="loss";oc-validity=10000;oc-seq=`+seq))
	}
	load("124.1", "100")
	end := o.hops[hop].until
	for _, bad := range []string{"124.10", "124.09", "124.09999", "bad", "124.100001", "126."} {
		load(bad, "0")
	}
	load("124.1", "100")
	if !o.hops[hop].until.Equal(end) || !o.hold(hop, req) {
		t.Fatal("duplicate or out-of-order feedback changed weight or extended timer")
	}
	for _, method := range []string{"ACK", "PRACK", "CANCEL", "BYE", "UPDATE", "INVITE", "INFO", "REFER"} {
		m := &sip.Message{Method: method}
		if method == "UPDATE" || method == "INVITE" || method == "INFO" || method == "REFER" {
			m.Set(sip.HdrTo, "<sip:test@example.invalid>;tag=active")
		}
		if o.hold(hop, m) {
			t.Errorf("held %s", method)
		}
	}
	req.Add("Resource-Priority", "example.1")
	if !o.hold(hop, req) {
		t.Fatal("unprovisioned header bypassed policy")
	}
	load("124.10001", "0")
	load("124.1", "100")
	if o.hold(hop, req) {
		t.Fatal("delayed response reactivated reduction")
	}
	o.hops[hop].until = time.Now().Add(-time.Second)
	load("1.2", "100")
	if !o.hold(hop, req) {
		t.Fatal("old sequence survived expiry")
	}
}
func TestOCSequenceConcurrency(t *testing.T) {
	o := &Overload{}
	seq := make(chan uint64, 4096)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var prev uint64
			for j := 0; j < 256; j++ {
				s := o.nextSequence()
				v, ok := ocSequence(s)
				if !ok || v <= prev || !strings.Contains(s, ".") {
					t.Errorf("bad sequence %s", s)
					return
				}
				prev = v
				seq <- v
			}
		}()
	}
	wg.Wait()
	close(seq)
	seen := map[uint64]bool{}
	for n := range seq {
		if seen[n] {
			t.Fatal("sequence reused")
		}
		seen[n] = true
	}
	if len(seen) != 4096 {
		t.Fatal("lost sequence")
	}
}

func TestOCVerifiedEmergencyRoute(t *testing.T) {
	m := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:12345@carrier.example"}
	m.Add("Priority", "emergency")
	if exempt(m) {
		t.Fatal("unverified priority changed local policy")
	}
	m.RequestURI = "urn:service:sosbad"
	if exempt(m) {
		t.Fatal("incorrect service URN match")
	}
	m.RequestURI = "urn:service:sos.fire"
	if !exempt(m) {
		t.Fatal("emergency subservice held")
	}
	m.EmergencyRoute = true
	c := m.Clone()
	c.RequestURI = "sip:12345@carrier.example"
	if !exempt(c) {
		t.Fatal("translated emergency request held")
	}
	parsed, err := sip.Parse(c.Bytes())
	if err != nil || parsed.EmergencyRoute || exempt(parsed) {
		t.Fatal("local priority survived wire serialization", err)
	}
}
