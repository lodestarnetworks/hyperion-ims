package proxy

import (
	"context"
	"errors"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// A request the node originates goes nowhere the egress guard refuses
// (R8-SENDREQUEST). SendRequest holds its destination, from the Route, the
// Request-URI or the next hop given, to every rule: outside a lab it does
// not go to loopback. SendRequestVetted lets a server the function is
// configured with be there, but never at an address no SIP server has.
// SendRequestTo and SendRequestVia, given a destination resolved already,
// refuse only such an address. Each refusal is counted.
func TestSendRequestGuarded(t *testing.T) {
	l := startEgressLab(t, "192.0.2.10", Target{}, nil)
	sink := sinkUDP(t)
	at := "127.0.0.1:" + portOf(sink)
	nowhere := "0.0.0.0:" + portOf(sink) // Linux sends it to this host: the sink
	ctx := context.Background()
	request := func(ruri string, routes ...string) *sip.Message {
		m := NewRequest(sip.MethodOptions, ruri, "<sip:node@example.invalid>;tag=n1", "<sip:peer@example.invalid>", sip.NewCallID("test"), 1)
		for _, r := range routes {
			m.Add(sip.HdrRoute, r)
		}
		return m
	}
	// delivered has the sink answer the request send makes, 200.
	delivered := func(what string, send func() (*sip.Message, error)) {
		t.Helper()
		type result struct {
			res *sip.Message
			err error
		}
		done := make(chan result, 1)
		go func() {
			res, err := send()
			done <- result{res, err}
		}()
		got := expect(t, sink, sip.MethodOptions, 0)
		if _, err := sink.WriteToUDPAddrPort(sip.NewResponse(got, 200, "OK", "").Bytes(), l.sock.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		if r := <-done; r.err != nil || r.res.StatusCode != 200 {
			t.Fatalf("%s: %v %+v", what, r.err, r.res)
		}
	}
	refused := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v, want %v", what, err, ErrRefused)
		}
		nothingReaches(t, sink, what)
	}

	_, err := l.node.SendRequest(ctx, request("sip:x@"+at), "", time.Second)
	refused("SendRequest by Request-URI", err)
	_, err = l.node.SendRequest(ctx, request("sip:x@192.0.2.99", "<sip:"+at+";lr>"), "", time.Second)
	refused("SendRequest by Route", err)
	_, err = l.node.SendRequest(ctx, request("sip:x@192.0.2.99"), "sip:"+at, time.Second)
	refused("SendRequest by next hop", err)
	if n := l.count(RefusedLoopback); n != 3 {
		t.Errorf("loopback refusals counted: %d, want 3", n)
	}

	delivered("SendRequestVetted by Request-URI", func() (*sip.Message, error) {
		return l.node.SendRequestVetted(ctx, request("sip:x@"+at), "", 2*time.Second)
	})
	delivered("SendRequestVetted by next hop", func() (*sip.Message, error) {
		return l.node.SendRequestVetted(ctx, request("sip:x@192.0.2.99"), "sip:"+at, 2*time.Second)
	})
	_, err = l.node.SendRequestVetted(ctx, request("sip:x@"+nowhere), "", time.Second)
	refused("SendRequestVetted to 0.0.0.0", err)

	_, err = l.node.SendRequestTo(request("sip:x@192.0.2.99"), udpTo(nowhere), time.Second)
	refused("SendRequestTo 0.0.0.0", err)
	_, err = l.node.SendRequestVia(request("sip:x@192.0.2.99"), l.sock, udpTo(nowhere), time.Second)
	refused("SendRequestVia 0.0.0.0", err)
	delivered("SendRequestTo a destination resolved already", func() (*sip.Message, error) {
		return l.node.SendRequestTo(request("sip:x@192.0.2.99"), udpTo(at), 2*time.Second)
	})
	if n := l.count(RefusedNoServer); n != 3 {
		t.Errorf("no-server refusals counted: %d, want 3", n)
	}
	if n := l.count(RefusedLoopback); n != 3 {
		t.Errorf("loopback refusals counted after the vetted sends: %d, want 3", n)
	}
}
