//go:build linux

package transport

import (
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestSIPOverSCTP: a request crosses an SCTP association both ways and
// the connection is reused for the answer.
func TestSIPOverSCTP(t *testing.T) {
	got := make(chan *sip.Message, 4)
	a, b := NewManager(nil), NewManager(nil)
	defer a.Close()
	defer b.Close()
	la, err := a.Listen(ListenerConfig{Name: "a", Proto: "SCTP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, func(m *sip.Message) { got <- m })
	if err != nil {
		t.Skipf("no SCTP here: %v", err)
	}
	lb, err := b.Listen(ListenerConfig{Name: "b", Proto: "SCTP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, func(m *sip.Message) { got <- m })
	if err != nil {
		t.Fatal(err)
	}
	req := &sip.Message{Method: sip.MethodOptions, RequestURI: "sip:a@127.0.0.1"}
	req.Headers = []sip.Header{{Name: sip.HdrVia, Value: "SIP/2.0/SCTP 127.0.0.1:" + sip.Itoa(int(lb.Cfg.Addr.Port())) + ";branch=z9hG4bKsctp1"},
		{Name: sip.HdrFrom, Value: "<sip:b@x>;tag=1"}, {Name: sip.HdrTo, Value: "<sip:a@x>"}, {Name: sip.HdrCallID, Value: "sctp-1"},
		{Name: sip.HdrCSeq, Value: "1 OPTIONS"}, {Name: sip.HdrMaxForwards, Value: "70"}}
	if _, err := b.Send(lb, req, Target{Proto: "SCTP", Addr: la.Cfg.Addr}); err != nil {
		t.Fatalf("send over SCTP: %v", err)
	}
	var in *sip.Message
	select {
	case in = <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("nothing arrived over SCTP")
	}
	if in.Method != sip.MethodOptions || in.CallID() != "sctp-1" || in.Recv.Proto != "SCTP" {
		t.Fatalf("received %+v over %s", in.Method, in.Recv.Proto)
	}
	resp := sip.NewResponse(in, 200, "OK", "x")
	if _, err := a.Send(la, resp, Target{Proto: "SCTP", Addr: in.Recv.Src, Conn: in.Recv.Conn.(*Conn)}); err != nil {
		t.Fatalf("answer over SCTP: %v", err)
	}
	select {
	case r := <-got:
		if r.StatusCode != 200 {
			t.Fatalf("answer: %+v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no answer over SCTP")
	}
}
