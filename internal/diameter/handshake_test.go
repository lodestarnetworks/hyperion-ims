package diameter

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"
)

// The client may write a CER before the remote listener schedules its reader.
// A retry would hide a rejected first exchange, so use a single connection.
func TestImmediateCapabilities(t *testing.T) {
	cfg := Config{OriginRealm: "test", AllowUnknownPeers: true, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	cfg.OriginHost = "hss.test"
	server := NewNode(cfg)
	defer server.Close(t.Context())
	cfg.OriginHost = "scscf.test"
	client := NewNode(cfg)
	defer client.Close(t.Context())
	for _, n := range []*Node{server, client} {
		n.Handle(AppSpec{ID: AppCx, Vendor: Vendor3GPP}, CmdUserAuthorization, func(_ context.Context, _ *Peer, req *Message) *Message { return req.Answer().Result(ResultSuccess) })
	}
	for i := 0; i < 32; i++ {
		inbound, outbound := net.Pipe()
		deadline := time.Now().Add(2 * time.Second)
		inbound.SetDeadline(deadline)
		outbound.SetDeadline(deadline)
		done := make(chan struct{})
		go func() { defer close(done); server.serveConn(inbound, "tcp", nil, false) }()
		p := newPeer(client, outbound, "tcp", true, nil)
		cer := NewRequest(CmdCapabilitiesExchange, AppCommon)
		cer.Flags = FlagRequest
		client.addCapabilities(cer, p, nil)
		if err := p.write(cer); err != nil {
			t.Fatal(err)
		}
		raw, err := ReadMessage(outbound)
		outbound.Close()
		if err != nil {
			t.Fatal(err)
		}
		answer, err := Decode(raw)
		if err != nil || !answer.Succeeded() {
			t.Fatalf("first capabilities exchange %d: %v, %v", i, answer, err)
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("reader did not stop")
		}
	}
}
