package proxy_test

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/relay"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

type rewriteAnswer struct{ relay.Relay }

func (rewriteAnswer) OnRequest(r *proxy.Request) {
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if resp.StatusCode == 200 {
			resp.SetBody("application/sdp", []byte("public answer "+resp.ToTag()))
		}
		return true
	}
	r.ForwardOrFail(proxy.Target{})
}
func TestRelayed2xxRetainsPublicSDP(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	engine := proxy.NewEngine(txn.NewLayer(tm, nil), tm, proxy.NewResolver(), nil)
	node := engine.NewNode(rewriteAnswer{}, proxy.NodeConfig{NoResponse: time.Second})
	listener, err := tm.Listen(transport.ListenerConfig{Name: "edge", Proto: "UDP", Addr: netip.MustParseAddrPort("127.0.0.1:0")}, node.Handler())
	if err != nil {
		t.Fatal(err)
	}
	node.SetListeners([]*transport.Listener{listener})
	requests := make(chan *sip.Message, 4)
	server := uas(t, func(tr *ua.Transport, m *sip.Message) { requests <- m })
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	msg := request(sip.MethodInvite, "sip:test@"+server.Local().String(), 1)
	msg.Prepend(sip.HdrVia, sip.FormatVia("UDP", "127.0.0.1", client.LocalAddr().(*net.UDPAddr).Port, sip.NewBranch(), true))
	if _, err := client.WriteToUDPAddrPort(msg.Bytes(), listener.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	var inv *sip.Message
	select {
	case inv = <-requests:
	case <-time.After(2 * time.Second):
		t.Fatal("no invite")
	}
	for _, tag := range []string{"first", "first", "other", "other"} {
		rep := sip.NewResponse(inv, 200, "OK", tag)
		rep.SetBody("application/sdp", []byte("internal media address"))
		if err := server.Send(rep, inv.Recv.Src); err != nil {
			t.Fatal(err)
		}
		if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		for {
			buf := make([]byte, 8192)
			n, _, err := client.ReadFromUDP(buf)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := sip.Parse(buf[:n])
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode < 200 {
				continue
			}
			if string(resp.Body) != "public answer "+tag {
				t.Fatalf("incorrect retried answer for %s: %q", tag, resp.Body)
			}
			break
		}
	}
}
