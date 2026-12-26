package app

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestSCSCFRequestURIForms: a subsequent request whose route set ends at
// the S-CSCF leaves by its Request-URI, which forwarding reads as the URI
// between a '<' and the next '>' wherever they stand. A core sender's
// requests in an application server's dialog, with a Request-URI that
// reads as loopback that way (one that is no URI as written, or one that
// names a carrier whose media is not anchored), make the S-CSCF connect
// nowhere: no request line carries such a Request-URI. The S-CSCF's
// listeners advertise another address, so the node is no lab and loopback
// is no place a relayed request may go, as the bare URI of the control
// shows (R6-PARSE).
func TestSCSCFRequestURIForms(t *testing.T) {
	const advertised = "203.0.113.140"
	victim, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { victim.Close() })
	connected := make(chan string, 8)
	go func() {
		for {
			c, err := victim.Accept()
			if err != nil {
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			line, _ := bufio.NewReader(c).ReadString('\n')
			c.Close()
			select {
			case connected <- line:
			default:
			}
		}
	}()
	at := "127.0.0.1:" + strconv.Itoa(victim.Addr().(*net.TCPAddr).Port)

	hss := &fakeHSS{}
	hss.start(t)
	startIMS(t, hss, func(c *config.Config) {
		for i := range c.Listeners {
			if c.Listeners[i].Name == "s" {
				c.Listeners[i].Advertise = advertised
			}
		}
		c.Listeners = append(c.Listeners, config.Listener{Name: "s-tcp", Proto: "tcp", Address: "127.0.0.1:26060", Advertise: advertised})
		c.SCSCF.Listeners = append(c.SCSCF.Listeners, "s-tcp")
		c.Routing.Trunks = []config.Trunk{{ID: "a", Name: "Carrier", Enabled: true, Address: "198.51.100.10:5060",
			Transport: "udp", DialFormat: "e164", CLIFormat: "e164"}}
	})
	core, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(core.Close)
	scscf := netip.MustParseAddrPort("127.0.0.1:26060")
	send := func(method, ruri string) (*sip.Message, error) {
		m := &sip.Message{Method: method, RequestURI: ruri}
		m.Add(sip.HdrMaxForwards, "70")
		m.Add(sip.HdrRoute, "<sip:127.0.0.1:26060;lr;as>")
		m.Add(sip.HdrFrom, "<sip:+"+alicePhone+"@"+testDomain+">;tag=a")
		m.Add(sip.HdrTo, "<sip:as@"+testDomain+">;tag=b")
		m.Add(sip.HdrCallID, sip.NewCallID(""))
		m.Add(sip.HdrCSeq, "2 "+method)
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		return core.Do(ctx, m, scscf, nil)
	}
	nothingConnected := func(what string) {
		t.Helper()
		select {
		case line := <-connected:
			t.Errorf("%s: the S-CSCF connected to the loopback listener and sent %q", what, line)
		case <-time.After(time.Second):
		}
	}

	res, err := send(sip.MethodInfo, "sip:x@"+at+";transport=tcp")
	if err != nil || res.StatusCode != 403 {
		t.Fatalf("INFO to a bare loopback URI: %v %+v, want 403", err, res)
	}
	nothingConnected("INFO to a bare loopback URI")
	for _, tc := range []struct{ method, ruri string }{
		{sip.MethodInfo, ":<sip:" + at + ";transport=tcp>"},
		{sip.MethodInfo, "sip:x@[<sip:" + at + ";transport=tcp>"},
		{sip.MethodBye, "sip:x@198.51.100.10;p=<sip:" + at + ";transport=tcp>"},
	} {
		what := tc.method + " " + tc.ruri
		// The parser refuses the request line: no answer, or a 400.
		if res, err := send(tc.method, tc.ruri); err == nil && res.StatusCode != 400 {
			t.Errorf("%s: %d %s, want no answer or 400", what, res.StatusCode, res.Reason)
		}
		nothingConnected(what)
	}
}
