package app

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// scscfStreamRequest is a request a stream peer got, and the address the
// connection it came over is from.
type scscfStreamRequest struct {
	m    *sip.Message
	from netip.AddrPort
}

// scscfStreamPeer is a SIP user agent that takes requests over TCP only,
// at bind, and answers as dialogPeer does, on the connection a request
// came over (RFC 3261 §18.2.2): a call with 200, its Record-Route copied
// and its Contact over TCP, and any other request but an ACK with 200. It
// passes on every request it gets.
func scscfStreamPeer(t *testing.T, bind, user string) (netip.AddrPort, chan scscfStreamRequest) {
	t.Helper()
	l, err := net.Listen("tcp", bind)
	if err != nil {
		t.Skipf("cannot bind %s: %v", bind, err)
	}
	addr := l.Addr().(*net.TCPAddr).AddrPort()
	got := make(chan scscfStreamRequest, 16)
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		l.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
	serve := func(c net.Conn) {
		from, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		r := bufio.NewReader(c)
		for {
			m, err := scscfReadStream(r)
			if err != nil {
				return
			}
			if m.StatusCode != 0 {
				continue
			}
			select {
			case got <- scscfStreamRequest{m: m, from: from}:
			default:
			}
			var resp *sip.Message
			switch m.Method {
			case sip.MethodAck:
				continue
			case sip.MethodInvite:
				resp = sip.NewResponse(m, 200, "OK", user)
				for _, v := range m.GetAll(sip.HdrRecordRoute) {
					resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: v})
				}
				resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrContact, Value: "<sip:" + user + "@" + addr.String() + ";transport=tcp>"})
				resp.SetBody("application/sdp", pcmaSDP(41500))
			default:
				resp = sip.NewResponse(m, 200, "OK", "")
			}
			if _, err := c.Write(resp.Bytes()); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			go serve(c)
		}
	}()
	return addr, got
}

// scscfReadStream reads one SIP message from a stream, where its
// Content-Length frames it (RFC 3261 §18.3), past the blank lines of
// keepalives (RFC 5626 §3.5.1).
func scscfReadStream(r *bufio.Reader) (*sip.Message, error) {
	const limit = 64 << 10
	var head strings.Builder
	n := 0
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if head.Len() == 0 && strings.TrimSpace(line) == "" {
			continue
		}
		if head.Len()+len(line) > limit {
			return nil, errors.New("header too long")
		}
		head.WriteString(line)
		if name, value, ok := strings.Cut(line, ":"); ok {
			if k := strings.ToLower(strings.TrimSpace(name)); k == "content-length" || k == "l" {
				if n, err = strconv.Atoi(strings.TrimSpace(value)); err != nil || n < 0 || n > limit {
					return nil, errors.New("bad Content-Length")
				}
			}
		}
		if strings.TrimRight(line, "\r\n") == "" {
			break
		}
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return sip.Parse(append([]byte(head.String()), body...))
}

// scscfNextStream returns the next request of a method a stream peer got,
// or nil.
func scscfNextStream(got chan scscfStreamRequest, method string, wait time.Duration) *scscfStreamRequest {
	deadline := time.After(wait)
	for {
		select {
		case r := <-got:
			if r.m.Method == method {
				return &r
			}
		case <-deadline:
			return nil
		}
	}
}

// scscfTrunkCaller starts the fixture, a node that is no lab (notLab), as
// tweak says, and registers alice.
func scscfTrunkCaller(t *testing.T, tweak func(c *config.Config)) (*ua.UA, context.Context) {
	t.Helper()
	hss := &fakeHSS{}
	hss.start(t)
	_, newUE := startIMS(t, hss, func(c *config.Config) {
		notLab(c)
		tweak(c)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	alice := newUE("001010000000001")
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	return alice, ctx
}

// TestSCSCFTrunkOverTCP: a call to a TCP trunk goes there over TCP, as
// routing resolves the trunk's address, though the hosts table gives the
// trunk's name with UDP: the trunk's transport is the next hop's
// (R9-TRUNK-NEXTHOP). A call diverted to voicemail through a TCP trunk
// pinned to a listener goes to that trunk over TCP, from that listener,
// as a call to the trunk does, and its ACK and BYE follow it there
// (R9-VM-TRUNK-HOP).
func TestSCSCFTrunkOverTCP(t *testing.T) {
	const number = "442079460000"
	ukTo := func(action string, trunks ...string) []config.Rule {
		return []config.Rule{{ID: "uk", Name: "UK", Priority: 100, Enabled: true,
			Match: config.Match{Direction: "originating", Prefixes: []string{"44"}}, Action: action, Trunks: trunks}}
	}

	t.Run("trunk named in the hosts table", func(t *testing.T) {
		peer, got := scscfStreamPeer(t, "127.0.0.94:0", "carrier")
		alice, ctx := scscfTrunkCaller(t, func(c *config.Config) {
			c.Hosts = append(c.Hosts, config.HostEntry{Host: "gw-tcp.example", Addresses: []string{"udp:" + peer.String()}})
			c.Routing.Trunks = []config.Trunk{{ID: "a", Name: "Carrier", Enabled: true, Address: "gw-tcp.example",
				InboundIPs: []string{peer.String()}, Transport: "tcp", DialFormat: "e164", CLIFormat: "e164"}}
			c.Routing.Rules = ukTo("route", "a")
		})
		dlg, res, err := alice.Call(ctx, "tel:+"+number)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("call through the trunk: %v %+v", err, res)
		}
		if inv := scscfNextStream(got, sip.MethodInvite, 2*time.Second); inv == nil || !strings.Contains(inv.m.RequestURI, number) {
			t.Fatalf("the carrier did not get the call over TCP: %v", inv)
		}
		if scscfNextStream(got, sip.MethodAck, 2*time.Second) == nil {
			t.Fatal("the carrier did not get the ACK")
		}
		if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 || scscfNextStream(got, sip.MethodBye, 2*time.Second) == nil {
			t.Fatalf("BYE to the carrier: %v %+v", err, bye)
		}
	})

	t.Run("voicemail trunk", func(t *testing.T) {
		// The trunk's listener, on an address of its own: the default
		// listener for TCP is the fixture's, at 127.0.0.1.
		const own = "127.0.0.91"
		if l, err := net.Listen("tcp", own+":0"); err != nil {
			t.Skipf("cannot bind %s: %v", own, err)
		} else {
			l.Close()
		}
		peer, got := scscfStreamPeer(t, "127.0.0.92:0", "vm")
		alice, ctx := scscfTrunkCaller(t, func(c *config.Config) {
			c.Listeners = append(c.Listeners, config.Listener{Name: "vm-tcp", Proto: "tcp", Address: own + ":0"})
			c.SCSCF.Listeners = append(c.SCSCF.Listeners, "vm-tcp")
			c.Routing.Trunks = []config.Trunk{{ID: "a", Name: "Voicemail", Enabled: true, Address: peer.String(),
				InboundIPs: []string{peer.String()}, Transport: "tcp", Listener: "vm-tcp", DialFormat: "e164", CLIFormat: "e164"}}
			c.Routing.Rules = ukTo("voicemail")
			c.Routing.Voicemail = config.Voicemail{Trunk: "a"}
		})
		dlg, res, err := alice.Call(ctx, "tel:+"+number)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("call diverted to voicemail: %v %+v", err, res)
		}
		fromListener := func(what string, r *scscfStreamRequest) {
			t.Helper()
			if r == nil {
				t.Fatalf("the voicemail trunk did not get the %s over TCP", what)
			}
			if via := r.m.First(sip.HdrVia); r.from.Addr().String() != own || !strings.HasPrefix(via, "SIP/2.0/TCP "+own+":") {
				t.Errorf("the %s came from %s, Via %q, not from the trunk's listener at %s", what, r.from, via, own)
			}
		}
		inv := scscfNextStream(got, sip.MethodInvite, 2*time.Second)
		fromListener("call", inv)
		// The Request-URI the call had, which Diversion names too.
		if !strings.Contains(inv.m.RequestURI, number) || !strings.Contains(inv.m.Get(sip.HdrDiversion), "<"+inv.m.RequestURI+">") {
			t.Errorf("the call reached the trunk as %s, Diversion %q", inv.m.RequestURI, inv.m.Get(sip.HdrDiversion))
		}
		fromListener("ACK", scscfNextStream(got, sip.MethodAck, 2*time.Second))
		bye, err := alice.Hangup(ctx, dlg)
		if err != nil || bye.StatusCode != 200 {
			t.Fatalf("BYE to the voicemail trunk: %v %+v", err, bye)
		}
		fromListener("BYE", scscfNextStream(got, sip.MethodBye, 2*time.Second))
	})
}
