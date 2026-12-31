package app

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

func streamStart(t *testing.T) (*App, *ua.UA, *ua.UA, context.Context) {
	t.Helper()
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "p-tcp", Proto: "tcp", Address: "127.0.0.1:25060", DialFromPort: true})
		cfg.PCSCF.Listeners = []string{"p", "p-tcp"}
	})
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	t.Cleanup(cancel)
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register %s: %v", u.IMPU, err)
		}
	}
	return a, alice, bob, ctx
}

// A handset takes the large INVITE over TCP, closes the connection and
// answers by datagram: 180 and 200 on the INVITE it has. A second copy
// with another branch is a merged request to it (RFC 3261 8.2.2.2: 482).
func TestHandsetAnswersByDatagram(t *testing.T) {
	a, alice, bob, ctx := streamStart(t)
	ln, err := net.Listen("tcp", bob.T.Local().String())
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	pcscf := netip.MustParseAddrPort("127.0.0.1:25060")
	var overTCP, merged atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r := bufio.NewReader(c)
			if _, err := r.Peek(1); err != nil {
				c.Close()
				continue
			}
			inv := readSIP(t, r)
			c.Close()
			if inv.Method != sip.MethodInvite || overTCP.Add(1) > 1 {
				continue
			}
			go func() {
				for _, code := range []int{180, 200} {
					time.Sleep(200 * time.Millisecond)
					resp := sip.NewResponse(inv, code, "", "tcp-ue")
					for _, rr := range inv.GetAll(sip.HdrRecordRoute) {
						resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: rr})
					}
					resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrContact, Value: "<" + bob.Contact + ">"})
					if code == 200 {
						resp.SetBody("application/sdp", pcmaSDP(41300))
					}
					_ = bob.T.Send(resp, pcscf)
				}
			}()
		}
	}()
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { merged.Add(1); return 482, nil })
	start := time.Now()
	_, res, err := alice.InviteBody(ctx, "tel:+447700900102", "application/sdp", pcmaSDP(41100), voLTEHeaders...)
	code := 0
	if res != nil {
		code = res.StatusCode
	}
	t.Logf("caller: %d (%v) after %v; INVITE copies over TCP %d, by datagram %d; stray responses at the node %d", code, err, time.Since(start).Round(time.Millisecond),
		overTCP.Load(), merged.Load(), a.TL.Stats.StrayResponses.Load())
	if code != 200 {
		t.Fatalf("the handset answered the call and the caller got %d", code)
	}
}

// The handset closes the connection as the INVITE arrives, listens on and
// takes a new one; it is 60 ms away.
func TestHandsetTakesANewConnection(t *testing.T) {
	a, alice, bob, ctx := streamStart(t)
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 1) })
	}}
	ln, err := lc.Listen(ctx, "tcp", bob.T.Local().String())
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	var again atomic.Int32
	go func() {
		for n := 1; ; n++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				r := bufio.NewReader(c)
				for i := 1; ; i++ {
					if _, err := r.Peek(1); err != nil {
						return
					}
					if n == 1 && i == 3 { // after an INVITE and its ACK: the second call's
						_ = c.(*net.TCPConn).CloseWrite()
						time.Sleep(60 * time.Millisecond)
						_, _ = io.Copy(io.Discard, r)
						c.Close()
						return
					}
					m := readSIP(t, r)
					if m.Method != sip.MethodInvite {
						continue
					}
					if n > 1 {
						again.Add(1)
					}
					_, _ = c.Write(sip.NewResponse(m, 486, "Busy Here", "tcp-ue").Bytes())
				}
			}()
		}
	}()
	var size atomic.Int32
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		size.Store(int32(len(inv.Bytes())))
		return 486, nil
	})
	for i := 1; i <= 2; i++ {
		start := time.Now()
		_, res, err := alice.InviteBody(ctx, "tel:+447700900102", "application/sdp", pcmaSDP(41100), voLTEHeaders...)
		if res == nil {
			t.Fatalf("call %d: %v", i, err)
		}
		t.Logf("call %d: %d after %v", i, res.StatusCode, time.Since(start).Round(time.Millisecond))
		time.Sleep(100 * time.Millisecond)
	}
	_ = a
	t.Logf("INVITEs on a new connection %d; datagram of %d bytes", again.Load(), size.Load())
	if again.Load() == 0 {
		t.Fatalf("no INVITE on a new connection; the handset was sent one of %d bytes by datagram instead", size.Load())
	}
}
