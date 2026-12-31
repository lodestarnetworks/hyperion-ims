package app

import (
	"bufio"
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// readSIP reads one SIP message from a stream.
func readSIP(t *testing.T, r *bufio.Reader) *sip.Message {
	t.Helper()
	var head strings.Builder
	n := 0
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("stream: %v", err)
		}
		head.WriteString(line)
		if l := strings.ToLower(line); strings.HasPrefix(l, "content-length:") || strings.HasPrefix(l, "l:") {
			n, _ = strconv.Atoi(strings.TrimSpace(line[strings.Index(line, ":")+1:]))
		}
		if line == "\r\n" {
			break
		}
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		t.Fatalf("stream body: %v", err)
	}
	m, err := sip.Parse(append([]byte(head.String()), body...))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return m
}

// TestLargeRequestToHandset: a handset registered over UDP gets a request
// too big for one datagram over TCP (RFC 3261 §18.1.1), as Kamailio's
// P-CSCF did on the edge proxy (udp_mtu 1300): the IMS bearer's MTU is 1360
// there and fragments do not get through. A handset that takes no
// connection still gets the datagram. With dial_from_port the connection
// comes from the P-CSCF's SIP port, the only one the firewall on the edge proxy
// lets a handset answer.
func TestLargeRequestToHandset(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	_, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "p-tcp", Proto: "tcp", Address: "127.0.0.1:25060", DialFromPort: true})
		cfg.PCSCF.Listeners = []string{"p", "p-tcp"}
	})
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register %s: %v", u.IMPU, err)
		}
	}
	// The handset listens on TCP at the port it registered from.
	ln, err := net.Listen("tcp", bob.T.Local().String())
	if err != nil {
		t.Skipf("cannot listen on the handset's port over TCP: %v", err)
	}
	got := make(chan *sip.Message, 1)
	from := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		from <- c.RemoteAddr().String()
		inv := readSIP(t, bufio.NewReader(c))
		got <- inv
		resp := sip.NewResponse(inv, 486, "Busy Here", "tcp-ue")
		_, _ = c.Write(resp.Bytes())
		// The ACK follows on the connection.
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = bufio.NewReader(c).ReadString('\n')
	}()
	rang := make(chan *sip.Message, 1)
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { rang <- inv; return 200, pcmaSDP(41300) })

	_, res, err := alice.InviteBody(ctx, "tel:+447700900102", "application/sdp", pcmaSDP(41100), voLTEHeaders...)
	if err == nil || res == nil || res.StatusCode != 486 {
		t.Fatalf("call over the stream: %v %+v", err, res)
	}
	select {
	case inv := <-got:
		if via := inv.First(sip.HdrVia); !strings.HasPrefix(via, "SIP/2.0/TCP ") {
			t.Fatalf("top Via of the request on the stream: %s", via)
		}
		if n := len(inv.Bytes()); n <= 1300 {
			t.Fatalf("the test's INVITE is only %d bytes", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the large INVITE did not come over TCP")
	}
	if src := <-from; src != "127.0.0.1:25060" {
		t.Fatalf("the connection came from %s, not the P-CSCF's SIP port", src)
	}
	select {
	case <-rang:
		t.Fatal("the large INVITE also came as a datagram")
	default:
	}

	// No TCP at the handset: the datagram.
	ln.Close()
	dlg, res, err := alice.InviteBody(ctx, "tel:+447700900102", "application/sdp", pcmaSDP(41100), voLTEHeaders...)
	if err != nil {
		t.Fatalf("call with the datagram fallback: %v %+v", err, res)
	}
	select {
	case <-rang:
	case <-time.After(3 * time.Second):
		t.Fatal("the INVITE did not fall back to UDP")
	}
	if _, err := alice.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}
}

// TestHandsetClosesStreamAsCallArrives: a handset closes the connection an
// earlier large request came on just as the next call's INVITE is sent on
// it, and takes no new one. TCP took the INVITE and nobody answers it. The
// call must ring by datagram within moments: the caller would otherwise
// hear nothing until the no-response timer ran out, half a minute later.
func TestHandsetClosesStreamAsCallArrives(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "p-tcp", Proto: "tcp", Address: "127.0.0.1:25060", DialFromPort: true})
		cfg.PCSCF.Listeners = []string{"p", "p-tcp"}
	})
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register %s: %v", u.IMPU, err)
		}
	}
	ln, err := net.Listen("tcp", bob.T.Local().String())
	if err != nil {
		t.Skipf("cannot listen on the handset's port over TCP: %v", err)
	}
	defer ln.Close()
	second := make(chan *sip.Message, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		inv := readSIP(t, r)
		_, _ = c.Write(sip.NewResponse(inv, 486, "Busy Here", "tcp-ue").Bytes())
		// The connection stays open for the next call, and closes on it. The ACK of
		// the busy answer is another transaction's, and can come behind that INVITE.
		ln.Close()
		next := readSIP(t, r)
		if next.Method == sip.MethodAck {
			next = readSIP(t, r)
		}
		second <- next
	}()
	rang := make(chan *sip.Message, 1)
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { rang <- inv; return 200, pcmaSDP(41300) })
	if _, res, err := alice.InviteBody(ctx, "tel:+447700900102", "application/sdp", pcmaSDP(41100), voLTEHeaders...); err == nil || res == nil || res.StatusCode != 486 {
		t.Fatalf("call over the stream: %v %+v", err, res)
	}
	start := time.Now()
	dlg, res, err := alice.InviteBody(ctx, "tel:+447700900102", "application/sdp", pcmaSDP(41100), voLTEHeaders...)
	if err != nil {
		t.Fatalf("the call the handset closed its connection on: %v %+v", err, res)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("connected after %v", d)
	}
	lost := <-second
	select {
	case inv := <-rang:
		if inv.CallID() != lost.CallID() || !strings.HasPrefix(inv.First(sip.HdrVia), "SIP/2.0/UDP ") {
			t.Errorf("the call that rang: Call-ID %s for %s, Via %s", inv.CallID(), lost.CallID(), inv.First(sip.HdrVia))
		}
	default:
		t.Fatal("the call connected without ringing the handset")
	}
	if n := a.TL.Stats.ConnLost.Load(); n != 1 {
		t.Errorf("%d requests given up with their connection, want 1", n)
	}
	if _, err := alice.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}
}

// TestAddressReuse: with pcscf.own_addresses, a subscriber registering
// from an address replaces what another subscriber registered from it.
// The gateway on the packet core hands the same few addresses out again, and a
// handset that left without deregistering stayed in the P-CSCF's table
// under the next handset's address.
func TestAddressReuse(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, func(cfg *config.Config) { cfg.PCSCF.OwnAddresses = true })
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	if n := len(a.P.UEs("")); n != 1 {
		t.Fatalf("%d handsets after the first registration", n)
	}
	// Both are on 127.0.0.1: the second takes the address over.
	if err := bob.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	ues := a.P.UEs("")
	if len(ues) != 1 || !strings.Contains(ues[0].IMPI, "001010000000002") {
		t.Fatalf("handsets after the address was reused: %+v", ues)
	}
	// The same subscriber registering again keeps its entry.
	if err := bob.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	if n := len(a.P.UEs("")); n != 1 {
		t.Fatalf("%d handsets after a re-registration", n)
	}
}

// TestAddressReuseEarlier: turning pcscf.own_addresses on (or starting
// with it) removes what a subscriber registered from an address another
// subscriber registered from later, as the edge proxy had from before the
// setting existed.
func TestAddressReuseEarlier(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, nil)
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register %s: %v", u.IMPU, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := len(a.P.UEs("")); n != 2 {
		t.Fatalf("%d handsets without the setting", n)
	}
	cfg := a.Env.Cfg().Clone()
	cfg.PCSCF.OwnAddresses = true
	a.P.Reconfigure(cfg)
	ues := a.P.UEs("")
	if len(ues) != 1 || !strings.Contains(ues[0].IMPI, "001010000000002") {
		t.Fatalf("handsets once the setting is on: %+v", ues)
	}
	// What is left still works: a call to the handset that stayed.
	rang := make(chan struct{}, 1)
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { rang <- struct{}{}; return 486, nil })
	if res, _ := a.P.Check(ues[0].Contact, 3*time.Second); !res.OK {
		t.Fatalf("the handset that stayed does not answer: %+v", res)
	}
}

// TestHandsetCheck: the console's check asks a registered handset for an
// answer over the path a call to it takes, and says so when none comes.
func TestHandsetCheck(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, nil)
	alice := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	ues := a.P.UEs("")
	if len(ues) != 1 {
		t.Fatalf("handsets: %+v", ues)
	}
	res, err := a.P.Check(ues[0].Contact, 3*time.Second)
	if err != nil || !res.OK || res.Status != 200 || res.Proto != "UDP" || res.Protected || !strings.Contains(res.Text, "answered 200") {
		t.Fatalf("check of a handset that is there: %v %+v", err, res)
	}
	if _, err := a.P.Check("sip:nobody@127.0.0.9:5060", time.Second); err == nil {
		t.Fatal("a contact nobody registered was checked")
	}
	// The handset goes away without deregistering.
	alice.T.Close()
	res, err = a.P.Check(ues[0].Contact, 1500*time.Millisecond)
	if err != nil || res.OK || res.Error == "" || !strings.Contains(res.Text, ues[0].Src.String()) {
		t.Fatalf("check of a handset that left: %v %+v", err, res)
	}
}

// TestReattachReplacesRegistration: a handset that attaches again
// registers anew, with other ports and security associations, and never
// removes its earlier registration. With pcscf.own_addresses the earlier
// one goes shortly after, and so do such leftovers when the setting is
// turned on: left in place each keeps its associations and SPIs for the
// week most handsets register for.
func TestReattachReplacesRegistration(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMS(t, hss, nil)
	a.P.SetSupersedeGrace(150 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	count := func(want int, why string) []string {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			var contacts []string
			for _, u := range a.P.UEs("") {
				contacts = append(contacts, u.Contact)
			}
			if len(contacts) == want {
				return contacts
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: handsets %v, want %d", why, contacts, want)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	// Without the setting both stay, as a phone behind a NAT with two
	// devices on one account would need.
	first, second := newUE("001010000000001"), newUE("001010000000001")
	for _, u := range []*ua.UA{first, second} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(400 * time.Millisecond)
	count(2, "without the setting")
	// Turning it on removes the earlier one.
	cfg := a.Env.Cfg().Clone()
	cfg.PCSCF.OwnAddresses = true
	a.Env.SetConfig(cfg)
	a.P.Reconfigure(cfg)
	if left := count(1, "once the setting is on"); !strings.Contains(left[0], second.T.Local().String()) {
		t.Fatalf("the earlier registration was kept: %v (the later is from %s)", left, second.T.Local())
	}
	// The handset attaches again: for a moment both, then the new one.
	third := newUE("001010000000001")
	if err := third.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	if n := len(a.P.UEs("")); n != 2 {
		t.Fatalf("%d handsets right after registering anew, want both for a moment", n)
	}
	if left := count(1, "after the grace time"); !strings.Contains(left[0], third.T.Local().String()) {
		t.Fatalf("the earlier registration was kept: %v (the new one is from %s)", left, third.T.Local())
	}
	// Registering again with the same contact changes nothing, and the
	// handset is reached.
	if err := third.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	left := count(1, "after registering again")
	if res, err := a.P.Check(left[0], 3*time.Second); err != nil || !res.OK {
		t.Fatalf("the handset is not reached: %v %+v", err, res)
	}
}
