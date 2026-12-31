package app

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestAccountsForkedSRTP (R10-ACC-SRTP-FORKS): a flexible alerting group
// (TS 24.239) of two Home Voice accounts whose phones use SRTP (SDES,
// accounts.srtp auto) rings both phones, on one call leg and one media
// anchor. Both phones are offered the one set of keys, so whichever
// answers, the relay encrypts what it sends the phone with a key the
// phone was offered and decrypts what the phone sends: the first account
// forked, then the second. With a phone that speaks plain RTP in the
// group, the SRTP phone answers in SRTP and the plain one in RTP.
func TestAccountsForkedSRTP(t *testing.T) {
	const edge = "127.0.0.101:5060"
	a, newUE := startTASWithSubscribers(t, map[string]string{"001010000000004": davePhone}, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "acc-srtp-forks", Proto: "udp", Address: edge})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc-srtp-forks"}, Domain: voiceDomain, Realm: "lodestar", Media: "builtin", SRTP: "auto"}
		c.Media.Builtin.Address = "127.0.0.110"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 49500, 49599
	})
	if a.A == nil {
		t.Fatal("SIP accounts did not start")
	}
	for _, n := range []string{relayA, relayB, relayC} {
		if err := a.A.Users.Put(accounts.User{Username: n, Number: n, HA1: accounts.HA1(n, "lodestar", deskPass), Enabled: true, PSTN: true}); err != nil {
			t.Fatal(err)
		}
	}
	rg := &relayRig{t: t, app: a, edge: netip.MustParseAddrPort(edge)}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	phoneA, phoneB := rg.phone(ctx, relayA, "127.0.0.102"), rg.phone(ctx, relayB, "127.0.0.103")
	plain := rg.phone(ctx, relayC, "127.0.0.104")
	newUE("001010000000003") // the pilot, Carol
	dave, daveRTP := newUE("001010000000004")
	// The SRTP phones' media sockets are where savpSDP says they are.
	rtpA, rtpB, rtpPlain := udpOn(t, "127.0.0.1"), udpOn(t, "127.0.0.1"), udpOn(t, "127.0.0.104")

	// Call returns once the caller sends its ACK. Wait for that ACK at
	// the answering phone before hanging up. Otherwise a fast BYE on the
	// initial calls can clear the dialog while the ACK is still in flight.
	acks := make(map[*ua.UA]chan *sip.Message)
	for _, u := range []*ua.UA{phoneA, phoneB, plain} {
		ch := make(chan *sip.Message, 8)
		u.SetOnAck(func(m *sip.Message) {
			// The other phone also sees the ACK to its 487 after
			// cancellation. Only a phone that answered has a dialog.
			if u.Dialog(m.CallID()) == nil {
				return
			}
			select {
			case ch <- m:
			default:
			}
		})
		acks[u] = ch
	}
	waitAck := func(phone *ua.UA, d *ua.Dialog) {
		t.Helper()
		ack := next(t, acks[phone], "ACK at the answering phone")
		if n, _, ok := ack.CSeq(); !ok || int(n) != d.CSeq || ack.CallID() != d.CallID || ack.FromTag() != d.LocalTag || ack.ToTag() != d.RemoteTag {
			t.Fatalf("wrong ACK at the answering phone for %s", d.CallID)
		}
	}

	// Each SRTP phone offers SRTP in a call of its own (to the plain phone,
	// which answers at once): its binding is then one that uses it.
	for _, p := range []struct {
		u    *ua.UA
		user string
		rtp  *net.UDPConn
	}{{phoneA, relayA, rtpA}, {phoneB, relayB, rtpB}} {
		key, err := media.NewSDESKey(1, "AES_CM_128_HMAC_SHA1_80")
		if err != nil {
			t.Fatal(err)
		}
		p.u.MediaPort, p.u.MediaSDP = portOf(p.rtp), func(port int) []byte { return savpSDP(port, "sendrecv", key) }
		d, res, err := p.u.Call(ctx, "sip:"+relayC+"@"+voiceDomain)
		if err != nil {
			t.Fatalf("%s: SRTP call to the plain phone: %v %s", p.user, err, statusOf(res))
		}
		waitAck(plain, d)
		if bye, err := p.u.Hangup(ctx, d); err != nil || bye.StatusCode != 200 {
			t.Fatalf("%s: BYE of the SRTP call: %v %s", p.user, err, statusOf(bye))
		}
		if bs := a.A.Bindings(p.user); len(bs) != 1 || !bs[0].SRTP {
			t.Fatalf("%s: the phone's SRTP use was not noted: %+v", p.user, bs)
		}
	}
	if bs := a.A.Bindings(relayC); len(bs) != 1 || bs[0].SRTP {
		t.Fatalf("the plain phone's binding: %+v", bs)
	}

	// ring has a phone ring for the next call, and answer after a moment
	// with answer, or ring until cancelled when answer is nil.
	ring := func(u *ua.UA, answer func() []byte) chan *sip.Message {
		ch := make(chan *sip.Message, 4)
		u.SetRingDelay(500 * time.Millisecond)
		u.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
			ch <- inv
			if answer == nil {
				return 0, nil
			}
			return 200, answer()
		})
		return ch
	}
	drain := func(conns ...*net.UDPConn) {
		time.Sleep(100 * time.Millisecond)
		for _, c := range conns {
			for readUDP(c, 20*time.Millisecond) != nil {
			}
		}
	}
	group := func(members ...string) {
		setServices(t, a, carolPhone, func(s *tas.Services) {
			s.Alerting = tas.FlexAlert{Members: members}
		})
	}
	// srtpCall rings the group: answering's phone answers in SRTP with a
	// key of its own, other's rings until its fork is cancelled. Both are
	// offered SRTP, with the same keys, and the call's media goes both
	// ways in SRTP between the relay and the phone that answered.
	srtpCall := func(answering, other *ua.UA, rtp *net.UDPConn, what string) {
		t.Helper()
		key, err := media.NewSDESKey(1, "AES_CM_128_HMAC_SHA1_80")
		if err != nil {
			t.Fatal(err)
		}
		rings := ring(answering, func() []byte { return savpSDP(portOf(rtp), "sendrecv", key) })
		ringsOther := ring(other, nil)
		dlg, res, err := dave.Call(ctx, "tel:+"+carolPhone)
		if err != nil {
			t.Fatalf("%s: call to the group: %v %s", what, err, statusOf(res))
		}
		inv, invOther := next(t, rings, what+": the INVITE of the phone that answers"), next(t, ringsOther, what+": the other INVITE")
		proto, phoneToRelay, keys := mediaOf(t, inv.Body)
		otherProto, _, otherKeys := mediaOf(t, invOther.Body)
		if proto != "RTP/SAVP" || otherProto != "RTP/SAVP" || len(keys) == 0 {
			t.Fatalf("%s: offers to the phones %s %v and %s %v", what, proto, keys, otherProto, otherKeys)
		}
		if !slices.Equal(keys, otherKeys) {
			t.Errorf("%s: the phones were offered different keys:\n%v\n%v", what, keys, otherKeys)
		}
		waitAck(answering, dlg)
		drain(rtp, daveRTP)
		srtpBothWays(t, rtp, daveRTP, phoneToRelay, sdpTarget(t, res.Body), key, keys[0])
		if bye, err := dave.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
			t.Fatalf("%s: the caller's BYE: %v %s", what, err, statusOf(bye))
		}
	}

	// 1. The first account forked answers, then the second.
	group("+"+relayA, "+"+relayB)
	srtpCall(phoneA, phoneB, rtpA, "the first account's phone answers")
	srtpCall(phoneB, phoneA, rtpB, "the second account's phone answers")

	// 2. An SRTP phone and a plain one: each is offered what it speaks,
	// and either answers in it.
	group("+"+relayA, "+"+relayC)
	key, err := media.NewSDESKey(1, "AES_CM_128_HMAC_SHA1_80")
	if err != nil {
		t.Fatal(err)
	}
	ringsA := ring(phoneA, func() []byte { return savpSDP(portOf(rtpA), "sendrecv", key) })
	ringsPlain := ring(plain, nil)
	dlg, res, err := dave.Call(ctx, "tel:+"+carolPhone)
	if err != nil {
		t.Fatalf("call to an SRTP phone and a plain one: %v %s", err, statusOf(res))
	}
	inv, invPlain := next(t, ringsA, "the SRTP phone's INVITE"), next(t, ringsPlain, "the plain phone's INVITE")
	proto, phoneToRelay, keys := mediaOf(t, inv.Body)
	plainProto, _, plainKeys := mediaOf(t, invPlain.Body)
	if proto != "RTP/SAVP" || len(keys) == 0 || plainProto != "RTP/AVP" || len(plainKeys) != 0 {
		t.Fatalf("offers: to the SRTP phone %s %v, to the plain one %s %v", proto, keys, plainProto, plainKeys)
	}
	waitAck(phoneA, dlg)
	drain(rtpA, daveRTP)
	srtpBothWays(t, rtpA, daveRTP, phoneToRelay, sdpTarget(t, res.Body), key, keys[0])
	if bye, err := dave.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("the caller's BYE to the SRTP phone: %v %s", err, statusOf(bye))
	}
	ringsA = ring(phoneA, nil)
	ringsPlain = ring(plain, func() []byte { return pcmaSDPAt("127.0.0.104", portOf(rtpPlain), "sendrecv") })
	dlg, res, err = dave.Call(ctx, "tel:+"+carolPhone)
	if err != nil {
		t.Fatalf("call answered by the plain phone: %v %s", err, statusOf(res))
	}
	next(t, ringsA, "the SRTP phone's INVITE, the plain one answering")
	invPlain = next(t, ringsPlain, "the plain phone's INVITE, answering")
	if proto, _, keys := mediaOf(t, invPlain.Body); proto != "RTP/AVP" || len(keys) != 0 {
		t.Fatalf("offer to the plain phone: %s %v", proto, keys)
	}
	waitAck(plain, dlg)
	drain(rtpPlain, daveRTP)
	var seq uint16
	rtpBetween(t, daveRTP, rtpPlain, sdpTarget(t, res.Body), sdpTarget(t, invPlain.Body), 5, &seq)
	if bye, err := dave.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("the caller's BYE to the plain phone: %v %s", err, statusOf(bye))
	}
	rg.refused(map[string]int{})
}
