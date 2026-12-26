package app

import (
	"net"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestSCSCFVoicemailAnchoredTrunk: a call diverted to voicemail through a
// TCP trunk pinned to a listener whose media is anchored (anchor_media:
// true, as a carrier's trunk usually has it) goes to the platform as
// through a trunk whose media is not (TestSCSCFTrunkOverTCP): the call is
// never anchored and its route names no trunk, so the platform is a party
// of the call at the trunk's address, and the caller's ACK, target
// refreshes (a re-INVITE and its ACK, an UPDATE) and its BYE reach it
// there, over TCP and from the trunk's listener, each answered by the
// platform (R10-VM-ANCHORED).
func TestSCSCFVoicemailAnchoredTrunk(t *testing.T) {
	const number = "442079460000"
	// The trunk's listener, on an address of its own: the default
	// listener for TCP is the fixture's, at 127.0.0.1.
	const own = "127.0.0.95"
	if l, err := net.Listen("tcp", own+":0"); err != nil {
		t.Skipf("cannot bind %s: %v", own, err)
	} else {
		l.Close()
	}
	peer, got := scscfStreamPeer(t, "127.0.0.96:0", "vm")
	alice, ctx := scscfTrunkCaller(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners, config.Listener{Name: "vm-tcp", Proto: "tcp", Address: own + ":0"})
		c.SCSCF.Listeners = append(c.SCSCF.Listeners, "vm-tcp")
		c.Routing.Trunks = []config.Trunk{{ID: "a", Name: "Voicemail", Enabled: true, Address: peer.String(), InboundIPs: []string{peer.String()},
			Transport: "tcp", Listener: "vm-tcp", AnchorMedia: true, DialFormat: "e164", CLIFormat: "e164"}}
		c.Routing.Rules = []config.Rule{{ID: "uk", Name: "UK", Priority: 100, Enabled: true,
			Match: config.Match{Direction: "originating", Prefixes: []string{"44"}}, Action: "voicemail"}}
		c.Routing.Voicemail = config.Voicemail{Trunk: "a"}
	})
	dlg, res, err := alice.Call(ctx, "tel:+"+number)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("call diverted to voicemail: %v %+v", err, res)
	}
	// arrived checks that the platform got a request over TCP from the
	// trunk's listener.
	arrived := func(method string) {
		t.Helper()
		r := scscfNextStream(got, method, 2*time.Second)
		if r == nil {
			t.Errorf("the voicemail trunk did not get the %s", method)
			return
		}
		if via := r.m.First(sip.HdrVia); r.from.Addr().String() != own || !strings.HasPrefix(via, "SIP/2.0/TCP "+own+":") {
			t.Errorf("the %s came from %s, Via %q, not from the trunk's listener at %s", method, r.from, via, own)
		}
	}
	arrived(sip.MethodInvite)
	arrived(sip.MethodAck)
	// Target refreshes (RFC 3261 §12.2, RFC 3311 §5.1): a re-INVITE, with
	// its ACK, and an UPDATE.
	if re, err := alice.Send(ctx, dlg, sip.MethodInvite, "application/sdp", alice.SDP(40002)); err != nil || re.StatusCode != 200 {
		t.Errorf("re-INVITE to the voicemail trunk: %v %+v", err, re)
	} else {
		ackDialog(t, alice, dlg)
	}
	arrived(sip.MethodInvite)
	arrived(sip.MethodAck)
	if upd, err := alice.Send(ctx, dlg, sip.MethodUpdate, "", nil, sip.Header{Name: sip.HdrContact, Value: "<" + alice.Contact + ">"}); err != nil || upd.StatusCode != 200 {
		t.Errorf("UPDATE to the voicemail trunk: %v %+v", err, upd)
	}
	arrived(sip.MethodUpdate)
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Errorf("BYE to the voicemail trunk: %v %+v", err, bye)
	}
	arrived(sip.MethodBye)
}
