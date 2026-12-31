package app

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// The Home Voice accounts of the transfer tests, in Ofcom's drama range
// (01632 960xxx) as the other accounts tests' are: the transferor, the
// transferee and a transfer target.
const (
	tasHVTransferor = "441632960771"
	tasHVTransferee = "441632960772"
	tasHVTarget     = "441632960773"
)

// tasHVRealm is the digest realm of the accounts in the test below.
const tasHVRealm = "voice.example"

// tasHVDialled is a number as a desk phone dials it: national, at its
// registrar's domain.
func tasHVDialled(e164 string) string { return "sip:0" + e164[2:] + "@" + voiceDomain }

// tasHVPhone is a desk phone registered to an account of the accounts
// function on 127.0.0.1:28060, with an RTP socket of its own.
func tasHVPhone(ctx context.Context, t *testing.T, user string) (*ua.UA, *net.UDPConn) {
	t.Helper()
	tr, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	u, err := ua.New(tr, ua.Config{IMSI: user, Username: user, Domain: voiceDomain, Password: deskPass, PCSCF: netip.MustParseAddrPort("127.0.0.1:28060")})
	if err != nil {
		t.Fatal(err)
	}
	rtp := rtpSocket(t)
	u.MediaSDP, u.MediaPort = pcmaSDP, rtp.LocalAddr().(*net.UDPAddr).Port
	if err := u.Register(ctx, 600); err != nil {
		t.Fatalf("REGISTER %s: %v", user, err)
	}
	return u, rtp
}

// tasHVBox keeps the requests of one kind that reach a phone (INVITEs,
// NOTIFYs, BYEs, re-INVITEs) for the test to take, by call or in order.
type tasHVBox struct {
	mu   sync.Mutex
	msgs []*sip.Message
	more chan struct{}
}

func newTASHVBox() *tasHVBox { return &tasHVBox{more: make(chan struct{}, 1)} }

func (b *tasHVBox) put(m *sip.Message) {
	b.mu.Lock()
	b.msgs = append(b.msgs, m)
	b.mu.Unlock()
	select {
	case b.more <- struct{}{}:
	default:
	}
}

// take removes and returns the first request of a call ("": of any call).
func (b *tasHVBox) take(t *testing.T, callID, what string) *sip.Message {
	t.Helper()
	return b.takeMethod(t, callID, "", what)
}

// takeMethod is take for a request of a method ("": any).
func (b *tasHVBox) takeMethod(t *testing.T, callID, method, what string) *sip.Message {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		b.mu.Lock()
		for i, m := range b.msgs {
			if (callID == "" || m.CallID() == callID) && (method == "" || m.Method == method) {
				b.msgs = append(b.msgs[:i], b.msgs[i+1:]...)
				b.mu.Unlock()
				return m
			}
		}
		b.mu.Unlock()
		select {
		case <-b.more:
		case <-deadline:
			t.Fatalf("no %s", what)
			return nil
		}
	}
}

// has reports whether the box holds a request of a method in a call.
func (b *tasHVBox) has(callID, method string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, m := range b.msgs {
		if m.CallID() == callID && m.Method == method {
			return true
		}
	}
	return false
}

// none fails the test if a request arrives within wait.
func (b *tasHVBox) none(t *testing.T, wait time.Duration, what string) {
	t.Helper()
	time.Sleep(wait)
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.msgs) > 0 {
		t.Fatalf("%s (%s %s)", what, b.msgs[0].Method, b.msgs[0].CallID())
	}
}

// tasHVSeen is what reaches a phone inside its calls.
type tasHVSeen struct{ notes, byes, reinvites *tasHVBox }

func tasHVWatch(u *ua.UA) tasHVSeen {
	s := tasHVSeen{newTASHVBox(), newTASHVBox(), newTASHVBox()}
	u.SetOnNotify(s.notes.put)
	u.SetHooks(nil, s.byes.put)
	u.SetOnReinvite(s.reinvites.put)
	return s
}

// tasHVAnswer answers every call to a phone at once, keeping its INVITE.
func tasHVAnswer(u *ua.UA) *tasHVBox {
	b := newTASHVBox()
	u.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		b.put(inv)
		return 200, pcmaSDP(u.MediaPort)
	})
	return b
}

// tasHVResult is the outcome of a transfer as the transferor is told it
// (RFC 3515 §2.4.5): the status line of the NOTIFY ending the implicit
// subscription.
func tasHVResult(t *testing.T, notes *tasHVBox, callID string) string {
	t.Helper()
	for {
		m := notes.take(t, callID, "NOTIFY with the transfer's outcome")
		if strings.HasPrefix(m.Get(sip.HdrSubscriptionState), "terminated") {
			return strings.TrimSpace(string(m.Body))
		}
	}
}

// tasHVLeg is the S-CSCF's record of a leg of a call.
func tasHVLeg(a *App, callID, leg string) (calls.Call, bool) {
	for _, c := range append(a.Calls.Live(), a.Calls.Recent(200, "")...) {
		if c.CallID == callID && c.Function == "scscf" && c.Leg == leg {
			return c, true
		}
	}
	return calls.Call{}, false
}

// tasHVHears checks that a 900 Hz tone arrives at an RTP socket.
func tasHVHears(t *testing.T, conn *net.UDPConn, what string) {
	t.Helper()
	pcma, _ := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	pcm, _ := receiveCodec(conn, pcma, 8, 3*time.Second)
	best := 0.0
	for i := 0; i+4000 <= len(pcm); i += 2000 {
		if l := goertzel(pcm[i:i+4000], 8000, 900); l > best {
			best = l
		}
	}
	if best < 0.3 {
		t.Fatalf("%s: level %.2f (%d samples)", what, best, len(pcm))
	}
}

// TestTASHomeVoiceTransfer (R9-HV-TRANSFER): a Home Voice desk phone in a
// call transfers the other party with REFER, writing the target as it
// dials a number, and the TAS carries the transfer out in the network
// (tas.transfer network, the default). It calls the target on the
// transferor's behalf on the S-CSCF's account path, with the account's
// signed identity, so the S-CSCF serves the call as the account's own:
// the target is called with the transferor's number as the network
// asserts it, the account's originating services and charging apply and
// the call is recorded as the account's, whether the target is another
// account, a handset or a number off the network. The signature is for
// the served user of the call alone and reaches no phone. A REFER from
// the call's other party is not one the TAS carries out for the served
// user: it is relayed. An attended transfer (Replaces) takes the
// consultation call over without a new call.
func TestTASHomeVoiceTransfer(t *testing.T) {
	carrier := newCarrier(t)
	dir := t.TempDir()
	ratingLog := filepath.Join(dir, "rating.log")
	script := filepath.Join(dir, "rating")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"$@\" >> "+ratingLog+"\ncase \"$1\" in\n  authorize) printf 'ALLOW\\tres-1\\t0\\n' ;;\n  complete) echo OK ;;\nesac\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "acc", Proto: "udp", Address: "127.0.0.1:28060"})
		cfg.Accounts = config.Accounts{Enabled: true, Listeners: []string{"acc"}, Domain: voiceDomain, Realm: tasHVRealm}
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp",
			DialFormat: "e164", CLIFormat: "e164", FromDomain: "out.carrier.example", PAI: true, InboundIPs: []string{"127.0.0.2/32"}}}
		cfg.Routing.Rules = []config.Rule{{ID: "pstn", Name: "PSTN", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"},
			Action: "route", Trunks: []string{"carrier"}}}
		cfg.TAS.Rating = config.Rating{Command: []string{script}}
	})
	if a.A == nil {
		t.Fatal("SIP accounts did not start")
	}
	for _, n := range []string{tasHVTransferor, tasHVTransferee, tasHVTarget} {
		if err := a.A.Users.Put(accounts.User{Username: n, HA1: accounts.HA1(n, tasHVRealm, deskPass), Enabled: true, PSTN: true}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	// The attended bridge remains up when both phones disappear.
	// Close their transports first, as on the normal fixture cleanup.
	// BYE processing must reach both legs before the CDR writer closes.
	var firstID, consultID string
	t.Cleanup(func() {
		if firstID == "" || consultID == "" {
			return
		}
		count := func() int {
			n := 0
			for _, c := range a.Calls.Live() {
				if c.CallID == firstID || c.CallID == consultID {
					n++
				}
			}
			return n
		}
		a.Calls.Flush()
		before, live := a.Calls.Stats(), count()
		a.Close()
		after := a.Calls.Stats()
		if live < 2 || count() != 0 || after.Written < before.Written+uint64(live) || after.Dropped != 0 || after.Pending != 0 || after.Errors != 0 {
			t.Errorf("attended shutdown: live before=%d after=%d CDR before=%+v after=%+v", live, count(), before, after)
		}
	})
	transferor, _ := tasHVPhone(ctx, t, tasHVTransferor)
	transferee, transfereeRTP := tasHVPhone(ctx, t, tasHVTransferee)
	target, targetRTP := tasHVPhone(ctx, t, tasHVTarget)
	carol, _ := newUE("001010000000003")
	atTransferor, atTransferee, atTarget, atCarol := tasHVAnswer(transferor), tasHVAnswer(transferee), tasHVAnswer(target), tasHVAnswer(carol)
	fromTransferor, fromTransferee, fromTarget := tasHVWatch(transferor), tasHVWatch(transferee), tasHVWatch(target)

	// call is a call from the transferor to the transferee, answered.
	call := func(t *testing.T) *ua.Dialog {
		t.Helper()
		d, res, err := transferor.Call(ctx, tasHVDialled(tasHVTransferee))
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("call between the accounts: %v %+v", err, res)
		}
		atTransferee.take(t, d.CallID, "the transferee's INVITE")
		return d
	}
	// refer is the transferor's REFER in d, as a desk phone writes it.
	refer := func(t *testing.T, d *ua.Dialog, to string) *sip.Message {
		t.Helper()
		res, err := transferor.Send(ctx, d, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<" + to + ">"},
			sip.Header{Name: sip.HdrReferredBy, Value: "<" + tasHVDialled(tasHVTransferor) + ">"})
		if err != nil {
			t.Fatalf("REFER: %v", err)
		}
		return res
	}
	// transferred checks the end of a transfer in call d: the transferor
	// told it worked, the transferee moved by a re-INVITE (returned) and
	// the transferor released.
	transferred := func(t *testing.T, d *ua.Dialog) *sip.Message {
		t.Helper()
		if got := tasHVResult(t, fromTransferor.notes, d.CallID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome at the transferor: %q", got)
		}
		re := fromTransferee.reinvites.take(t, d.CallID, "re-INVITE moving the transferee")
		fromTransferor.byes.take(t, d.CallID, "BYE releasing the transferor")
		return re
	}
	// asTransferor checks the call to the target as the S-CSCF recorded
	// it, as the transferor's: on its originating leg when it routes the
	// call on, on the terminating one when the target is another account
	// (whose side it serves at once).
	asTransferor := func(t *testing.T, callID, leg string) {
		t.Helper()
		c, ok := tasHVLeg(a, callID, leg)
		if !ok {
			t.Fatalf("the S-CSCF has no %s record of the call to the target", leg)
		}
		if !strings.Contains(c.Caller, tasHVTransferor) {
			t.Fatalf("the call to the target is recorded as %q's, want the transferor's", c.Caller)
		}
	}
	// noAccountHeader checks the account's signature reached no phone.
	noAccountHeader := func(t *testing.T, m *sip.Message, where string) {
		t.Helper()
		for _, h := range []string{core.HdrAccount, sip.HdrPServedUser} {
			if m.Get(h) != "" {
				t.Fatalf("%s reached %s: %q", h, where, m.Get(h))
			}
		}
	}

	t.Run("to an account", func(t *testing.T) {
		d := call(t)
		if res := refer(t, d, tasHVDialled(tasHVTarget)); res.StatusCode != 202 {
			t.Fatalf("REFER answered %d %s", res.StatusCode, res.Reason)
		}
		re := transferred(t, d)
		inv := atTarget.take(t, "", "the target's INVITE")
		if f := inv.Get(sip.HdrFrom); !strings.Contains(f, tasHVTransferor) {
			t.Fatalf("the target is shown From %q, want the transferor's number", f)
		}
		if pai := inv.Get(sip.HdrPAssertedIdentity); !strings.Contains(pai, tasHVTransferor) {
			t.Fatalf("P-Asserted-Identity at the target %q, want the transferor's", pai)
		}
		if rb := inv.Get(sip.HdrReferredBy); !strings.Contains(rb, tasHVTransferor) {
			t.Fatalf("Referred-By at the target %q", rb)
		}
		noAccountHeader(t, inv, "the target's phone")
		go pcmaTone(transfereeRTP, sdpTarget(t, re.Body), 900, 100)
		tasHVHears(t, targetRTP, "the transferee's voice at the target")
		asTransferor(t, inv.CallID(), "term")
		// The target hangs up: the TAS ends the transferee's side too, by
		// a request of its own towards the callee of the first call.
		td := target.Dialog(inv.CallID())
		if td == nil {
			t.Fatal("the target has no dialog")
		}
		if res, err := target.Hangup(ctx, td); err != nil || res.StatusCode != 200 {
			t.Fatalf("the target's BYE: %v %+v", err, res)
		}
		fromTransferee.byes.take(t, d.CallID, "BYE to the transferee after the target hung up")
	})

	t.Run("to a handset", func(t *testing.T) {
		d := call(t)
		if res := refer(t, d, tasHVDialled(carolPhone)); res.StatusCode != 202 {
			t.Fatalf("REFER answered %d %s", res.StatusCode, res.Reason)
		}
		transferred(t, d)
		inv := atCarol.take(t, "", "the handset's INVITE")
		if pai := inv.Get(sip.HdrPAssertedIdentity); !strings.Contains(pai, tasHVTransferor) {
			t.Fatalf("P-Asserted-Identity at the handset %q, want the transferor's", pai)
		}
		if rb := inv.Get(sip.HdrReferredBy); !strings.Contains(rb, tasHVTransferor) {
			t.Fatalf("Referred-By at the handset %q", rb)
		}
		noAccountHeader(t, inv, "the handset")
		asTransferor(t, inv.CallID(), "orig")
		cd := carol.Dialog(inv.CallID())
		if cd == nil {
			t.Fatal("the handset has no dialog")
		}
		if res, err := carol.Hangup(ctx, cd); err != nil || res.StatusCode != 200 {
			t.Fatalf("the handset's BYE: %v %+v", err, res)
		}
		fromTransferee.byes.take(t, d.CallID, "BYE to the transferee after the handset hung up")
	})

	t.Run("by the called account", func(t *testing.T) {
		// The transferor is the one called this time: the TAS serves it on
		// the terminating side of the call.
		d, res, err := transferee.Call(ctx, tasHVDialled(tasHVTransferor))
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("call to the transferor: %v %+v", err, res)
		}
		atTransferor.take(t, d.CallID, "the transferor's INVITE")
		td := transferor.Dialog(d.CallID)
		if td == nil {
			t.Fatal("the transferor has no dialog")
		}
		if res := refer(t, td, tasHVDialled(tasHVTarget)); res.StatusCode != 202 {
			t.Fatalf("REFER answered %d %s", res.StatusCode, res.Reason)
		}
		re := transferred(t, td)
		inv := atTarget.take(t, "", "the target's INVITE")
		if pai := inv.Get(sip.HdrPAssertedIdentity); !strings.Contains(pai, tasHVTransferor) {
			t.Fatalf("P-Asserted-Identity at the target %q, want the transferor's", pai)
		}
		noAccountHeader(t, inv, "the target's phone")
		go pcmaTone(transfereeRTP, sdpTarget(t, re.Body), 900, 100)
		tasHVHears(t, targetRTP, "the transferee's voice at the target")
		asTransferor(t, inv.CallID(), "term")
		td2 := target.Dialog(inv.CallID())
		if td2 == nil {
			t.Fatal("the target has no dialog")
		}
		if res, err := target.Hangup(ctx, td2); err != nil || res.StatusCode != 200 {
			t.Fatalf("the target's BYE: %v %+v", err, res)
		}
		fromTransferee.byes.take(t, d.CallID, "BYE to the transferee after the target hung up")
	})

	t.Run("attended", func(t *testing.T) {
		d := call(t)
		consult, res, err := transferor.Call(ctx, tasHVDialled(tasHVTarget))
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("consultation call: %v %+v", err, res)
		}
		atTarget.take(t, consult.CallID, "the target's INVITE for the consultation call")
		replaces := url.QueryEscape(consult.CallID + ";to-tag=" + consult.RemoteTag + ";from-tag=" + consult.LocalTag)
		if res := refer(t, d, tasHVDialled(tasHVTarget)+"?Replaces="+replaces); res.StatusCode != 202 {
			t.Fatalf("REFER with Replaces answered %d %s", res.StatusCode, res.Reason)
		}
		re := transferred(t, d)
		fromTarget.reinvites.take(t, consult.CallID, "re-INVITE taking the consultation call over")
		fromTransferor.byes.take(t, consult.CallID, "BYE releasing the transferor's consultation call")
		go pcmaTone(transfereeRTP, sdpTarget(t, re.Body), 900, 100)
		tasHVHears(t, targetRTP, "the transferee's voice at the target")
		firstID, consultID = d.CallID, consult.CallID
		atTarget.none(t, 0, "the target was called again")
	})

	t.Run("off the network", func(t *testing.T) {
		before := carrier.inviteCount()
		d := call(t)
		if res := refer(t, d, "sip:02079460000@"+voiceDomain); res.StatusCode != 202 {
			t.Fatalf("REFER answered %d %s", res.StatusCode, res.Reason)
		}
		transferred(t, d)
		if carrier.inviteCount() != before+1 {
			t.Fatalf("the carrier got %d calls, want the transfer's", carrier.inviteCount()-before)
		}
		inv := carrier.lastInvite()
		if !strings.HasPrefix(inv.RequestURI, "sip:442079460000@") {
			t.Fatalf("the carrier got %s", inv.RequestURI)
		}
		if f := inv.Get(sip.HdrFrom); !strings.Contains(f, tasHVTransferor) {
			t.Fatalf("caller ID to the carrier %q, want the transferor's number", f)
		}
		noAccountHeader(t, inv, "the carrier")
		asTransferor(t, inv.CallID(), "orig")
		// Rated as the transferor's call: an account's own off-net call.
		eventuallyApp(t, "the rating program asked for the transferor's call", func() bool {
			b, _ := os.ReadFile(ratingLog)
			return strings.Contains(string(b), "authorize "+tasHVTransferor+" 442079460000 ")
		})
	})

	// Last, as it changes the rig's IMS core.
	t.Run("the other party's REFER", func(t *testing.T) {
		coreWithOtherNode(a)
		_, atPeer := dialogPeer(t, otherCoreNode, "core2")
		sender := trustSender(t)
		d := call(t)
		// The transferee's REFER as it reaches the TAS's entry for the
		// transferor's side of the call: the TAS serves the transferor
		// there, and the REFER is not theirs.
		m := proxy.NewRequest(sip.MethodRefer, "sip:transferor@192.0.2.7:5060", "<"+tasHVDialled(tasHVTransferee)+">;tag="+d.RemoteTag,
			"<"+tasHVDialled(tasHVTransferor)+">;tag="+d.LocalTag, d.CallID, 90)
		m.Add(sip.HdrRoute, "<sip:"+tasAddr.String()+";lr;tas=o>")
		m.Add(sip.HdrRoute, "<sip:"+otherCoreNode+";lr>")
		m.Add(sip.HdrReferTo, "<"+tasHVDialled(tasHVTarget)+">")
		m.Add(sip.HdrContact, "<sip:transferee@"+sender.Local().String()+">")
		res, err := sender.Do(ctx, m, tasAddr, nil)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("the other party's REFER: %v %+v, want it relayed (200 from the next hop)", err, res)
		}
		if nextRequest(atPeer, sip.MethodRefer, 2*time.Second) == nil {
			t.Fatal("the other party's REFER was not relayed")
		}
		atTarget.none(t, 1500*time.Millisecond, "the target was called for the other party's REFER")
		if res, err := transferor.Hangup(ctx, d); err != nil || res.StatusCode != 200 {
			t.Fatalf("the call goes on after the relayed REFER, and ends by its BYE: %v %+v", err, res)
		}
	})
}
