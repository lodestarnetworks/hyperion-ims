package app

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// Each contact completes the simulator's normal AKA registration, then
// hands its UDP socket to the test. Final replies are driven by observed
// SIP messages so parallel and serial routing require no fixed sleeps.
type forkDevice struct {
	u                        *ua.UA
	tag                      string
	rtp                      *net.UDPConn
	inv                      atomic.Pointer[sip.Message]
	cancelled, acked, hungUp atomic.Bool
}

func (d *forkDevice) handle(m *sip.Message) {
	switch m.Method {
	case sip.MethodInvite:
		if d.inv.CompareAndSwap(nil, m) {
			d.reply(180)
		}
	case sip.MethodCancel:
		d.u.T.Respond(m, 200, "OK", d.tag)
		if d.inv.Load() != nil && d.cancelled.CompareAndSwap(false, true) {
			d.reply(487)
		}
	case sip.MethodAck:
		d.acked.Store(true)
	case sip.MethodBye:
		d.hungUp.Store(true)
		d.u.T.Respond(m, 200, "OK", d.tag)
	default:
		d.u.T.Respond(m, 200, "OK", "")
	}
}

// Verify the P-CSCF put one key on both the handset-facing and
// network-facing routes, independent of the original Call-ID.
func (d *forkDevice) legID(t *testing.T) string {
	t.Helper()
	var id string
	sides := make(map[bool]bool)
	for _, field := range d.inv.Load().Values(sip.HdrRecordRoute) {
		a, err := sip.ParseAddr(field)
		if err != nil {
			t.Fatal(err)
		}
		if token, ok := a.URI.Param("pleg"); ok {
			if token == "" || id != "" && id != token || !a.URI.HasParam("term") {
				t.Fatalf("inconsistent P-CSCF leg: %s", field)
			}
			id = token
			sides[a.URI.HasParam("ue")] = true
		}
	}
	if len(sides) != 2 {
		t.Fatalf("missing branch key on one or both P-CSCF routes: %v", d.inv.Load().Values(sip.HdrRecordRoute))
	}
	return id
}

func (d *forkDevice) reply(code int) {
	inv := d.inv.Load()
	res := sip.NewResponse(inv, code, "", d.tag)
	for _, route := range inv.GetAll(sip.HdrRecordRoute) {
		res.Add(sip.HdrRecordRoute, route)
	}
	res.Add(sip.HdrContact, "<"+d.u.Contact+">")
	if code == 200 {
		res.SetBody("application/sdp", d.u.SDP(d.rtp.LocalAddr().(*net.UDPAddr).Port))
	}
	_ = d.u.T.Send(res, inv.Recv.Src)
}

const forkTarget = "tel:+447700900102"
const forkNoAnswer = 1500 * time.Millisecond

type forkResult struct {
	dialog *ua.Dialog
	res    *sip.Message
	err    error
}

type forkCall struct {
	ctx     context.Context
	a       *App
	caller  *ua.UA
	rtp     *net.UDPConn
	devices []*forkDevice
	ringing chan *sip.Message
	result  chan forkResult
}

func startForkCall(t *testing.T, qs []string, extra ...sip.Header) *forkCall {
	t.Helper()
	return startForkCallWith(t, qs, nil, extra...)
}

func startForkCallWith(t *testing.T, qs []string, vm *fakeCarrier, extra ...sip.Header) *forkCall {
	t.Helper()
	h := &fakeHSS{}
	h.start(t)
	a, newUE := startIMS(t, h, func(cfg *config.Config) {
		if vm != nil {
			cfg.Routing.Voicemail = config.Voicemail{
				Enabled: true, URI: "sip:vm@" + vm.tr.Local().String(),
				On: []string{"no-answer"}, NoAnswer: config.D(forkNoAnswer),
			}
		}
		cfg.PCSCF.Media = "builtin"
		cfg.Media.Builtin.Address = "127.0.0.1"
		cfg.Media.Builtin.PortMin, cfg.Media.Builtin.PortMax = 33000, 33999
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	c := &forkCall{ctx: ctx, a: a, caller: newUE("001010000000001"), ringing: make(chan *sip.Message, 1), result: make(chan forkResult, 1)}
	c.rtp = rtpSocket(t)
	c.caller.MediaPort = c.rtp.LocalAddr().(*net.UDPAddr).Port
	if err := c.caller.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	for i, q := range qs {
		u := newUE("001010000000002")
		u.Cfg.ContactParams = ";reg-id=" + strconv.Itoa(i+1)
		if q != "" {
			u.Cfg.ContactParams += ";q=" + q
		}
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register contact %d: %v", i, err)
		}
		d := &forkDevice{u: u, tag: sip.NewTag(), rtp: rtpSocket(t)}
		u.T.SetHandler(d.handle)
		u.Detach()
		c.devices = append(c.devices, d)
	}
	if found, _, ok := a.S.Reg.Contacts(forkTarget); !ok || len(found) != len(qs) {
		t.Fatalf("registered %d contacts, wanted %d", len(found), len(qs))
	}
	c.caller.OnProvisional = func(m *sip.Message) {
		if m.StatusCode == 180 {
			select {
			case c.ringing <- m:
			default:
			}
		}
	}
	go func() {
		d, res, err := c.caller.CallWith(ctx, forkTarget, extra...)
		c.result <- forkResult{d, res, err}
	}()
	return c
}

func (c *forkCall) expect(t *testing.T, code int) forkResult {
	t.Helper()
	select {
	case r := <-c.result:
		if r.res == nil || r.res.StatusCode != code || (code == 200) != (r.dialog != nil && r.err == nil) {
			t.Fatalf("want %d, got %v %+v", code, r.err, r.res)
		}
		return r
	case <-c.ctx.Done():
		t.Fatalf("no final response, wanted %d", code)
		return forkResult{}
	}
}

func (c *forkCall) finished(t *testing.T, untouched ...int) {
	t.Helper()
	eventuallyApp(t, "all forked call legs released", func() bool { return c.a.Calls.LiveCount() == 0 && len(c.a.relay.Load().Sessions()) == 0 })
	for _, i := range untouched {
		if c.devices[i].inv.Load() != nil {
			t.Errorf("unexpected INVITE at contact %d", i)
		}
	}
}

func (c *forkCall) hangup(t *testing.T, winner *forkDevice) {
	t.Helper()
	r := c.expect(t, 200)
	d := r.dialog
	if d.RemoteTag != winner.tag {
		t.Fatal("wrong contact answered")
	}
	eventuallyApp(t, "ACK to winning contact", winner.acked.Load)
	// A late 487 for the cancelled fork must clean up only that attempt.
	// The four answered legs and both winner anchorings must be intact.
	eventuallyApp(t, "winning dialog, four answered legs and two relay sessions", func() bool {
		live, answered := c.a.Calls.Count()
		return live == 4 && answered == 4 && len(c.a.relay.Load().Sessions()) == 2
	})
	var seq uint16
	rtpBetween(t, c.rtp, winner.rtp, sdpTarget(t, r.res.SDP()), sdpTarget(t, winner.inv.Load().SDP()), 8, &seq)
	if bye, err := c.caller.Hangup(c.ctx, d); err != nil || bye.StatusCode != 200 || !winner.hungUp.Load() {
		t.Fatalf("BYE did not complete through the winning contact: %v %+v", err, bye)
	}
}

func TestIMSForkPriority(t *testing.T) {
	breadth := func(n string) sip.Header { return sip.Header{Name: "Max-Breadth", Value: n} }
	t.Run("parallel winners", func(t *testing.T) {
		c := startForkCall(t, []string{"0.1", "0.5", "0.500"}, breadth("5"))
		low, left, right := c.devices[0], c.devices[1], c.devices[2]
		eventuallyApp(t, "both equal-priority devices before either answers", func() bool {
			return left.inv.Load() != nil && right.inv.Load() != nil
		})
		l, r := left.inv.Load().Get("Max-Breadth"), right.inv.Load().Get("Max-Breadth")
		if !(l == "2" && r == "3" || l == "3" && r == "2") {
			t.Fatalf("breadth 5 divided into %q and %q", l, r)
		}
		if left.legID(t) == right.legID(t) {
			t.Fatal("parallel contacts shared a call leg")
		}
		if sdpTarget(t, left.inv.Load().SDP()) == sdpTarget(t, right.inv.Load().SDP()) {
			t.Fatal("parallel contacts shared an RTP destination")
		}
		right.reply(200)
		eventuallyApp(t, "losing contact CANCEL and 487 ACK", func() bool { return left.cancelled.Load() && left.acked.Load() })
		if low.inv.Load() != nil || right.cancelled.Load() {
			t.Fatal("unexpected lower tier or winner cancellation")
		}
		c.hangup(t, right)
		c.finished(t, 0)
	})
	t.Run("serial fallback", func(t *testing.T) {
		c := startForkCall(t, []string{"0", "0.9", ""}, breadth("1"))
		seen := make(map[string]bool)
		for i, status := range []int{480, 486, 200} {
			n := 2 - i
			d := c.devices[n]
			eventuallyApp(t, "priority tier "+strconv.Itoa(i), func() bool { return d.inv.Load() != nil })
			id := d.legID(t)
			if seen[id] {
				t.Fatal("serial fallback reused a previous branch key")
			}
			seen[id] = true
			if d.inv.Load().Get("Max-Breadth") != "1" {
				t.Fatal("serial call consumed breadth")
			}
			for _, next := range c.devices[:n] {
				if next.inv.Load() != nil {
					t.Fatal("lower-priority device rang before previous failure")
				}
			}
			d.reply(status)
		}
		c.hangup(t, c.devices[0])
		c.finished(t)
	})
	t.Run("no fork", func(t *testing.T) {
		c := startForkCall(t, []string{"0.3", "0.9"}, sip.Header{Name: sip.HdrRequestDisposition, Value: "no-fork"})
		high := c.devices[1]
		eventuallyApp(t, "highest-priority device", func() bool { return high.inv.Load() != nil })
		high.reply(486)
		c.expect(t, 486)
		c.finished(t, 0)
	})
	t.Run("insufficient breadth", func(t *testing.T) {
		c := startForkCall(t, []string{"1", "1.000"}, breadth("1"))
		c.expect(t, 440)
		c.finished(t, 0, 1)
	})
	t.Run("decline", func(t *testing.T) {
		c := startForkCall(t, []string{"0.3", "1", "1.0"})
		high, peer := c.devices[1], c.devices[2]
		eventuallyApp(t, "equal priority contacts", func() bool { return high.inv.Load() != nil && peer.inv.Load() != nil })
		high.reply(603)
		c.expect(t, 603)
		eventuallyApp(t, "CANCEL after global decline", peer.cancelled.Load)
		c.finished(t, 0)
	})
	t.Run("forbidden", func(t *testing.T) {
		c := startForkCall(t, []string{"0.3", "1"})
		high := c.devices[1]
		eventuallyApp(t, "highest-priority device", func() bool { return high.inv.Load() != nil })
		high.reply(403)
		c.expect(t, 403)
		c.finished(t, 0)
	})
	t.Run("voicemail deadline", func(t *testing.T) {
		vm := newCarrier(t)
		c := startForkCallWith(t, []string{"0.1", "0.5", "1"}, vm)
		middle, high := c.devices[1], c.devices[2]
		eventuallyApp(t, "first priority group", func() bool { return high.inv.Load() != nil })
		// Deliberately spend half of the no-answer interval on the first
		// device. The next device must inherit only the time left.
		start := time.Now()
		<-time.After(forkNoAnswer / 2)
		high.reply(486)
		eventuallyApp(t, "second priority group", func() bool { return middle.inv.Load() != nil })
		result := c.expect(t, 200)
		elapsed := time.Since(start)
		if elapsed < forkNoAnswer-350*time.Millisecond || elapsed > forkNoAnswer+500*time.Millisecond {
			t.Fatalf("diverted after %v, wanted one %v deadline", elapsed, forkNoAnswer)
		}
		eventuallyApp(t, "ringing device cancelled for voicemail", func() bool { return middle.cancelled.Load() && middle.acked.Load() })
		inv := vm.lastInvite()
		if vm.inviteCount() != 1 || inv == nil || inv.CallID() != result.dialog.CallID ||
			!strings.Contains(inv.Get(sip.HdrDiversion), bobPhone) || !strings.Contains(inv.Get(sip.HdrHistoryInfo), bobPhone) {
			t.Fatalf("wrong voicemail destination or number of diversions: %d requests, last %+v", vm.inviteCount(), inv)
		}
		if bye, err := c.caller.Hangup(c.ctx, result.dialog); err != nil || bye.StatusCode != 200 {
			t.Fatalf("voicemail BYE: %v %+v", err, bye)
		}
		select {
		case m := <-vm.byes:
			if m.CallID() != inv.CallID() {
				t.Fatal("wrong voicemail dialog ended")
			}
		case <-c.ctx.Done():
			t.Fatal("no BYE at voicemail")
		}
		c.finished(t, 0)
	})
	t.Run("caller CANCEL", func(t *testing.T) {
		vm := newCarrier(t)
		c := startForkCallWith(t, []string{"0.3", "1"}, vm)
		select {
		case m := <-c.ringing:
			n, _, _ := m.CSeq()
			cancel := proxy.NewRequest(sip.MethodCancel, forkTarget, m.Get(sip.HdrFrom), "<"+forkTarget+">", m.CallID(), int(n))
			cancel.Prepend(sip.HdrVia, m.First(sip.HdrVia))
			cancel.Add(sip.HdrRoute, "<sip:"+c.caller.Cfg.PCSCF.String()+";lr>")
			for _, route := range c.caller.ServiceRoute {
				cancel.Add(sip.HdrRoute, route)
			}
			if err := c.caller.T.Send(cancel, c.caller.Cfg.PCSCF); err != nil {
				t.Fatal(err)
			}
		case <-c.ctx.Done():
			t.Fatal("no ringing response to cancel")
		}
		c.expect(t, 487)
		eventuallyApp(t, "CANCEL to active contact", c.devices[1].cancelled.Load)
		c.finished(t, 0)
		if vm.inviteCount() != 0 {
			t.Fatal("cancelled call diverted to voicemail")
		}
	})
}
