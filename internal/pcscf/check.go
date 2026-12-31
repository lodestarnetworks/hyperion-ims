package pcscf

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// Reach is how a registered handset answered a reachability check.
type Reach struct {
	OK     bool    `json:"ok"`
	Status int     `json:"status,omitempty"`
	Reason string  `json:"reason,omitempty"`
	Millis float64 `json:"ms,omitempty"`
	// To and Proto are where the request went; Protected whether it went
	// through the handset's security associations.
	To        string `json:"to"`
	Proto     string `json:"proto"`
	Protected bool   `json:"protected"`
	Error     string `json:"error,omitempty"`
	// Text says the result in a sentence.
	Text string `json:"text"`
}

// ErrNoUE is returned for a contact no handset registered.
var ErrNoUE = errors.New("no handset is registered here with that contact")

// Check sends a registered handset an OPTIONS request the way a call would
// reach it: from the protected client port through its security
// associations, or to the address it registered from. Any answer shows
// that requests get to the handset and its answers get back; the handset
// neither rings nor shows anything.
func (p *PCSCF) Check(contact string, timeout time.Duration) (Reach, error) {
	key := contactKey(contact)
	p.ues.mu.RLock()
	u := copyUE(p.ues.byContact[key])
	p.ues.mu.RUnlock()
	if u == nil {
		return Reach{}, ErrNoUE
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	dst, sock := p.ueTarget(u)
	res := Reach{To: dst.Addr.String(), Proto: dst.Proto, Protected: u.SA != nil}
	path := res.Proto + " to " + res.To
	if res.Protected {
		path += ", through its security association"
	}
	done := func() (Reach, error) {
		kind := "ue.reachable"
		if !res.OK {
			kind = "ue.unreachable"
		}
		p.Emit(kind, "pcscf", u.Default(), res.Text, nil)
		return res, nil
	}
	if sock == nil {
		res.Error = "no listener for the handset's transport"
		res.Text = "This P-CSCF has no " + res.Proto + " listener to reach the handset from."
		return done()
	}
	from := "<" + sock.URI("", false) + ">;tag=" + sip.NewTag()
	req := proxy.NewRequest(sip.MethodOptions, u.Contact, from, "<"+u.Default()+">", sip.NewCallID(sock.Host()), 1)
	req.Headers = append(req.Headers, sip.Header{Name: sip.HdrAccept, Value: "application/sdp"})
	start := time.Now()
	resp, err := p.Node.SendRequestVia(req, sock, dst, timeout)
	took := time.Since(start)
	switch {
	case err == nil:
		res.OK, res.Status, res.Reason = true, resp.StatusCode, resp.Reason
		res.Millis = math.Round(float64(took.Microseconds())/100) / 10
		res.Text = fmt.Sprintf("The handset answered %d %s in %s (%s).", resp.StatusCode, resp.Reason, took.Round(time.Millisecond), path)
	case errors.Is(err, txn.ErrTimeout):
		res.Error = "no answer"
		res.Text = fmt.Sprintf("No answer from the handset in %s (%s). Requests are not reaching it, or its answers are not getting back.", timeout, path)
	default:
		res.Error = err.Error()
		res.Text = fmt.Sprintf("The request could not be sent to the handset (%s): %v.", path, err)
	}
	return done()
}

// BearerCheck is the outcome of asking policy control for a voice bearer
// to a handset.
type BearerCheck struct {
	OK bool `json:"ok"`
	// Result is policy control's result code; Millis how long its answer
	// took.
	Result string  `json:"result,omitempty"`
	Millis float64 `json:"ms,omitempty"`
	// Released: the network ended the bearer itself while it was held.
	Released bool   `json:"released,omitempty"`
	Error    string `json:"error,omitempty"`
	// Text says the result in a sentence.
	Text string `json:"text"`
}

// ErrBearerCheckRunning is returned while a bearer check of the same
// handset is still going.
var ErrBearerCheckRunning = errors.New("a bearer check of this handset is still running")

// CheckBearer asks policy control for a voice bearer to a registered
// handset with the request a call makes (Rx AAR or N5, for a made-up
// AMR-WB stream), holds it for a moment and releases it. It shows whether
// the policy server and the gateway behind it set a dedicated bearer up.
// The handset neither rings nor shows anything, and nothing is sent over
// the bearer.
func (p *PCSCF) CheckBearer(contact string, hold time.Duration) (BearerCheck, error) {
	key := contactKey(contact)
	p.ues.mu.RLock()
	u := copyUE(p.ues.byContact[key])
	p.ues.mu.RUnlock()
	if u == nil {
		return BearerCheck{}, ErrNoUE
	}
	cfg := p.Cfg()
	if !cfg.PCSCF.Rx.Enabled || p.Rx == nil {
		return BearerCheck{Error: "policy control is off", Text: "Policy control is off for this P-CSCF (pcscf.rx.enabled): calls run without a dedicated bearer."}, nil
	}
	if hold <= 0 {
		hold = 4 * time.Second
	}
	test := "test:" + key
	released := make(chan uint32, 1)
	if _, busy := p.bearerTests.LoadOrStore(test, released); busy {
		return BearerCheck{}, ErrBearerCheckRunning
	}
	defer p.bearerTests.Delete(test)

	ue := u.Src.Addr()
	if u.SA != nil {
		ue = u.SA.UE
	}
	ue = ue.Unmap()
	_, sock := p.ueTarget(u)
	offer, err1 := sdp.Parse(bearerTestSDP(ue, 50010))
	answer, err2 := sdp.Parse(bearerTestSDP(mediaSideFor(ue, sock), 49170))
	if err1 != nil || err2 != nil {
		return BearerCheck{}, errors.New("bearer check: could not build the test stream")
	}
	res := BearerCheck{}
	done := func() (BearerCheck, error) {
		kind := "rx.check"
		if !res.OK {
			kind = "rx.check_failed"
		}
		p.Emit(kind, "pcscf", u.Default(), res.Text, nil)
		return res, nil
	}
	actions := []uint32{rx.ActionLossOfBearer, rx.ActionReleaseOfBearer}
	icid := ""
	if config.On(cfg.PCSCF.Rx.ChargingID) {
		actions = append(actions, rx.ActionChargingCorrelation)
		icid = "hyperion-bearer-check-" + sip.NewTag()
	}
	ctx, cancel := p.Ctx(context.Background())
	start := time.Now()
	sid, ans, err := p.authorise(ctx, u, &rx.AAR{UE: ue, Subscriber: u.Default(), ICID: icid, Media: rx.MediaFromSDP(offer, answer, true), Actions: actions})
	cancel()
	took := time.Since(start)
	res.Millis = math.Round(float64(took.Microseconds())/100) / 10
	switch {
	case err != nil:
		p.DiameterDone("Rx", "AAR", start, "error")
		res.Error = err.Error()
		res.Text = fmt.Sprintf("Policy control did not answer the request for a voice bearer: %v.", err)
		return done()
	case !ans.Success():
		p.DiameterDone("Rx", "AAR", start, ans.String())
		res.Result, res.Error = ans.String(), "refused"
		res.Text = fmt.Sprintf("Policy control refused the voice bearer (result %s) after %s. Check the matching PCRF, gateway and radio bearer setup results.", ans, took.Round(time.Millisecond))
		return done()
	}
	p.DiameterDone("Rx", "AAR", start, ans.String())
	res.Result = ans.String()
	p.rxMap.Store(sid, test)
	p.checkAllocation(sid)
	t := time.NewTimer(hold)
	defer t.Stop()
	select {
	case <-released:
		// The network ended the session; nothing is left to release.
		res.Released, res.Error = true, "released by the network"
		res.Text = fmt.Sprintf("Policy control accepted the voice bearer (result %s) and the network released it %s later: the gateway, the radio network or the handset did not set it up.", ans, time.Since(start).Round(100*time.Millisecond))
		return done()
	case <-t.C:
	}
	p.rxMap.Delete(sid)
	ctx, cancel = p.Ctx(context.Background())
	err = p.releasePolicy(ctx, sid)
	cancel()
	res.OK = true
	res.Text = fmt.Sprintf("Policy control accepted a voice bearer for the handset (result %s, %s) and it stayed up for %s.", ans, took.Round(time.Millisecond), hold)
	if err != nil {
		res.OK = false
		res.Error = "release failed"
		res.Text += " Releasing it again failed: " + err.Error() + "."
	} else {
		res.Text += " It has been released again."
	}
	return done()
}

// mediaSideFor is the network's end of the test stream: this P-CSCF's
// address towards the handset, or a documentation address of its family.
func mediaSideFor(ue netip.Addr, sock *transport.Listener) netip.Addr {
	if sock != nil {
		if a := sock.Cfg.Addr.Addr().Unmap(); a.IsValid() && !a.IsUnspecified() && a.Is4() == ue.Is4() {
			return a
		}
	}
	if ue.Is4() {
		return netip.MustParseAddr("192.0.2.1")
	}
	return netip.MustParseAddr("2001:db8::1")
}

// bearerTestSDP describes one AMR-WB stream at an address, as a handset
// offers it.
func bearerTestSDP(addr netip.Addr, port int) []byte {
	fam := "IP4"
	if !addr.Is4() {
		fam = "IP6"
	}
	a := addr.String()
	return []byte("v=0\r\no=- 1 1 IN " + fam + " " + a + "\r\ns=-\r\nc=IN " + fam + " " + a + "\r\nt=0 0\r\n" +
		"m=audio " + strconv.Itoa(port) + " RTP/AVP 104 110\r\nb=AS:41\r\nb=RS:0\r\nb=RR:2000\r\n" +
		"a=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 mode-change-capability=2;max-red=0\r\n" +
		"a=rtpmap:110 telephone-event/16000\r\na=fmtp:110 0-15\r\na=ptime:20\r\na=maxptime:240\r\na=sendrecv\r\n")
}
