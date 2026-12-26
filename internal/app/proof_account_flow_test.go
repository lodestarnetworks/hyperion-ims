package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// proofFlowAccounts is where the accounts function of the tests below
// listens, over UDP and TCP: a loopback address of its own.
const proofFlowAccounts = "127.0.0.121:28060"

// proofFlowTCPAccount is the Home Voice account whose desk phone reaches
// the accounts function over TCP in the tests below.
const proofFlowTCPAccount = "441632960774"

// proofFlowPhone is a desk phone registered over UDP to an account of the
// accounts function at at, from a socket of its own on 127.0.0.1.
func proofFlowPhone(ctx context.Context, t *testing.T, user string, at netip.AddrPort) *ua.UA {
	t.Helper()
	tr, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	u, err := ua.New(tr, ua.Config{IMSI: user, Username: user, Domain: voiceDomain, Password: deskPass, PCSCF: at})
	if err != nil {
		t.Fatal(err)
	}
	rtp := rtpSocket(t)
	u.MediaSDP, u.MediaPort = pcmaSDP, rtp.LocalAddr().(*net.UDPAddr).Port
	if err := u.Register(ctx, 600); err != nil {
		t.Fatalf("REGISTER %s: %v", user, err)
	}
	return u
}

// proofFlowMoved is the phone u once its NAT gave it a new port: a socket
// of its own from which it registers u's Contact again, and carries on
// u's calls.
func proofFlowMoved(ctx context.Context, t *testing.T, u *ua.UA, user string, at netip.AddrPort) *ua.UA {
	t.Helper()
	tr, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	moved, err := ua.New(tr, ua.Config{IMSI: user, Username: user, Domain: voiceDomain, Password: deskPass, PCSCF: at})
	if err != nil {
		t.Fatal(err)
	}
	moved.Contact, moved.MediaSDP, moved.MediaPort = u.Contact, u.MediaSDP, u.MediaPort
	if err := moved.Register(ctx, 600); err != nil {
		t.Fatalf("REGISTER %s from a new port: %v", user, err)
	}
	return moved
}

// proofStreamPhone is a desk phone of a Home Voice account that keeps one
// TCP connection to the accounts function: it registers and calls on it,
// and answers what reaches it there, keeping the NOTIFYs, BYEs and
// re-INVITEs.
type proofStreamPhone struct {
	user, contact, local   string
	conn                   net.Conn
	rtp                    int
	wmu                    sync.Mutex
	mu                     sync.Mutex
	finals                 map[string]chan *sip.Message // Call-ID and CSeq: the final responses awaited
	notes, byes, reinvites *tasHVBox
}

// proofStreamDialog is a call a proofStreamPhone made.
type proofStreamDialog struct {
	callID, local, remote, localTag, remoteTag, target string
	routes                                             []string
	cseq                                               int
}

// proofStreamRead reads one message from a stream, skipping keepalive
// line ends before it; one that does not parse comes back nil, with no
// error.
func proofStreamRead(rd *bufio.Reader) (*sip.Message, error) {
	var head strings.Builder
	n := 0
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if head.Len() == 0 && strings.TrimSpace(line) == "" {
			continue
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
	if _, err := io.ReadFull(rd, body); err != nil {
		return nil, err
	}
	m, err := sip.Parse(append([]byte(head.String()), body...))
	if err != nil {
		return nil, nil
	}
	return m, nil
}

// proofStreamDial connects a desk phone of user to the accounts function
// at at over TCP and registers it.
func proofStreamDial(ctx context.Context, t *testing.T, user string, at netip.AddrPort) *proofStreamPhone {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}, Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", at.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	local := conn.LocalAddr().String()
	p := &proofStreamPhone{user: user, conn: conn, local: local, contact: "sip:" + user + "@" + local + ";transport=tcp",
		rtp: rtpSocket(t).LocalAddr().(*net.UDPAddr).Port, finals: map[string]chan *sip.Message{},
		notes: newTASHVBox(), byes: newTASHVBox(), reinvites: newTASHVBox()}
	go func() {
		rd := bufio.NewReader(conn)
		for {
			m, err := proofStreamRead(rd)
			switch {
			case err != nil:
				return
			case m == nil:
				continue
			}
			if m.IsRequest() {
				p.handle(m)
			} else {
				p.response(m)
			}
		}
	}()
	p.register(ctx, t)
	return p
}

func (p *proofStreamPhone) write(m *sip.Message) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	if err := p.conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	_, err := p.conn.Write(m.Bytes())
	return err
}

func (p *proofStreamPhone) via() string {
	return "SIP/2.0/TCP " + p.local + ";branch=" + sip.NewBranch() + ";rport"
}

func proofStreamKey(m *sip.Message) string {
	n, method, _ := m.CSeq()
	return fmt.Sprintf("%s %d %s", m.CallID(), n, method)
}

// handle answers a request of the network's: 200 to each, with SDP to a
// re-INVITE; the phone takes no new calls.
func (p *proofStreamPhone) handle(m *sip.Message) {
	var resp *sip.Message
	switch {
	case m.Method == sip.MethodAck:
		return
	case m.Method == sip.MethodInvite && m.ToTag() == "":
		resp = sip.NewResponse(m, 486, "Busy Here", sip.NewTag())
	case m.Method == sip.MethodInvite:
		p.reinvites.put(m)
		resp = sip.NewResponse(m, 200, "OK", "")
		resp.Add(sip.HdrContact, "<"+p.contact+">")
		if len(m.Body) > 0 {
			resp.SetBody("application/sdp", pcmaSDP(p.rtp))
		}
	default:
		switch m.Method {
		case sip.MethodNotify:
			p.notes.put(m)
		case sip.MethodBye:
			p.byes.put(m)
		}
		resp = sip.NewResponse(m, 200, "OK", "")
	}
	_ = p.write(resp)
}

func (p *proofStreamPhone) response(m *sip.Message) {
	if m.StatusCode < 200 {
		return
	}
	p.mu.Lock()
	ch := p.finals[proofStreamKey(m)]
	p.mu.Unlock()
	if ch != nil {
		select {
		case ch <- m:
		default:
		}
	}
}

// do sends a request and returns its final response.
func (p *proofStreamPhone) do(ctx context.Context, m *sip.Message) (*sip.Message, error) {
	key := proofStreamKey(m)
	ch := make(chan *sip.Message, 4)
	p.mu.Lock()
	p.finals[key] = ch
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.finals, key)
		p.mu.Unlock()
	}()
	if err := p.write(m); err != nil {
		return nil, err
	}
	select {
	case r := <-ch:
		return r, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(10 * time.Second):
		return nil, errors.New("no final response")
	}
}

// credentials answers a digest challenge for request m.
func (p *proofStreamPhone) credentials(t *testing.T, challenge, m *sip.Message) (string, string) {
	t.Helper()
	hdr, cred := sip.HdrWWWAuthenticate, sip.HdrAuthorization
	if challenge.StatusCode == 407 {
		hdr, cred = sip.HdrProxyAuthenticate, sip.HdrProxyAuthorization
	}
	ch, err := sip.ParseAuth(challenge.Get(hdr))
	if err != nil {
		t.Fatalf("challenge %q: %v", challenge.Get(hdr), err)
	}
	alg, nonce, realm := ch.Get("algorithm"), ch.Get("nonce"), ch.Get("realm")
	h := sip.DigestHash(alg)
	cnonce, nc, qop := sip.NewTag(), "00000001", ""
	if strings.Contains(ch.Get("qop"), "auth") {
		qop = "auth"
	}
	a := sip.Auth{Scheme: "Digest"}
	a.Set("username", p.user, true)
	a.Set("realm", realm, true)
	a.Set("nonce", nonce, true)
	a.Set("uri", m.RequestURI, true)
	a.Set("response", sip.DigestResponse(h, sip.DigestHA1(h, p.user, realm, deskPass), m.Method, m.RequestURI, nonce, nc, cnonce, qop, nil), true)
	a.Set("algorithm", alg, false)
	if qop != "" {
		a.Set("qop", qop, false)
		a.Set("nc", nc, false)
		a.Set("cnonce", cnonce, true)
	}
	return cred, a.String()
}

func (p *proofStreamPhone) register(ctx context.Context, t *testing.T) {
	t.Helper()
	callID, tag, aor := sip.NewCallID(""), sip.NewTag(), "<sip:"+p.user+"@"+voiceDomain+">"
	build := func(cseq int) *sip.Message {
		m := &sip.Message{Method: sip.MethodRegister, RequestURI: "sip:" + voiceDomain}
		m.Add(sip.HdrVia, p.via())
		m.Add(sip.HdrMaxForwards, "70")
		m.Add(sip.HdrFrom, aor+";tag="+tag)
		m.Add(sip.HdrTo, aor)
		m.Add(sip.HdrCallID, callID)
		m.Add(sip.HdrCSeq, strconv.Itoa(cseq)+" REGISTER")
		m.Add(sip.HdrContact, "<"+p.contact+">")
		m.Add(sip.HdrExpires, "600")
		return m
	}
	res, err := p.do(ctx, build(1))
	if err != nil || res.StatusCode != 401 && res.StatusCode != 407 {
		t.Fatalf("REGISTER over TCP: %v %s, want a challenge", err, statusOf(res))
	}
	m := build(2)
	m.Add(p.credentials(t, res, m))
	if res, err = p.do(ctx, m); err != nil || res.StatusCode != 200 {
		t.Fatalf("REGISTER over TCP: %v %s", err, statusOf(res))
	}
}

// request is a request of the phone's in a call.
func (p *proofStreamPhone) request(d *proofStreamDialog, method string, cseq int) *sip.Message {
	m := &sip.Message{Method: method, RequestURI: d.target}
	m.Add(sip.HdrVia, p.via())
	m.Add(sip.HdrMaxForwards, "70")
	for _, r := range d.routes {
		m.Add(sip.HdrRoute, r)
	}
	m.Add(sip.HdrFrom, d.local)
	m.Add(sip.HdrTo, d.remote)
	m.Add(sip.HdrCallID, d.callID)
	m.Add(sip.HdrCSeq, strconv.Itoa(cseq)+" "+method)
	return m
}

// call places a call to target, answered, and acknowledges its answer.
func (p *proofStreamPhone) call(ctx context.Context, t *testing.T, target string) *proofStreamDialog {
	t.Helper()
	callID, tag := sip.NewCallID(""), sip.NewTag()
	from := "<sip:" + p.user + "@" + voiceDomain + ">;tag=" + tag
	build := func(cseq int) *sip.Message {
		m := &sip.Message{Method: sip.MethodInvite, RequestURI: target}
		m.Add(sip.HdrVia, p.via())
		m.Add(sip.HdrMaxForwards, "70")
		m.Add(sip.HdrFrom, from)
		m.Add(sip.HdrTo, "<"+target+">")
		m.Add(sip.HdrCallID, callID)
		m.Add(sip.HdrCSeq, strconv.Itoa(cseq)+" INVITE")
		m.Add(sip.HdrContact, "<"+p.contact+">")
		m.SetBody("application/sdp", pcmaSDP(p.rtp))
		return m
	}
	inv := build(1)
	res, err := p.do(ctx, inv)
	if err == nil && (res.StatusCode == 401 || res.StatusCode == 407) {
		ack := &sip.Message{Method: sip.MethodAck, RequestURI: inv.RequestURI}
		ack.Add(sip.HdrVia, inv.First(sip.HdrVia))
		ack.Add(sip.HdrMaxForwards, "70")
		ack.Add(sip.HdrFrom, from)
		ack.Add(sip.HdrTo, res.Get(sip.HdrTo))
		ack.Add(sip.HdrCallID, callID)
		ack.Add(sip.HdrCSeq, "1 ACK")
		_ = p.write(ack)
		inv = build(2)
		inv.Add(p.credentials(t, res, inv))
		res, err = p.do(ctx, inv)
	}
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("call over TCP to %s: %v %s", target, err, statusOf(res))
	}
	n, _, _ := inv.CSeq()
	d := &proofStreamDialog{callID: callID, local: from, remote: res.Get(sip.HdrTo), localTag: tag, remoteTag: res.ToTag(), cseq: int(n)}
	if c, err := sip.ParseAddr(res.First(sip.HdrContact)); err == nil {
		d.target = c.URI.String()
	}
	rr := res.Values(sip.HdrRecordRoute)
	for i := len(rr) - 1; i >= 0; i-- {
		d.routes = append(d.routes, rr[i])
	}
	if err := p.write(p.request(d, sip.MethodAck, d.cseq)); err != nil {
		t.Fatal(err)
	}
	return d
}

// send sends a request in call d and returns its final response.
func (p *proofStreamPhone) send(ctx context.Context, t *testing.T, d *proofStreamDialog, method string, extra ...sip.Header) *sip.Message {
	t.Helper()
	d.cseq++
	m := p.request(d, method, d.cseq)
	m.Add(sip.HdrContact, "<"+p.contact+">")
	m.Headers = append(m.Headers, extra...)
	res, err := p.do(ctx, m)
	if err != nil {
		t.Fatalf("%s over TCP: %v", method, err)
	}
	return res
}

// TestProofAccountOwnFlow (R11-PROOF-OWN-FLOW): the accounts function
// vouches that a Home Voice account's phone sent a REFER only when it
// came on the phone's own flow, not merely from its address. Another
// phone at the same address (behind the same NAT) that called the
// account sends a REFER along the account's leg of the call with the
// tags swapped: the TAS refuses it (403, counted as account_unproven,
// with tas.transfer_proof: accounts too), calls nobody and releases
// nobody, and the call goes on. The account's own transfers still work:
// blind and attended over TCP, and blind over UDP after the phone
// registered again from a new port (TestTASHomeVoiceTransfer has them
// over UDP on the phone's first port).
func TestProofAccountOwnFlow(t *testing.T) {
	if l, err := net.ListenPacket("udp", proofFlowAccounts); err != nil {
		t.Skipf("cannot bind %s: %v", proofFlowAccounts, err)
	} else {
		l.Close()
	}
	if l, err := net.Listen("tcp", proofFlowAccounts); err != nil {
		t.Skipf("cannot bind %s: %v", proofFlowAccounts, err)
	} else {
		l.Close()
	}
	at := netip.MustParseAddrPort(proofFlowAccounts)
	a, _ := startTAS(t, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "proof-acc", Proto: "udp", Address: proofFlowAccounts},
			config.Listener{Name: "proof-acc-tcp", Proto: "tcp", Address: proofFlowAccounts})
		cfg.Accounts = config.Accounts{Enabled: true, Listeners: []string{"proof-acc", "proof-acc-tcp"}, Domain: voiceDomain, Realm: tasHVRealm}
	})
	if a.A == nil {
		t.Fatal("SIP accounts did not start")
	}
	for _, n := range []string{tasHVTransferor, tasHVTransferee, tasHVTarget, proofFlowTCPAccount} {
		if err := a.A.Users.Put(accounts.User{Username: n, HA1: accounts.HA1(n, tasHVRealm, deskPass), Enabled: true, PSTN: true}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	account := proofFlowPhone(ctx, t, tasHVTransferor, at)
	other := proofFlowPhone(ctx, t, tasHVTransferee, at)
	target := proofFlowPhone(ctx, t, tasHVTarget, at)
	desk := proofStreamDial(ctx, t, proofFlowTCPAccount, at)
	atAccount, atOther, atTarget := tasHVAnswer(account), tasHVAnswer(other), tasHVAnswer(target)
	fromAccount, fromOther, fromTarget := tasHVWatch(account), tasHVWatch(other), tasHVWatch(target)

	// forged has the other phone call the account and send, from its own
	// socket, the REFER the account's phone would send in the call: along
	// the account's leg (the caller's route set reversed, the accounts
	// function's entry for the called side first), From the account with
	// its tag, To the caller.
	forged := func(t *testing.T) {
		t.Helper()
		refused := tasProofRefused(a)
		d, res, err := other.Call(ctx, tasHVDialled(tasHVTransferor))
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("the other phone's call to the account: %v %+v", err, res)
		}
		atAccount.take(t, d.CallID, "the account's INVITE")
		routes := slices.Clone(d.RouteSet)
		slices.Reverse(routes)
		swapped := &ua.Dialog{CallID: d.CallID, Local: d.Remote, Remote: d.Local, LocalTag: d.RemoteTag, RemoteTag: d.LocalTag,
			Target: other.Contact, RouteSet: routes, CSeq: 50, Ended: make(chan struct{})}
		res, err = other.Send(ctx, swapped, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<" + tasHVDialled(tasHVTarget) + ">"})
		if err != nil || res.StatusCode != 403 {
			t.Fatalf("another phone's REFER along the account's leg: %v %s, want 403", err, statusOf(res))
		}
		if n := tasProofRefused(a) - refused; n != 1 {
			t.Errorf("%v refusals counted, want 1", n)
		}
		atTarget.none(t, 1500*time.Millisecond, "the target was called for another phone's REFER")
		fromAccount.notes.none(t, 0, "the account's phone was told of a transfer it did not ask for")
		fromAccount.byes.none(t, 0, "the account's phone was released")
		fromOther.reinvites.none(t, 0, "the caller was moved")
		if res, err := other.Hangup(ctx, d); err != nil || res.StatusCode != 200 {
			t.Fatalf("the call goes on, and ends by the caller's BYE: %v %s", err, statusOf(res))
		}
		fromAccount.byes.take(t, d.CallID, "the caller's BYE at the account's phone")
	}

	t.Run("another phone at the account's address", forged)

	t.Run("another phone at the account's address, transfer_proof accounts", func(t *testing.T) {
		live := a.Env.Cfg()
		opt := live.Clone()
		opt.TAS.TransferProof = config.TransferProofAccounts
		a.Env.SetConfig(opt)
		defer a.Env.SetConfig(live)
		forged(t)
	})

	t.Run("blind, over TCP", func(t *testing.T) {
		d := desk.call(ctx, t, tasHVDialled(tasHVTransferee))
		atOther.take(t, d.callID, "the transferee's INVITE")
		if res := desk.send(ctx, t, d, sip.MethodRefer, sip.Header{Name: sip.HdrReferTo, Value: "<" + tasHVDialled(tasHVTarget) + ">"}); res.StatusCode != 202 {
			t.Fatalf("REFER over TCP answered %s", statusOf(res))
		}
		if got := tasHVResult(t, desk.notes, d.callID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome at the transferor: %q", got)
		}
		fromOther.reinvites.take(t, d.callID, "re-INVITE moving the transferee")
		desk.byes.take(t, d.callID, "BYE releasing the transferor")
		inv := atTarget.take(t, "", "the target's INVITE")
		if pai := inv.Get(sip.HdrPAssertedIdentity); !strings.Contains(pai, proofFlowTCPAccount) {
			t.Fatalf("P-Asserted-Identity at the target %q, want the transferor's", pai)
		}
		td := target.Dialog(inv.CallID())
		if td == nil {
			t.Fatal("the target has no dialog")
		}
		if res, err := target.Hangup(ctx, td); err != nil || res.StatusCode != 200 {
			t.Fatalf("the target's BYE: %v %s", err, statusOf(res))
		}
		fromOther.byes.take(t, d.callID, "BYE to the transferee after the target hung up")
	})

	t.Run("attended, over TCP", func(t *testing.T) {
		d := desk.call(ctx, t, tasHVDialled(tasHVTransferee))
		atOther.take(t, d.callID, "the transferee's INVITE")
		consult := desk.call(ctx, t, tasHVDialled(tasHVTarget))
		atTarget.take(t, consult.callID, "the target's INVITE for the consultation call")
		replaces := url.QueryEscape(consult.callID + ";to-tag=" + consult.remoteTag + ";from-tag=" + consult.localTag)
		res := desk.send(ctx, t, d, sip.MethodRefer, sip.Header{Name: sip.HdrReferTo, Value: "<" + tasHVDialled(tasHVTarget) + "?Replaces=" + replaces + ">"})
		if res.StatusCode != 202 {
			t.Fatalf("REFER with Replaces over TCP answered %s", statusOf(res))
		}
		if got := tasHVResult(t, desk.notes, d.callID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome at the transferor: %q", got)
		}
		fromOther.reinvites.take(t, d.callID, "re-INVITE moving the transferee")
		fromTarget.reinvites.take(t, consult.callID, "re-INVITE taking the consultation call over")
		desk.byes.take(t, d.callID, "BYE releasing the transferor")
		desk.byes.take(t, consult.callID, "BYE releasing the transferor's consultation call")
		atTarget.none(t, 0, "the target was called again")
	})

	// Last: the account's phone registers from a new port.
	t.Run("blind, after the phone registered from a new port", func(t *testing.T) {
		d, res, err := account.Call(ctx, tasHVDialled(tasHVTransferee))
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("the account's call: %v %+v", err, res)
		}
		atOther.take(t, d.CallID, "the transferee's INVITE")
		moved := proofFlowMoved(ctx, t, account, tasHVTransferor, at)
		fromMoved := tasHVWatch(moved)
		res, err = moved.Send(ctx, d, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<" + tasHVDialled(tasHVTarget) + ">"})
		if err != nil || res.StatusCode != 202 {
			t.Fatalf("REFER from the new port: %v %s, want 202", err, statusOf(res))
		}
		if got := tasHVResult(t, fromMoved.notes, d.CallID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome at the transferor: %q", got)
		}
		fromOther.reinvites.take(t, d.CallID, "re-INVITE moving the transferee")
		fromMoved.byes.take(t, d.CallID, "BYE releasing the transferor")
		inv := atTarget.take(t, "", "the target's INVITE")
		if pai := inv.Get(sip.HdrPAssertedIdentity); !strings.Contains(pai, tasHVTransferor) {
			t.Fatalf("P-Asserted-Identity at the target %q, want the transferor's", pai)
		}
	})
}
