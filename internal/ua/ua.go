// Package ua is a small SIP user agent used to simulate IMS handsets: AKA
// registration, reg event subscription, calls and messages, and load
// generation for benchmarks.
package ua

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/aka"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Transport is a shared UDP socket that several UAs can use.
type Transport struct {
	conn    *net.UDPConn
	local   netip.AddrPort
	mu      sync.Mutex
	pending map[string]chan *sip.Message // branch -> responses
	uas     map[string]*UA               // contact user -> UA
	handler atomic.Pointer[func(m *sip.Message)]
	late    atomic.Pointer[func(m *sip.Message)]
	closed  atomic.Bool
	Sent    atomic.Uint64
	Recv    atomic.Uint64
}

// Listen opens a UDP transport.
func Listen(addr string) (*Transport, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	_ = c.SetReadBuffer(8 << 20)
	_ = c.SetWriteBuffer(8 << 20)
	ap := c.LocalAddr().(*net.UDPAddr).AddrPort()
	t := &Transport{conn: c, local: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), pending: map[string]chan *sip.Message{}, uas: map[string]*UA{}}
	go t.read()
	return t, nil
}

// SetHandler handles requests for users with no UA on this transport.
func (t *Transport) SetHandler(f func(m *sip.Message)) { t.handler.Store(&f) }

// SetLate has f see the responses to requests that Do has the final response of:
// the answer of a second phone, for example.
func (t *Transport) SetLate(f func(m *sip.Message)) { t.late.Store(&f) }

func (t *Transport) lateFor(m *sip.Message) {
	if f := t.late.Load(); f != nil {
		go (*f)(m)
	}
}

// Local returns the bound address.
func (t *Transport) Local() netip.AddrPort { return t.local }

// Close closes the socket.
func (t *Transport) Close() { t.closed.Store(true); t.conn.Close() }

func (t *Transport) read() {
	buf := make([]byte, 65536)
	for {
		n, src, err := t.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if t.closed.Load() {
				return
			}
			continue
		}
		m, err := sip.Parse(buf[:n])
		if err != nil {
			continue
		}
		t.Recv.Add(1)
		m.Recv = &sip.RecvInfo{Proto: "UDP", Src: netip.AddrPortFrom(src.Addr().Unmap(), src.Port()), Local: t.local}
		if !m.IsRequest() {
			via, _ := m.TopVia()
			t.mu.Lock()
			ch := t.pending[via.Branch()+"|"+m.CSeqMethod()]
			select {
			case ch <- m:
			default:
			}
			t.mu.Unlock()
			if ch == nil {
				t.lateFor(m)
			}
			continue
		}
		user := ""
		if u, err := sip.ParseURI(m.RequestURI); err == nil {
			user = u.User
		}
		t.mu.Lock()
		a := t.uas[user]
		t.mu.Unlock()
		h := t.handler.Load()
		switch {
		case a != nil:
			go a.handle(m)
		case h != nil:
			go (*h)(m)
		default:
			t.Respond(m, 404, "Not Found", "")
		}
	}
}

// Send writes a message.
func (t *Transport) Send(m *sip.Message, dst netip.AddrPort) error {
	t.Sent.Add(1)
	_, err := t.conn.WriteToUDPAddrPort(m.Bytes(), dst)
	return err
}

// Respond answers a request back to its source.
func (t *Transport) Respond(req *sip.Message, code int, reason, toTag string, extra ...sip.Header) {
	r := sip.NewResponse(req, code, reason, toTag)
	r.Headers = append(r.Headers, extra...)
	_ = t.Send(r, req.Recv.Src)
}

// ErrTimeout is returned when no final response arrives.
var ErrTimeout = errors.New("ua: request timed out")

// Do sends a request (adding a Via) with UDP retransmissions and returns the
// final response. onProvisional sees 1xx responses.
func (t *Transport) Do(ctx context.Context, m *sip.Message, dst netip.AddrPort, onProvisional func(*sip.Message)) (*sip.Message, error) {
	return t.do(ctx, m, dst, onProvisional, nil)
}

func (t *Transport) do(ctx context.Context, m *sip.Message, dst netip.AddrPort, onProvisional func(*sip.Message), stats *RegistrationStats) (*sip.Message, error) {
	branch := sip.NewBranch()
	m.Prepend(sip.HdrVia, sip.FormatVia("UDP", sip.BracketHost(t.local.Addr().String()), int(t.local.Port()), branch, true))
	key := branch + "|" + m.Method
	ch := make(chan *sip.Message, 16)
	t.mu.Lock()
	t.pending[key] = ch
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		delete(t.pending, key)
		t.mu.Unlock()
		for len(ch) > 0 {
			t.lateFor(<-ch)
		}
	}()
	raw := m.Bytes()
	send := func() {
		t.Sent.Add(1)
		_, err := t.conn.WriteToUDPAddrPort(raw, dst)
		if stats != nil {
			if err != nil {
				stats.WriteErrors++
			} else {
				stats.Datagrams++
			}
		}
	}
	send()
	interval := 500 * time.Millisecond
	timer := time.NewTimer(interval)
	defer timer.Stop()
	provisional := false
	for {
		select {
		case <-ctx.Done():
			return nil, ErrTimeout
		case r := <-ch:
			if r.StatusCode < 200 {
				provisional = true
				if onProvisional != nil {
					onProvisional(r)
				}
				continue
			}
			return r, nil
		case <-timer.C:
			if provisional && m.Method == sip.MethodInvite {
				timer.Reset(time.Hour)
				continue
			}
			send()
			if interval < 4*time.Second {
				interval *= 2
			}
			timer.Reset(interval)
		}
	}
}

// ---------------------------------------------------------------- UA

// Config describes a simulated UE.
type Config struct {
	IMSI     string
	Domain   string
	K, OPc   string // hex
	MSISDN   string // E.164 without '+'
	PCSCF    netip.AddrPort
	Expires  int
	UA       string
	Password string // SIP Digest instead of AKA
	Username string // digest username (default: the private identity)
	NoAuth   bool   // plain REGISTER (non-IMS registrars)
	// ContactParams are feature tags added to the registered Contact, such
	// as ";+g.3gpp.smsip" for a handset that takes SMS over IP.
	ContactParams string
	// SecAgree offers IPsec (TS 33.203) with the UA's one socket as both
	// its protected ports. The simulator does not encrypt: it only moves
	// to the P-CSCF's protected server port once agreed, which is what a
	// P-CSCF without kernel security associations (tests) sees.
	SecAgree bool
	// Associate, if set, puts the UA's end of the agreed associations into the
	// host's kernel, which encrypts then. It gets the P-CSCF's Security-Server
	// and the keys, and SecurityClient is what the UA offers.
	Associate      func(securityServer string, ck, ik []byte) error
	SecurityClient string
}

// UA is one simulated handset.
type UA struct {
	Cfg          Config
	T            *Transport
	Client       *Transport // what its requests go out by, if not by T (a protected client port)
	IMPI, IMPU   string
	Contact      string
	ServiceRoute []string
	Associated   []string
	// PubGRUU and TempGRUU are the GRUUs the S-CSCF gave this UA.
	PubGRUU, TempGRUU string
	// SecurityServer is the P-CSCF's Security-Server (Config.SecAgree).
	SecurityServer string
	ck, ik         []byte // of the last challenge
	ue             *aka.UE
	cseq           atomic.Uint32
	callID         string
	tag            string
	mu             sync.Mutex
	Calls          map[string]*Dialog
	OnInvite       func(d *Dialog, inv *sip.Message) (int, []byte) // answer code (0: ring until cancelled) and SDP
	// OnProvisional, when set, sees the 1xx responses to the calls this UA makes.
	OnProvisional func(m *sip.Message)
	// OnNotify sees each NOTIFY received; OnInfo each INFO; OnBye each BYE.
	OnNotify func(m *sip.Message)
	OnInfo   func(m *sip.Message)
	// OnReinvite sees re-INVITEs (answered with the UA's SDP).
	OnReinvite func(m *sip.Message)
	OnBye      func(m *sip.Message)
	onAck      func(m *sip.Message)
	// OnMessage sees each MESSAGE and gives the status to answer (0: 200).
	OnMessage func(m *sip.Message) int
	ringing   map[string]chan struct{} // Call-ID -> closed on CANCEL
	Notifies  atomic.Int64
	Messages  atomic.Int64
	ringDelay time.Duration
	// MediaPort is the RTP port written into the UA's SDP offers.
	MediaPort int
	// MediaSDP, when set, writes the UA's SDP offer (a handset that only
	// offers AMR-WB, say).
	MediaSDP func(port int) []byte
}

// New creates a UA on a shared transport.
func New(t *Transport, c Config) (*UA, error) {
	u := &UA{Cfg: c, T: t, Calls: map[string]*Dialog{}, callID: sip.NewCallID(""), tag: sip.NewTag(), ringing: map[string]chan struct{}{}}
	u.IMPI = c.IMSI + "@" + c.Domain
	u.IMPU = "sip:" + c.IMSI + "@" + c.Domain
	if !c.NoAuth && c.Password == "" {
		k, err1 := hex.DecodeString(c.K)
		opc, err2 := hex.DecodeString(c.OPc)
		if err1 != nil || err2 != nil {
			return nil, errors.New("ua: K and OPc must be hex")
		}
		m, err := aka.NewMilenage(k, opc, true)
		if err != nil {
			return nil, err
		}
		u.ue = &aka.UE{M: m, Lenient: true}
	}
	u.Contact = "sip:" + c.IMSI + "@" + sip.HostPort(t.local.Addr().String(), int(t.local.Port()))
	t.mu.Lock()
	t.uas[c.IMSI] = u
	t.mu.Unlock()
	return u, nil
}

func (u *UA) nextCSeq() int { return int(u.cseq.Add(1)) }

// Register runs the IMS registration (two REGISTERs with AKA).
func (u *UA) Register(ctx context.Context, expires int) error {
	return u.RegisterObserved(ctx, expires, nil)
}

// RegistrationStats observes one registration procedure on a possibly shared
// socket. Datagrams counts successful local writes, including retransmissions.
// Challenges counts 401 responses consumed by the authentication loop.
type RegistrationStats struct {
	Datagrams   int
	WriteErrors int
	Challenges  int
	Refused     bool
}

// RegisterObserved behaves like Register. If non-nil, stats belongs to this
// procedure, is cleared on entry and can be read after the call returns.
func (u *UA) RegisterObserved(ctx context.Context, expires int, stats *RegistrationStats) error {
	if stats != nil {
		*stats = RegistrationStats{}
	}
	c := u.Cfg
	auth := `Digest username="` + u.IMPI + `", realm="` + c.Domain + `", nonce="", uri="sip:` + c.Domain + `", response=""`
	var last *sip.Message
	for attempt := 0; attempt < 3; attempt++ {
		req := u.newRegister(expires, auth)
		res, err := u.client().do(ctx, req, c.PCSCF, nil, stats)
		if err != nil {
			return err
		}
		last = res
		switch res.StatusCode {
		case 200:
			u.ServiceRoute = res.Values(sip.HdrServiceRoute)
			u.Associated = res.Values(sip.HdrPAssociatedURI)
			for _, v := range res.Values(sip.HdrContact) {
				if a, err := sip.ParseAddr(v); err == nil {
					if p, ok := a.Param("pub-gruu"); ok {
						u.PubGRUU = strings.Trim(p, `"`)
					}
					if t, ok := a.Param("temp-gruu"); ok {
						u.TempGRUU = strings.Trim(t, `"`)
					}
				}
			}
			return nil
		case 401:
			if stats != nil {
				stats.Challenges++
			}
			ch, err := sip.ParseAuth(res.Get(sip.HdrWWWAuthenticate))
			if err != nil {
				return err
			}
			if c.SecAgree {
				// From now on the UA talks to the protected server port.
				u.SecurityServer = res.Get(sip.HdrSecurityServer)
				for _, kv := range strings.Split(u.SecurityServer, ";") {
					if k, v, ok := strings.Cut(strings.TrimSpace(kv), "="); ok && k == "port-s" {
						if n, err := strconv.Atoi(v); err == nil {
							c.PCSCF = netip.AddrPortFrom(c.PCSCF.Addr(), uint16(n))
							u.Cfg.PCSCF = c.PCSCF
						}
					}
				}
			}
			auth, err = u.answer(&ch, req)
			if err == nil && c.Associate != nil && u.SecurityServer != "" {
				err = c.Associate(u.SecurityServer, u.ck, u.ik)
			}
			if err != nil {
				return err
			}
		default:
			if stats != nil {
				stats.Refused = true
			}
			return fmt.Errorf("REGISTER: %d %s", res.StatusCode, res.Reason)
		}
	}
	if stats != nil {
		stats.Refused = true
	}
	return fmt.Errorf("REGISTER: still %d after authentication", last.StatusCode)
}

func (u *UA) newRegister(expires int, auth string) *sip.Message {
	c := u.Cfg
	to := "<" + u.IMPU + ">"
	m := &sip.Message{Method: sip.MethodRegister, RequestURI: "sip:" + c.Domain}
	m.Headers = []sip.Header{
		{Name: sip.HdrMaxForwards, Value: "70"},
		{Name: sip.HdrFrom, Value: to + ";tag=" + u.tag},
		{Name: sip.HdrTo, Value: to},
		{Name: sip.HdrCallID, Value: u.callID},
		{Name: sip.HdrCSeq, Value: strconv.Itoa(u.nextCSeq()) + " REGISTER"},
		{Name: sip.HdrContact, Value: "<" + u.Contact + `>;+sip.instance="<urn:gsma:imei:35693803-000000-` + u.Cfg.IMSI[len(u.Cfg.IMSI)-1:] + `>";+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"` + u.Cfg.ContactParams + `;expires=` + strconv.Itoa(expires)},
		{Name: sip.HdrExpires, Value: strconv.Itoa(expires)},
		{Name: sip.HdrSupported, Value: "path, gruu"},
		{Name: sip.HdrAllow, Value: "INVITE, ACK, CANCEL, BYE, UPDATE, PRACK, MESSAGE, NOTIFY, OPTIONS"},
		{Name: sip.HdrUserAgent, Value: orDefault(u.Cfg.UA, "Hyperion-UE-Sim/1.0")},
	}
	if !c.NoAuth {
		m.Headers = append(m.Headers, sip.Header{Name: sip.HdrAuthorization, Value: auth})
	}
	if c.SecAgree {
		port := strconv.Itoa(int(u.T.Local().Port()))
		m.Headers = append(m.Headers, sip.Header{Name: sip.HdrRequire, Value: "sec-agree"}, sip.Header{Name: sip.HdrProxyRequire, Value: "sec-agree"},
			sip.Header{Name: sip.HdrSecurityClient, Value: orDefault(c.SecurityClient, "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=1111;spi-s=2222;port-c="+port+";port-s="+port)})
		if u.SecurityServer != "" {
			m.Headers = append(m.Headers, sip.Header{Name: sip.HdrSecurityVerify, Value: u.SecurityServer})
		}
	}
	return m
}

func (u *UA) client() *Transport {
	if u.Client != nil {
		return u.Client
	}
	return u.T
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// answer computes the Authorization for a challenge.
func (u *UA) answer(ch *sip.Auth, req *sip.Message) (string, error) {
	alg := ch.Get("algorithm")
	nonce := ch.Get("nonce")
	realm := ch.Get("realm")
	uri := req.RequestURI
	var password string
	if aka.IsAKA(alg) {
		if u.ue == nil {
			return "", errors.New("ua: AKA challenge without keys")
		}
		rand, autn, err := aka.SplitNonce(nonce)
		if err != nil {
			return "", err
		}
		res, ck, ik, _, err := u.ue.Answer(rand, autn)
		if err != nil {
			return "", err
		}
		password = aka.Password(alg, res, ik, ck)
		u.ck, u.ik = ck, ik
	} else {
		password = u.Cfg.Password
	}
	h := sip.DigestHash(alg)
	user := u.IMPI
	if u.Cfg.Username != "" {
		user = u.Cfg.Username
	}
	ha1 := sip.DigestHA1(h, user, realm, password)
	cnonce, nc := sip.NewTag(), "00000001"
	qop := ""
	if q := ch.Get("qop"); strings.Contains(q, "auth") {
		qop = "auth"
	}
	resp := sip.DigestResponse(h, ha1, req.Method, uri, nonce, nc, cnonce, qop, nil)
	a := sip.Auth{Scheme: "Digest"}
	a.Set("username", user, true)
	a.Set("realm", realm, true)
	a.Set("nonce", nonce, true)
	a.Set("uri", uri, true)
	a.Set("response", resp, true)
	a.Set("algorithm", alg, false)
	if qop != "" {
		a.Set("qop", qop, false)
		a.Set("nc", nc, false)
		a.Set("cnonce", cnonce, true)
	}
	return a.String(), nil
}

// SubscribeReg subscribes to the UE's own registration state.
func (u *UA) SubscribeReg(ctx context.Context) (*sip.Message, error) {
	m := u.request(sip.MethodSubscribe, u.IMPU, u.IMPU, sip.NewCallID(""), nil)
	m.Headers = append(m.Headers, sip.Header{Name: sip.HdrEvent, Value: "reg"}, sip.Header{Name: sip.HdrExpires, Value: "600000"},
		sip.Header{Name: sip.HdrAccept, Value: "application/reginfo+xml"})
	return u.client().Do(ctx, m, u.Cfg.PCSCF, nil)
}

// request builds an out-of-dialog request routed via the P-CSCF and the
// Service-Route.
func (u *UA) request(method, ruri, to, callID string, body []byte) *sip.Message {
	m := &sip.Message{Method: method, RequestURI: ruri}
	m.Headers = []sip.Header{{Name: sip.HdrMaxForwards, Value: "70"},
		{Name: sip.HdrRoute, Value: "<sip:" + u.Cfg.PCSCF.String() + ";lr>"}}
	for _, r := range u.ServiceRoute {
		m.Headers = append(m.Headers, sip.Header{Name: sip.HdrRoute, Value: r})
	}
	m.Headers = append(m.Headers,
		sip.Header{Name: sip.HdrFrom, Value: "<" + u.IMPU + ">;tag=" + sip.NewTag()},
		sip.Header{Name: sip.HdrTo, Value: "<" + to + ">"},
		sip.Header{Name: sip.HdrCallID, Value: callID},
		sip.Header{Name: sip.HdrCSeq, Value: "1 " + method},
		sip.Header{Name: sip.HdrContact, Value: "<" + u.Contact + ">"},
		sip.Header{Name: sip.HdrPPreferredIdentity, Value: "<" + u.IMPU + ">"})
	if body != nil {
		m.SetBody("application/sdp", body)
	}
	return m
}

// SendBody sends an out-of-dialog request with a body (an SMS over IP
// MESSAGE to the service centre, say) and returns its final response.
func (u *UA) SendBody(ctx context.Context, method, ruri, contentType string, body []byte, extra ...sip.Header) (*sip.Message, error) {
	m := u.request(method, ruri, ruri, sip.NewCallID(""), nil)
	m.Headers = append(m.Headers, extra...)
	m.SetBody(contentType, body)
	return u.client().Do(ctx, m, u.Cfg.PCSCF, nil)
}

// SetOnMessage sets the MESSAGE hook.
func (u *UA) SetOnMessage(f func(m *sip.Message) int) {
	u.mu.Lock()
	u.OnMessage = f
	u.mu.Unlock()
}

// SendMessage sends a pager-mode MESSAGE.
func (u *UA) SendMessage(ctx context.Context, to, text string) (*sip.Message, error) {
	m := u.request(sip.MethodMessage, to, to, sip.NewCallID(""), nil)
	m.SetBody("text/plain", []byte(text))
	return u.client().Do(ctx, m, u.Cfg.PCSCF, nil)
}

// ---------------------------------------------------------------- calls

// Dialog is an established or early call.
type Dialog struct {
	CallID    string
	LocalTag  string
	RemoteTag string
	Local     string // our From/To value
	Remote    string
	Target    string   // remote contact
	RouteSet  []string // Route values in order
	CSeq      int
	Caller    bool
	Answered  time.Time
	Ended     chan struct{}
	invite    *sip.Message
	once      sync.Once
}

func (d *Dialog) end() { d.once.Do(func() { close(d.Ended) }) }

// SDP returns a simple audio offer/answer.
func (u *UA) SDP(port int) []byte {
	ip := u.T.local.Addr().String()
	return []byte("v=0\r\no=- 1 1 IN IP4 " + ip + "\r\ns=-\r\nc=IN IP4 " + ip + "\r\nt=0 0\r\nm=audio " + strconv.Itoa(port) +
		" RTP/AVP 104 8 101\r\nb=AS:41\r\na=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 mode-change-capability=2\r\na=rtpmap:8 PCMA/8000\r\n" +
		"a=rtpmap:101 telephone-event/16000\r\na=ptime:20\r\na=sendrecv\r\n")
}

// Subscribe sends an initial SUBSCRIBE for an event package and returns the
// final response.
func (u *UA) Subscribe(ctx context.Context, target, event, accept string, expires int) (*sip.Message, error) {
	m := u.request(sip.MethodSubscribe, target, target, sip.NewCallID(""), nil)
	m.Headers = append(m.Headers, sip.Header{Name: sip.HdrEvent, Value: event}, sip.Header{Name: sip.HdrExpires, Value: strconv.Itoa(expires)},
		sip.Header{Name: sip.HdrAccept, Value: accept})
	return u.client().Do(ctx, m, u.Cfg.PCSCF, nil)
}

// Call places a call and returns the dialog once answered.
func (u *UA) Call(ctx context.Context, target string) (*Dialog, *sip.Message, error) {
	return u.CallWith(ctx, target)
}

// CallWith places a call with extra INVITE headers.
func (u *UA) CallWith(ctx context.Context, target string, extra ...sip.Header) (*Dialog, *sip.Message, error) {
	port := u.MediaPort
	if port == 0 {
		port = 40000
	}
	offer := u.SDP(port)
	if u.MediaSDP != nil {
		offer = u.MediaSDP(port)
	}
	return u.InviteBody(ctx, target, "application/sdp", offer, extra...)
}

// InviteBody sends an INVITE with any body (a USSI request, a resource
// list) and returns the dialog once answered.
func (u *UA) InviteBody(ctx context.Context, target, contentType string, body []byte, extra ...sip.Header) (*Dialog, *sip.Message, error) {
	callID := sip.NewCallID("")
	inv := u.request(sip.MethodInvite, target, target, callID, nil)
	if body != nil {
		inv.SetBody(contentType, body)
	}
	inv.Headers = append(inv.Headers, sip.Header{Name: sip.HdrSupported, Value: "100rel, timer"},
		sip.Header{Name: sip.HdrPEarlyMedia, Value: "supported"})
	inv.Headers = append(inv.Headers, extra...)
	res, err := u.client().Do(ctx, inv, u.Cfg.PCSCF, u.OnProvisional)
	if err == nil && (res.StatusCode == 401 || res.StatusCode == 407) && u.Cfg.Password != "" {
		// A registrar that authenticates calls (SIP accounts): ACK the
		// challenge and send the INVITE again with credentials.
		u.ackFailure(inv, res)
		chHdr, credHdr := sip.HdrWWWAuthenticate, sip.HdrAuthorization
		if res.StatusCode == 407 {
			chHdr, credHdr = sip.HdrProxyAuthenticate, sip.HdrProxyAuthorization
		}
		ch, perr := sip.ParseAuth(res.Get(chHdr))
		if perr != nil {
			return nil, res, perr
		}
		cred, aerr := u.answer(&ch, inv)
		if aerr != nil {
			return nil, res, aerr
		}
		inv = inv.Clone()
		inv.PopFirst(sip.HdrVia)
		inv.Set(sip.HdrCSeq, "2 INVITE")
		inv.Add(credHdr, cred)
		res, err = u.client().Do(ctx, inv, u.Cfg.PCSCF, u.OnProvisional)
	}
	if err != nil {
		return nil, nil, err
	}
	if res.StatusCode/100 != 2 {
		u.ackFailure(inv, res)
		return nil, res, fmt.Errorf("INVITE: %d %s", res.StatusCode, res.Reason)
	}
	d := &Dialog{CallID: callID, LocalTag: inv.FromTag(), RemoteTag: res.ToTag(), Local: inv.Get(sip.HdrFrom), Remote: res.Get(sip.HdrTo),
		Caller: true, CSeq: 1, Answered: time.Now(), Ended: make(chan struct{}), invite: inv}
	if n, _, ok := inv.CSeq(); ok {
		d.CSeq = int(n)
	}
	if a, err := sip.ParseAddr(res.First(sip.HdrContact)); err == nil {
		d.Target = a.URI.String()
	}
	rr := res.Values(sip.HdrRecordRoute)
	for i := len(rr) - 1; i >= 0; i-- {
		d.RouteSet = append(d.RouteSet, rr[i])
	}
	u.mu.Lock()
	u.Calls[callID] = d
	u.mu.Unlock()
	ack := u.inDialog(d, sip.MethodAck, d.CSeq)
	_ = u.client().Send(ack, u.nextHop(d))
	return d, res, nil
}

func (u *UA) inDialog(d *Dialog, method string, cseq int) *sip.Message {
	m := &sip.Message{Method: method, RequestURI: d.Target}
	branch := sip.NewBranch()
	m.Headers = []sip.Header{{Name: sip.HdrVia, Value: sip.FormatVia("UDP", u.client().local.Addr().String(), int(u.client().local.Port()), branch, true)},
		{Name: sip.HdrMaxForwards, Value: "70"}}
	for _, r := range d.RouteSet {
		m.Headers = append(m.Headers, sip.Header{Name: sip.HdrRoute, Value: r})
	}
	local, remote := d.Local, d.Remote
	if !strings.Contains(remote, "tag=") && d.RemoteTag != "" {
		remote += ";tag=" + d.RemoteTag
	}
	m.Headers = append(m.Headers, sip.Header{Name: sip.HdrFrom, Value: local}, sip.Header{Name: sip.HdrTo, Value: remote},
		sip.Header{Name: sip.HdrCallID, Value: d.CallID}, sip.Header{Name: sip.HdrCSeq, Value: strconv.Itoa(cseq) + " " + method})
	return m
}

func (u *UA) nextHop(d *Dialog) netip.AddrPort {
	hop := d.Target
	if len(d.RouteSet) > 0 {
		hop = sip.StripAngle(d.RouteSet[0])
	}
	if uri, err := sip.ParseURI(hop); err == nil {
		if ip, ok := uri.IP(); ok {
			return netip.AddrPortFrom(ip.Unmap(), uint16(uri.PortOrDefault()))
		}
	}
	return u.Cfg.PCSCF
}

// SetOnInvite installs the answer to incoming calls while the UA runs.
func (u *UA) SetOnInvite(f func(d *Dialog, inv *sip.Message) (int, []byte)) {
	u.mu.Lock()
	u.OnInvite = f
	u.mu.Unlock()
}

// SetRingDelay changes the delay between ringing and answering future calls.
func (u *UA) SetRingDelay(delay time.Duration) {
	u.mu.Lock()
	u.ringDelay = delay
	u.mu.Unlock()
}

// ackFailure acknowledges a final error response to an INVITE (the ACK
// belongs to the INVITE transaction, RFC 3261 §17.1.1.3).
func (u *UA) ackFailure(inv, res *sip.Message) {
	ack := &sip.Message{Method: sip.MethodAck, RequestURI: inv.RequestURI}
	n, _, _ := inv.CSeq()
	ack.Headers = []sip.Header{{Name: sip.HdrVia, Value: inv.First(sip.HdrVia)}, {Name: sip.HdrMaxForwards, Value: "70"}}
	for _, r := range inv.GetAll(sip.HdrRoute) {
		ack.Headers = append(ack.Headers, sip.Header{Name: sip.HdrRoute, Value: r})
	}
	ack.Headers = append(ack.Headers, sip.Header{Name: sip.HdrFrom, Value: inv.Get(sip.HdrFrom)}, sip.Header{Name: sip.HdrTo, Value: res.Get(sip.HdrTo)},
		sip.Header{Name: sip.HdrCallID, Value: inv.CallID()}, sip.Header{Name: sip.HdrCSeq, Value: strconv.Itoa(int(n)) + " ACK"})
	_ = u.client().Send(ack, u.Cfg.PCSCF)
}

// SetHooks installs the INFO and BYE observers while the UA runs.
func (u *UA) SetHooks(onInfo, onBye func(m *sip.Message)) {
	u.mu.Lock()
	u.OnInfo, u.OnBye = onInfo, onBye
	u.mu.Unlock()
}

// SetOnAck observes ACKs delivered to the simulated handset.
func (u *UA) SetOnAck(f func(m *sip.Message)) {
	u.mu.Lock()
	u.onAck = f
	u.mu.Unlock()
}

// SetOnReinvite installs the re-INVITE observer while the UA runs.
func (u *UA) SetOnReinvite(f func(m *sip.Message)) {
	u.mu.Lock()
	u.OnReinvite = f
	u.mu.Unlock()
}

// Send sends a request inside a dialog (INFO, REFER, re-INVITE) and returns
// the final response.
func (u *UA) Send(ctx context.Context, d *Dialog, method, contentType string, body []byte, extra ...sip.Header) (*sip.Message, error) {
	d.CSeq++
	m := u.inDialog(d, method, d.CSeq)
	m.Headers = m.Headers[1:] // Do adds the Via
	m.Headers = append(m.Headers, extra...)
	if body != nil {
		m.SetBody(contentType, body)
	}
	return u.client().Do(ctx, m, u.nextHop(d), nil)
}

// SetOnNotify installs the NOTIFY observer while the UA runs.
func (u *UA) SetOnNotify(f func(m *sip.Message)) {
	u.mu.Lock()
	u.OnNotify = f
	u.mu.Unlock()
}

// Dialog returns the UA's live dialog for a Call-ID, or nil.
func (u *UA) Dialog(callID string) *Dialog {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.Calls[callID]
}

// Hangup sends BYE.
func (u *UA) Hangup(ctx context.Context, d *Dialog) (*sip.Message, error) {
	d.CSeq++
	bye := u.inDialog(d, sip.MethodBye, d.CSeq)
	bye.Headers = bye.Headers[1:] // Do adds the Via
	res, err := u.client().Do(ctx, bye, u.nextHop(d), nil)
	u.mu.Lock()
	delete(u.Calls, d.CallID)
	u.mu.Unlock()
	d.end()
	return res, err
}

// handle answers requests addressed to this UA.
func (u *UA) handle(m *sip.Message) {
	switch m.Method {
	case sip.MethodInvite:
		if m.ToTag() != "" {
			// A re-INVITE: answer an offer with our SDP.
			u.mu.Lock()
			onRe := u.OnReinvite
			u.mu.Unlock()
			if onRe != nil {
				onRe(m)
			}
			r := sip.NewResponse(m, 200, "OK", "")
			r.Headers = append(r.Headers, sip.Header{Name: sip.HdrContact, Value: "<" + u.Contact + ">"})
			if len(m.Body) > 0 {
				port := u.MediaPort
				if port == 0 {
					port = 41000
				}
				body := u.SDP(port)
				if u.MediaSDP != nil {
					body = u.MediaSDP(port)
				}
				r.SetBody("application/sdp", body)
			}
			_ = u.T.Send(r, m.Recv.Src)
			return
		}
		tag := sip.NewTag()
		d := &Dialog{CallID: m.CallID(), LocalTag: tag, RemoteTag: m.FromTag(), Local: m.Get(sip.HdrTo) + ";tag=" + tag, Remote: m.Get(sip.HdrFrom),
			RouteSet: m.Values(sip.HdrRecordRoute), Ended: make(chan struct{}), CSeq: 0}
		if a, err := sip.ParseAddr(m.First(sip.HdrContact)); err == nil {
			d.Target = a.URI.String()
		}
		code, body := 200, u.SDP(41000)
		u.mu.Lock()
		onInvite, wait := u.OnInvite, u.ringDelay
		u.mu.Unlock()
		if onInvite != nil {
			code, body = onInvite(d, m)
		}
		rr := m.GetAll(sip.HdrRecordRoute)
		withRR := func(r *sip.Message) {
			for _, v := range rr {
				r.Headers = append(r.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: v})
			}
			r.Headers = append(r.Headers, sip.Header{Name: sip.HdrContact, Value: "<" + u.Contact + ">"})
		}
		ring := sip.NewResponse(m, 180, "Ringing", tag)
		withRR(ring)
		_ = u.T.Send(ring, m.Recv.Src)
		cancelled := make(chan struct{})
		u.mu.Lock()
		u.ringing[m.CallID()] = cancelled
		u.mu.Unlock()
		if code == 0 {
			wait = 3 * time.Minute // ring until cancelled
		}
		if wait > 0 {
			select {
			case <-time.After(wait):
			case <-cancelled:
				code = 487
			}
		}
		u.mu.Lock()
		delete(u.ringing, m.CallID())
		u.mu.Unlock()
		if code == 0 {
			code = 480
		}
		resp := sip.NewResponse(m, code, "", tag)
		withRR(resp)
		if code/100 == 2 {
			resp.SetBody("application/sdp", body)
			d.Answered = time.Now()
			u.mu.Lock()
			u.Calls[d.CallID] = d
			u.mu.Unlock()
		}
		_ = u.T.Send(resp, m.Recv.Src)
	case sip.MethodBye:
		u.mu.Lock()
		onBye := u.OnBye
		u.mu.Unlock()
		if onBye != nil {
			onBye(m)
		}
		u.T.Respond(m, 200, "OK", "")
		u.mu.Lock()
		if d := u.Calls[m.CallID()]; d != nil {
			delete(u.Calls, m.CallID())
			d.end()
		}
		u.mu.Unlock()
	case sip.MethodNotify:
		u.Notifies.Add(1)
		u.mu.Lock()
		f := u.OnNotify
		u.mu.Unlock()
		if f != nil {
			f(m)
		}
		u.T.Respond(m, 200, "OK", "")
	case sip.MethodInfo:
		u.mu.Lock()
		onInfo := u.OnInfo
		u.mu.Unlock()
		if onInfo != nil {
			onInfo(m)
		}
		u.T.Respond(m, 200, "OK", "")
	case sip.MethodMessage:
		u.Messages.Add(1)
		u.mu.Lock()
		onMessage := u.OnMessage
		u.mu.Unlock()
		code := 200
		if onMessage != nil {
			if c := onMessage(m); c != 0 {
				code = c
			}
		}
		reason := "OK"
		if code == 202 {
			reason = "Accepted"
		} else if code >= 300 {
			reason = "Refused"
		}
		u.T.Respond(m, code, reason, "")
	case sip.MethodAck:
		u.mu.Lock()
		onAck := u.onAck
		u.mu.Unlock()
		if onAck != nil {
			onAck(m)
		}
	case sip.MethodCancel:
		u.T.Respond(m, 200, "OK", "")
		u.mu.Lock()
		if ch := u.ringing[m.CallID()]; ch != nil {
			close(ch)
			delete(u.ringing, m.CallID())
		}
		u.mu.Unlock()
	default:
		u.T.Respond(m, 200, "OK", "")
	}
}
