// Package smsc is Hyperion's SMS application server (SMSC-AS) for SMS over
// IP (TS 24.341).
//
// Handsets send their messages to it inside SIP MESSAGE requests, routed
// by their S-CSCF (an iFC, or sms.attach: all). It answers each MESSAGE at
// once (202), decodes the relay message (TS 24.011) and the SMS-SUBMIT
// (TS 23.040), and hands the message to the first route that takes it: a
// queue for delivery to handsets of this network, a service over HTTP, or
// a refusal. Only when a route has taken the message does the handset get
// its RP-ACK, in a MESSAGE of its own through the S-CSCF; otherwise it
// tries again or is told why not (RP-ERROR).
//
// Messages to handsets go the same way: an RP-DATA with an SMS-DELIVER,
// sent to the S-CSCF with caller preferences that pick devices able to
// take SMS over IP. The handset's RP-ACK or RP-ERROR arrives later as a
// MESSAGE and is matched to the message by its number and RP reference.
//
// A person's messages stay private: the server never logs numbers or
// text, and traces withhold SMS bodies unless told otherwise.
package smsc

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sms"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// Type is the body type of SMS over IP.
const Type = "application/vnd.3gpp.sms"

const (
	allow = "MESSAGE, REGISTER, OPTIONS"
	// sipTimeout is a non-INVITE transaction's life (64*T1).
	sipTimeout = 32 * time.Second
	// corrLife is how long a message sent for a dispatching service waits
	// for the handset's report (kamailio-smsc's htable autoexpire).
	corrLife = 5 * time.Minute
)

// SMSC is the SMS application server.
type SMSC struct {
	*core.Env
	Node *proxy.Node

	q      *queue
	share  atomic.Pointer[shared] // the queue held together with a cluster's other SMS servers
	corr   correlations
	conf   atomic.Pointer[compiled]
	client *http.Client
	srv    *http.Server
	stop   chan struct{}
	once   sync.Once
	st     stats
	// rates is each handset's allowance of messages for the queue.
	rates rates
	// offNetWarned is when a refusal for another network's number was
	// last logged (Unix nanoseconds).
	offNetWarned atomic.Int64
	// sendHook, when set (in tests), stands in for the S-CSCF: it takes
	// every MESSAGE the server sends to a handset and gives the final
	// status the S-CSCF would.
	sendHook func(m *sip.Message) int
}

// compiled is a configuration generation, ready to use.
type compiled struct {
	cfg     config.SMS
	domain  string // sms.domain, or ims.domain
	routes  []*route
	trusted []netip.Prefix
	// Authorization values from token files ("" when missing).
	apiToken, dispatchToken, resultToken, credToken string
	dest, pduDest, credDest, credPattern            *regexp.Regexp
	numbering                                       numbering
	specialFrom                                     *regexp.Regexp
}

// New creates the server with its queue under the data directory (sms/).
func New(env *core.Env) (*SMSC, error) {
	cfg := env.Cfg()
	dir := filepath.Join(cfg.Data.Dir, "sms")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &SMSC{Env: env, stop: make(chan struct{}),
		client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	s.corr.init()
	s.Reconfigure(cfg)
	key, err := readKey(cfg.SMS.Queue.KeyFile)
	if err != nil {
		return nil, err
	}
	q, err := openQueue(filepath.Join(dir, "queue"), key, s)
	if err != nil {
		return nil, err
	}
	s.q = q
	if cfg.Cluster.Enabled {
		// The queue will be shared (ShareQueue): what was on disk waits
		// until the cluster has been heard.
		q.hold(time.Now().Add(ShareHoldoff), false)
	}
	return s, nil
}

// Name implements proxy.Function.
func (s *SMSC) Name() string { return "sms" }

// NodeConfig derives the proxy settings.
func NodeConfig(c *config.Config) proxy.NodeConfig {
	aliases := append([]string(nil), c.SMS.Aliases...)
	if u, err := sip.ParseURI(c.SMS.Name); err == nil {
		aliases = append(aliases, sip.HostPort(u.Host, u.PortOrDefault()))
	}
	return proxy.NodeConfig{NoResponse: c.Timers.NoResponse.Duration, Aliases: aliases}
}

// Reconfigure applies a configuration generation: routes, trusted
// addresses and the tokens in their files.
func (s *SMSC) Reconfigure(c *config.Config) {
	k := &compiled{cfg: c.SMS, domain: c.SMS.Domain}
	if k.domain == "" {
		k.domain = c.IMS.Domain
	}
	for _, rc := range c.SMS.Routes {
		rt, err := compileRoute(rc, s.Log)
		if err != nil {
			s.Log.Error("SMS route unusable", "route", rc.Name, "err", err)
			continue
		}
		k.routes = append(k.routes, rt)
	}
	k.trusted = trustedPrefixes(c)
	k.numbering = numberingOf(c)
	if c.SMS.SpecialFrom != "" {
		k.specialFrom, _ = regexp.Compile(c.SMS.SpecialFrom)
	}
	if !k.numbering.refuse {
		s.Log.Warn("SMS: sms.queue.off_net is queue: messages for other networks' numbers wait in the queue until they expire, and their senders are told they were sent")
	}
	k.apiToken = s.token(c.SMS.HTTP.TokenFile, "sms.http.token_file")
	if d := c.SMS.Dispatch; d.Enabled {
		k.dispatchToken = s.token(d.TokenFile, "sms.dispatch.token_file")
		k.resultToken = s.token(d.ResultTokenFile, "sms.dispatch.result_token_file")
		k.dest = compileOpt(d.Destinations)
		k.pduDest = compileOpt(d.PDUDestinations)
		if d.Credential.TokenFile != "" {
			k.credToken = s.token(d.Credential.TokenFile, "sms.dispatch.credential.token_file")
			k.credDest = compileOpt(d.Credential.Destinations)
			k.credPattern = compileOpt(d.Credential.Pattern)
		}
	}
	s.conf.Store(k)
}

func compileOpt(expr string) *regexp.Regexp {
	if expr == "" {
		return nil
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil
	}
	return re
}

// token reads an Authorization value from a token file: a bare token is a
// bearer token ("Bearer <token>"); a value with its scheme ("Bearer x",
// "Basic y") is used as it is. "" for none or unreadable.
func (s *SMSC) token(path, what string) string {
	if path == "" {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		s.Log.Error("SMS server: token unreadable", "setting", what, "err", err)
		return ""
	}
	t := strings.TrimSpace(string(b))
	if t == "" || strings.ContainsAny(t, "\r\n") {
		s.Log.Error("SMS server: token file must hold one token", "setting", what)
		return ""
	}
	if scheme, rest, ok := strings.Cut(t, " "); ok && rest != "" {
		if strings.EqualFold(scheme, "bearer") {
			return "Bearer " + strings.TrimSpace(rest)
		}
		return t
	}
	return "Bearer " + t
}

// trustedPrefixes: sms.trusted, or this node's addresses and loopback.
func trustedPrefixes(c *config.Config) []netip.Prefix {
	var out []netip.Prefix
	add := func(s string) {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		}
	}
	if len(c.SMS.Trusted) > 0 {
		for _, t := range c.SMS.Trusted {
			add(t)
		}
		return out
	}
	add("127.0.0.0/8")
	add("::1/128")
	for _, l := range c.Listeners {
		if ap, err := netip.ParseAddrPort(l.Address); err == nil && !ap.Addr().IsUnspecified() {
			add(ap.Addr().String())
		}
	}
	if u, err := sip.ParseURI(c.SMS.SCSCF); err == nil {
		add(strings.Trim(u.Host, "[]"))
	}
	return out
}

func (k *compiled) isTrusted(src netip.AddrPort) bool {
	a := src.Addr().Unmap()
	for _, p := range k.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Start runs the queue, the housekeeping and the HTTP server.
func (s *SMSC) Start() {
	go s.q.run(s.stop)
	go func() {
		tick := time.NewTicker(30 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-s.stop:
				return
			case now := <-tick.C:
				s.corr.sweep(now, corrLife)
				s.q.forget(now)
				s.rates.sweep(now)
			}
		}
	}()
	if addr := s.Cfg().SMS.HTTP.Listen; addr != "" {
		s.srv = &http.Server{Addr: addr, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second}
		// Bind before returning so an immediate delivery can reach the
		// dispatcher even if its serving goroutine has not yet run.
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			s.Log.Error("SMS HTTP server failed", "addr", addr, "err", err)
			s.Emit("sms.http", "sms", "", "SMS HTTP server failed: "+err.Error(), nil)
			return
		}
		go func() {
			if err := s.srv.Serve(ln); err != nil && err != http.ErrServerClosed {
				s.Log.Error("SMS HTTP server failed", "addr", addr, "err", err)
				s.Emit("sms.http", "sms", "", "SMS HTTP server failed: "+err.Error(), nil)
			}
		}()
	}
}

// Close stops the server; queued messages stay on disk.
func (s *SMSC) Close() {
	s.once.Do(func() {
		close(s.stop)
		if s.srv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = s.srv.Shutdown(ctx)
			cancel()
		}
	})
}

// ---------------------------------------------------------------- SIP

// OnRequest implements proxy.Function.
func (s *SMSC) OnRequest(r *proxy.Request) {
	m := r.In
	s.M.Requests.With("sms", m.Method).Inc()
	if m.Method == sip.MethodOptions {
		r.Reply(200, "OK", []sip.Header{{Name: sip.HdrAllow, Value: allow}, {Name: sip.HdrAccept, Value: Type}})
		return
	}
	k := s.conf.Load()
	if m.Recv == nil || !k.isTrusted(m.Recv.Src) {
		// The S-CSCFs send here; nothing else may, handsets least of all.
		s.Log.Warn("SMS server: request from an untrusted address refused", "src", srcOf(m))
		s.count("sip", "untrusted")
		r.Reply(403, "Forbidden", nil)
		return
	}
	switch m.Method {
	case sip.MethodRegister:
		// A third-party registration: the subscriber can take messages.
		if m.Expires() != 0 {
			for _, n := range regNumbers(m) {
				s.woke(n, false)
			}
		}
		r.Reply(200, "OK", nil)
	case sip.MethodMessage:
		if !isSMS(m) {
			r.Reply(415, "Unsupported Media Type", []sip.Header{{Name: sip.HdrAccept, Value: Type}})
			return
		}
		// The MESSAGE is taken; whether the message is, the handset learns
		// from the RP-ACK or RP-ERROR that follows.
		r.Reply(202, "Accepted", nil)
		in := incoming{body: append([]byte(nil), m.Body...), callID: m.CallID()}
		if n, _, ok := m.CSeq(); ok {
			in.cseq = strconv.FormatUint(uint64(n), 10)
		}
		in.number, in.uri = servedNumber(m)
		go s.handle(in)
	case sip.MethodAck:
	default:
		r.Reply(405, "Method Not Allowed", []sip.Header{{Name: sip.HdrAllow, Value: allow}})
	}
}

// OnAck implements proxy.Function.
func (s *SMSC) OnAck(a *proxy.Ack) {}

func srcOf(m *sip.Message) string {
	if m.Recv == nil {
		return ""
	}
	return m.Recv.Src.String()
}

func isSMS(m *sip.Message) bool {
	ct := strings.ToLower(strings.TrimSpace(m.Get(sip.HdrContentType)))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	return ct == Type
}

// incoming is a MESSAGE from a handset, as needed after it is answered.
type incoming struct {
	body   []byte
	callID string
	cseq   string
	// number is the sender's number without '+' (its asserted identity),
	// uri that identity as asserted.
	number, uri string
}

// servedNumber finds the sending subscriber's number in its asserted
// identities (or the served user the S-CSCF names). Identities that
// disagree on the number give none.
func servedNumber(m *sip.Message) (number, uri string) {
	values := m.Values(sip.HdrPAssertedIdentity)
	if len(values) == 0 {
		values = m.Values(sip.HdrPServedUser)
	}
	for _, v := range values {
		a, err := sip.ParseAddr(v)
		if err != nil {
			continue
		}
		n := strings.TrimPrefix(a.URI.Number(), "+")
		if !digits(n) {
			continue
		}
		if number != "" && n != number {
			return "", ""
		}
		if number == "" {
			number, uri = n, a.URI.String()
		}
	}
	return number, uri
}

func digits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

var numberRe = regexp.MustCompile(`^[0-9]{3,15}$`)

// regNumbers are the numbers a third-party REGISTER is for: the set it
// lists (P-Associated-URI, or the 200 OK an iFC asked to include), or its
// To identity when that is a number.
func regNumbers(m *sip.Message) []string {
	values := m.Values(sip.HdrPAssociatedURI)
	if strings.HasPrefix(strings.ToLower(m.Get(sip.HdrContentType)), "message/sip") {
		if inner, err := sip.Parse(m.Body); err == nil {
			values = append(values, inner.Values(sip.HdrPAssociatedURI)...)
		}
	}
	values = append(values, m.Get(sip.HdrTo))
	seen := map[string]bool{}
	var out []string
	for _, v := range values {
		a, err := sip.ParseAddr(v)
		if err != nil {
			continue
		}
		if n := strings.TrimPrefix(a.URI.GlobalNumber(), "+"); n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// handle acts on a relay message from a handset.
func (s *SMSC) handle(in incoming) {
	rp, err := sms.ParseRP(in.body)
	if err != nil {
		s.count("mo", "malformed")
		s.Log.Warn("SMS: malformed relay message from a handset")
		return
	}
	switch rp.Type {
	case sms.RPDataMS:
		s.submit(in, rp)
	case sms.RPAckMS, sms.RPErrorMS:
		s.report(in, rp)
	case sms.RPSMMA:
		// Memory available again: answer, and send what was waiting.
		if in.number != "" {
			s.toHandset(in.number, in.uri, sms.AckOnly(rp.Ref))
			s.woke(in.number, true)
		}
		s.count("report", "smma")
	default:
		s.count("mo", "unexpected")
		s.Log.Warn("SMS: unexpected relay message type from a handset", "type", rp.Type)
	}
}

// report matches a handset's RP-ACK or RP-ERROR to the message it answers.
func (s *SMSC) report(in incoming, rp *sms.RP) {
	if in.number != "" && s.reportLocal(in.number, rp) {
		return
	}
	// In a cluster the report reaches the node serving the handset's
	// requests, which need not be the one that sent the message.
	if sh := s.share.Load(); sh != nil && sh.Report != nil && in.number != "" && sh.Report(in.number, in.body) {
		s.count("report", "passed_on")
		return
	}
	s.count("report", "uncorrelated")
	s.Log.Warn("SMS: a handset's report matches no message sent to it")
}

// reportLocal gives a handset's report to what this node sent it; false
// when nothing here is waiting for it.
func (s *SMSC) reportLocal(number string, rp *sms.RP) bool {
	in := incoming{number: number}
	ack := rp.Type == sms.RPAckMS
	key := corrKey(in.number, rp.Ref)
	p := s.corr.get(key)
	if p == nil {
		return false
	}
	switch p.kind {
	case kindCredential:
		s.corr.drop(key, p)
		s.count("report", "credential")
		s.Log.Info("SMS credential message: the handset's report arrived")
	case kindDurable, kindPDU:
		stage := "rp_error"
		if ack {
			stage = "rp_ack"
		}
		ok := s.result(form{{"stage", stage}, {"attempt_uuid", p.attempt}, {"destination", in.number}, {"rp_reference", strconv.Itoa(int(rp.Ref))}})
		// An RP-ERROR is not final: a later RP-ACK may still settle it.
		if ok && ack {
			s.corr.drop(key, p)
		}
		if !ok {
			s.Log.Error("SMS dispatch: the handset's report could not be passed on")
		}
		s.count("report", stage)
	case kindLocal:
		select {
		case p.report <- rp:
		default:
		}
	}
	return true
}

// ---------------------------------------------------------------- sending

// newMessage builds a MESSAGE carrying a relay message to a handset.
func (s *SMSC) newMessage(k *compiled, ruri, from, to string, body []byte) *sip.Message {
	m := proxy.NewRequest(sip.MethodMessage, ruri, "<"+from+">;tag="+sip.NewTag(), "<"+to+">", sip.NewCallID(""), 1)
	m.Headers = append(m.Headers,
		sip.Header{Name: sip.HdrServer, Value: k.cfg.Server},
		sip.Header{Name: sip.HdrUserAgent, Value: k.cfg.Server},
		sip.Header{Name: sip.HdrRequestDisposition, Value: "fork, parallel"},
		sip.Header{Name: sip.HdrAcceptContact, Value: "*;+g.3gpp.smsip;require;explicit"})
	m.SetBody(Type, body)
	return m
}

func expand(tpl string, vars ...string) string { return strings.NewReplacer(vars...).Replace(tpl) }

func (k *compiled) handsetURI(number string) string {
	return expand(k.cfg.HandsetURI, "{number}", number, "{domain}", k.domain)
}

func (k *compiled) fromURI() string { return expand(k.cfg.FromURI, "{domain}", k.domain) }

func (k *compiled) senderURI(from string) string {
	// Only the default public From needs presentation formatting. Custom
	// templates may supply their own '+' or use a gateway-specific user.
	if k.cfg.SenderURI == "sip:{from}@{domain}" {
		from = sip.UKNumber(from)
	}
	return expand(k.cfg.SenderURI, "{from}", from, "{domain}", k.domain)
}

// serviceCentre is the RP originator of messages to handsets: the
// configured service centre, or the sender's number.
func (k *compiled) serviceCentre(from string) sms.Address {
	if k.cfg.ServiceCentre != "" {
		return sms.Number(k.cfg.ServiceCentre)
	}
	if a := sms.Number(from); a.TON != sms.TONAlphanumeric {
		return a
	}
	return sms.Address{NPI: 1, Value: "0"}
}

// target resolves the S-CSCF that delivers to handsets.
func (s *SMSC) target(ctx context.Context, k *compiled) (transport.Target, error) {
	if k.cfg.SCSCF == "" {
		return transport.Target{}, errors.New("sms.scscf is not set")
	}
	// sms.scscf is a server this node is configured to use, wherever it
	// listens (proxy.Target.Vetted).
	dst, err := s.Node.NextHopTo(ctx, &sip.Message{RequestURI: k.cfg.SCSCF}, proxy.Target{Vetted: true})
	if err != nil {
		return dst, err
	}
	if s.Node.Listener(dst.Proto, dst.Addr.Addr()) == nil {
		return dst, transport.ErrNoListener
	}
	return dst, nil
}

// send sends a MESSAGE to a resolved target and gives its final status:
// the response's (local false), or 408 for no response and 503 for a
// failure to send (local true).
func (s *SMSC) send(m *sip.Message, dst transport.Target) (code int, local bool) {
	res, err := s.Node.SendRequestTo(m, dst, sipTimeout)
	switch {
	case err == nil:
		return res.StatusCode, false
	case errors.Is(err, txn.ErrTimeout):
		return 408, true
	default:
		return 503, true
	}
}

// The asserted identity is for the reply's To header only. Routing and
// correlation use the original digits and the configured handset template.
func (s *SMSC) replyMessage(k *compiled, number, to string, body []byte) *sip.Message {
	ruri := k.handsetURI(number)
	if to == "" {
		to = ruri
	} else {
		to = sip.UKIdentity(to)
	}
	return s.newMessage(k, ruri, k.fromURI(), to, body)
}

// toHandset sends an RP-ACK, RP-ERROR or other answer to a handset.
func (s *SMSC) toHandset(number, to string, body []byte) {
	k := s.conf.Load()
	m := s.replyMessage(k, number, to, body)
	if s.sendHook != nil {
		s.sendHook(m)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	dst, err := s.target(ctx, k)
	cancel()
	if err != nil {
		s.count("mo", "answer_unsent")
		s.Log.Error("SMS: no route to the S-CSCF for an answer to a handset", "err", err)
		return
	}
	go func() {
		if code, _ := s.send(m, dst); code >= 300 {
			s.count("mo", "answer_failed")
			s.Log.Info("SMS: an answer to a handset was not delivered", "status", code)
		}
	}()
}

func (s *SMSC) count(kind, result string) {
	s.M.SMS.With(kind, result).Inc()
	s.st.add(kind, result)
}

// ---------------------------------------------------------------- correlation

type kind int

const (
	kindDurable kind = iota + 1
	kindPDU
	kindCredential
	kindLocal
)

// pending is a message sent to a handset, awaiting its RP-ACK or RP-ERROR.
type pending struct {
	kind               kind
	operation, attempt string
	at                 time.Time
	report             chan *sms.RP
}

type correlations struct {
	mu        sync.Mutex
	byKey     map[string]*pending
	byAttempt map[string]string
}

func (c *correlations) init() {
	c.byKey = map[string]*pending{}
	c.byAttempt = map[string]string{}
}

func corrKey(number string, ref byte) string { return number + ":" + strconv.Itoa(int(ref)) }

// claim takes a number's RP reference for a message (false: in use).
func (c *correlations) claim(key string, p *pending) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, busy := c.byKey[key]; busy {
		return false
	}
	p.at = time.Now()
	c.byKey[key] = p
	if p.attempt != "" {
		c.byAttempt[p.attempt] = key
	}
	return true
}

func (c *correlations) get(key string) *pending {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.byKey[key]
}

// drop releases a reference if p still holds it.
func (c *correlations) drop(key string, p *pending) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byKey[key] == p {
		delete(c.byKey, key)
	}
	if p.attempt != "" && c.byAttempt[p.attempt] == key {
		delete(c.byAttempt, p.attempt)
	}
}

// free finds an unused reference for a number in [lo, hi], from start.
func (c *correlations) free(number string, lo, hi, start int) (byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := hi - lo + 1
	for i := 0; i < n; i++ {
		ref := lo + (start-lo+i)%n
		if _, busy := c.byKey[corrKey(number, byte(ref))]; !busy {
			return byte(ref), true
		}
	}
	return 0, false
}

func (c *correlations) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.byKey)
}

// sweep forgets messages for dispatching services after their life.
func (c *correlations) sweep(now time.Time, life time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, p := range c.byKey {
		if p.kind != kindLocal && now.Sub(p.at) > life {
			delete(c.byKey, k)
			if p.attempt != "" {
				delete(c.byAttempt, p.attempt)
			}
		}
	}
}
