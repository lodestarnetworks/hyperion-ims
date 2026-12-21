// Package accounts serves SIP accounts that are not IMS subscribers: desk
// phones, ATAs and softphones that register with a username and password,
// the job of a home or business voice registrar (Kamailio with auth_db and
// usrloc). It authenticates REGISTER and calls with SIP Digest (RFC 3261
// §22, MD5 HA1 as Kamailio stores it), keeps bindings with the address
// each phone registered from (NAT), refreshes NAT bindings, anchors media
// at the built-in relay, hands the accounts' calls to the S-CSCF as
// originating requests (so routing rules, trunks, the application server
// and charging apply) and delivers the calls the S-CSCF sends for their
// numbers.
package accounts

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/statefile"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// Accounts is the SIP accounts function.
type Accounts struct {
	*core.Env
	Node  *proxy.Node
	Users *Users

	secret     [32]byte
	mu         sync.RWMutex
	snapshotMu sync.Mutex
	checkpoint snapshotMonitor
	startOnce  sync.Once
	done       chan struct{}
	expiry     bindingExpiry
	byContact  map[string][]*Binding               // contact key -> live candidates, including NAT collisions
	binds      map[string][]*Binding               // username -> bindings
	flowUsers  map[*transport.Conn]map[string]bool // local accounts that registered on each flow
	failures   map[netip.Addr][]time.Time
	snapPath   string
	dirty      chan struct{}
	stop       chan struct{}
	once       sync.Once

	syncMu     sync.Mutex
	syncStatus atomic.Pointer[SyncStatus]

	// remote holds phones registered at other nodes of a cluster: user ->
	// node -> bindings.
	remote map[string]map[string][]Binding
	// OnBindings runs after an account's bindings here change by
	// registration (expiry is not a change: every node expires the same
	// times).
	OnBindings func(user string)
	// calleeWebRTC: call key -> the account's phones are all browsers.
	calleeWebRTC sync.Map
	// ForkRemote lists the other nodes of a cluster holding phones of a
	// user (their accounts function's URI), whose phones ring as well.
	ForkRemote func(user string) []string
	// PeerURI resolves a live peer's accounts endpoint for per-contact routing.
	// When provided this replaces the legacy node-only ForkRemote lookup.
	PeerURI func(node string) string
}

// allWebSocket reports whether every binding came over WebSocket (a
// browser or WebRTC softphone).
func allWebSocket(bs []Binding) bool {
	for _, b := range bs {
		if p := strings.ToUpper(b.Proto); p != "WS" && p != "WSS" {
			return false
		}
	}
	return len(bs) > 0
}

// Binding is one registered contact of an account.
type Binding struct {
	User      string    `json:"user"`
	Contact   string    `json:"contact"`
	Received  string    `json:"received"` // address it registered from
	Proto     string    `json:"proto"`
	Listener  string    `json:"listener"`
	Expires   time.Time `json:"expires"`
	CallID    string    `json:"call_id"`
	CSeq      uint32    `json:"cseq"`
	UserAgent string    `json:"user_agent,omitempty"`
	// SRTP: the phone has offered SRTP (SDES) on a call, so calls to it
	// are offered SRTP too.
	SRTP bool            `json:"srtp,omitempty"`
	flow *transport.Conn // owning local flow; never serialized or replicated
}

// NAT reports whether the phone sends from another address than its
// Contact names.
func (b *Binding) NAT() bool {
	u, err := sip.ParseURI(b.Contact)
	if err != nil {
		return true
	}
	return sip.HostPort(u.Host, u.PortOrDefault()) != b.Received
}

// New creates the function with its accounts and bindings in dataDir.
func New(env *core.Env, dataDir string) (*Accounts, error) {
	users, err := OpenUsers(dataDir + "/accounts.json")
	if err != nil {
		return nil, err
	}
	a := &Accounts{Env: env, Users: users, binds: map[string][]*Binding{}, failures: map[netip.Addr][]time.Time{}, remote: map[string]map[string][]Binding{},
		byContact: make(map[string][]*Binding), done: make(chan struct{}), snapPath: dataDir + "/accounts-bindings.json", dirty: make(chan struct{}, 1), stop: make(chan struct{})}
	_, _ = rand.Read(a.secret[:])
	// A damaged contact cache must not prevent fresh registrations.
	// Account credentials are loaded separately and remain mandatory.
	data, err := os.ReadFile(a.snapPath)
	var list []*Binding
	if err == nil {
		err = json.Unmarshal(data, &list)
	}
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && a.Env != nil && a.Log != nil {
			a.Log.Warn("account binding cache not restored", "err", err)
		}
		return a, nil
	}
	now := time.Now()
	for _, x := range list {
		if x != nil && x.Expires.After(now) && (x.Proto == "" || strings.EqualFold(x.Proto, "UDP")) {
			a.binds[x.User] = append(a.binds[x.User], x)
			a.indexBindingLocked(x)
		} else {
			a.changed() // discard expired contacts and flows lost at restart
		}
	}
	return a, nil
}

// Name implements proxy.Function.
func (a *Accounts) Name() string { return "accounts" }

// NodeConfig derives the proxy settings.
func NodeConfig(c *config.Config) proxy.NodeConfig {
	aliases := append([]string(nil), c.Accounts.Aliases...)
	if u, err := sip.ParseURI(c.Accounts.Name); err == nil {
		aliases = append(aliases, sip.HostPort(u.Host, u.PortOrDefault()))
	}
	// No 100 Trying before the caller is known: authenticate sends it.
	return proxy.NodeConfig{NoResponse: c.Timers.NoResponse.Duration, Ringing: c.Timers.Ringing.Duration, Aliases: aliases}
}

// Start runs expiry, NAT keepalives, snapshots and the account sync.
func (a *Accounts) Start() {
	a.startOnce.Do(func() {
		go a.syncLoop()
		go a.runSnapshots()
		go func() {
			sweep := time.NewTicker(10 * time.Second)
			defer sweep.Stop()
			var lastKeepalive time.Time
			for {
				select {
				case <-a.stop:
					return
				case now := <-sweep.C:
					a.expire(now)
					if ka := a.Cfg().Accounts.Keepalive.Duration; ka > 0 && now.Sub(lastKeepalive) >= ka {
						lastKeepalive = now
						a.keepalive()
					}
				}
			}
		}()
	})
}

// Debounce bursts without delaying shutdown or NAT keepalives. A failed
// publication queues a retry even if no further REGISTER arrives.
func (a *Accounts) runSnapshots() {
	defer close(a.done)
	for {
		select {
		case <-a.stop:
			a.save()
			return
		case <-a.dirty:
			select {
			case <-a.stop:
				a.save()
				return
			case <-time.After(a.snapshotDelay()):
				a.save()
			}
		}
	}
}

// Close waits for the last publication, including a pending debounce.
func (a *Accounts) Close() {
	a.once.Do(func() {
		close(a.stop)
		a.startOnce.Do(func() { close(a.done) }) // never started
		<-a.done
	})
}

func (a *Accounts) changed() {
	a.checkpoint.mark()
	select {
	case a.dirty <- struct{}{}:
	default:
	}
}

func (a *Accounts) save() {
	a.snapshotMu.Lock()
	defer a.snapshotMu.Unlock()
	// Published Binding objects are immutable. Only the pointer list is
	// captured under the lock, never the encoding, fsync or rename.
	start := a.checkpoint.start()
	list := a.liveBindings(false)
	var counter snapshotBytes
	err := statefile.Publish(a.snapPath, func(w io.Writer) error {
		counter.Writer = w
		return writeBindingArray(&counter, list)
	})
	a.checkpoint.end(start, counter.n, err)
	if err != nil {
		if a.Env != nil && a.Log != nil {
			a.Log.Warn("account binding snapshot failed", "err", err)
		}
		a.changed()
	}
}

// Keep the existing flat JSON format for backup readers and rollback.
// Encoding bounded chunks avoids keeping an additional full-file buffer
// and a second full-size copy alive for every checkpoint.
func writeBindingArray(w io.Writer, list []*Binding) error {
	if _, err := w.Write([]byte{'['}); err != nil {
		return err
	}
	for off := 0; off < len(list); off += 1024 {
		b, err := json.Marshal(list[off:min(len(list), off+1024)])
		if err != nil {
			return err
		}
		if off == 0 {
			b = b[1:]
		} else {
			b[0] = ','
		}
		if _, err := w.Write(b[:len(b)-1]); err != nil {
			return err
		}
	}
	_, err := w.Write([]byte{']'})
	return err
}

func (a *Accounts) liveBindings(udpOnly bool) []*Binding {
	a.mu.RLock()
	var list []*Binding
	if udpOnly || len(a.binds) == a.expiry.Len() {
		// Keepalives need no ordering. When every account has just one
		// binding the contiguous heap is also safe for checkpoints.
		list = slices.Clone(a.expiry.items)
	} else {
		// Restore appends contacts in file order. Preserve each account's
		// oldest-first order for MaxContacts eviction, independent of lease.
		list = make([]*Binding, 0, a.expiry.Len())
		for _, bs := range a.binds {
			list = append(list, bs...)
		}
	}
	a.mu.RUnlock()
	// Filtering and all subsequent I/O use immutable bindings.
	now := time.Now()
	return slices.DeleteFunc(list, func(b *Binding) bool {
		return (udpOnly && !strings.EqualFold(b.Proto, "UDP")) || !b.live(now)
	})
}

// keepalive sends CRLF pings (RFC 5626 §4.4.1 style) to phones behind NAT
// on UDP, so their NAT keeps the binding open for incoming calls.
func (a *Accounts) keepalive() {
	for _, b := range a.liveBindings(true) {
		if !b.NAT() {
			continue
		}
		if dst, l, ok := a.target(b); ok {
			_ = a.Node.E.TM.SendBytes(l, []byte("\r\n\r\n"), dst)
		}
	}
}

// Bindings lists the live bindings (of one account, or all).
func (a *Accounts) Bindings(user string) []Binding {
	a.mu.RLock()
	now := time.Now()
	var out []Binding
	collect := func(bs []*Binding) {
		for _, b := range bs {
			if b.live(now) {
				out = append(out, *b)
			}
		}
	}
	if user != "" {
		collect(a.binds[user])
	} else {
		for _, bs := range a.binds {
			collect(bs)
		}
	}
	a.mu.RUnlock()
	if len(out) > 1 {
		sort.Slice(out, func(i, j int) bool {
			return out[i].User < out[j].User || out[i].User == out[j].User && out[i].Contact < out[j].Contact
		})
	}
	return out
}

// ---------------------------------------------------------------- directory (core.Accounts)

// Has reports whether a number belongs to an enabled account.
func (a *Accounts) Has(number string) bool {
	u, ok := a.Users.ByNumber(number)
	return ok && u.Enabled
}

// PSTN reports whether an account may call off-net numbers.
func (a *Accounts) PSTN(number string) bool {
	allowed, _ := a.OffnetPolicy(number)
	return allowed
}

// OffnetPolicy reads permission and charging class from one immutable
// account value. A directory refresh cannot split those two decisions.
func (a *Accounts) OffnetPolicy(number string) (allowed, rated bool) {
	u, ok := a.Users.ByNumber(number)
	if !ok || !u.Enabled || !u.PSTN {
		return false, false
	}
	if u.Source == SourceSync && a.Env != nil {
		if d := a.Cfg().Accounts.Sync.MaxAge.Duration; d > 0 {
			last := a.LastSync()
			if last == nil || !last.OK || last.Skipped != 0 {
				return false, false
			}
			if age := time.Since(last.At); age < 0 || age > d {
				return false, false
			}
		}
	}
	return true, u.Rated
}

// Rated reports whether an account is flagged for rating (tas.rating.for:
// flagged).
func (a *Accounts) Rated(number string) bool {
	u, ok := a.Users.ByNumber(number)
	return ok && u.Rated
}

// Registered reports whether an account has a live binding, here or at
// another node of the cluster.
func (a *Accounts) Registered(number string) bool {
	u, ok := a.Users.ByNumber(number)
	return ok && (len(a.Bindings(u.Username)) > 0 || len(a.RemoteNodes(u.Username, nil)) > 0)
}

// SetRemote records the bindings an account has at another node (none
// removes them).
func (a *Accounts) SetRemote(node, user string, bs []Binding) {
	a.mu.Lock()
	defer a.mu.Unlock()
	m := a.remote[user]
	if len(bs) == 0 {
		if m != nil {
			delete(m, node)
			if len(m) == 0 {
				delete(a.remote, user)
			}
		}
		return
	}
	if m == nil {
		m = map[string][]Binding{}
		a.remote[user] = m
	}
	m[node] = slices.Clone(bs)
}

// RemoteNodes lists the nodes (accepted by alive, when given) where an
// account has live bindings.
func (a *Accounts) RemoteNodes(user string, alive func(string) bool) []string {
	a.mu.RLock()
	now := time.Now()
	var out []string
	for node, bs := range a.remote[user] {
		for _, b := range bs {
			if b.Expires.After(now) {
				out = append(out, node)
				break
			}
		}
	}
	a.mu.RUnlock()
	if alive != nil {
		out = slices.DeleteFunc(out, func(node string) bool { return !alive(node) })
	}
	sort.Strings(out)
	return out
}

// RemoteBindings lists the live bindings at other nodes, with each node.
func (a *Accounts) RemoteBindings() map[string][]Binding {
	a.mu.RLock()
	defer a.mu.RUnlock()
	now := time.Now()
	out := map[string][]Binding{}
	for _, m := range a.remote {
		for node, bs := range m {
			for _, b := range bs {
				if b.Expires.After(now) {
					out[node] = append(out[node], b)
				}
			}
		}
	}
	return out
}

// URI is where the S-CSCF sends calls for accounts.
func (a *Accounts) URI() string { return a.Cfg().Accounts.Name }

// ---------------------------------------------------------------- digest

func (a *Accounts) nonce() string {
	b := make([]byte, 8, 20)
	binary.BigEndian.PutUint64(b, uint64(time.Now().Unix()))
	m := hmac.New(sha256.New, a.secret[:])
	m.Write(b[:8])
	return base64.RawURLEncoding.EncodeToString(append(b, m.Sum(nil)[:12]...))
}

// nonceAge checks one of our nonces and returns its age.
func (a *Accounts) nonceAge(n string) (time.Duration, bool) {
	b, err := base64.RawURLEncoding.DecodeString(n)
	if err != nil || len(b) != 20 {
		return 0, false
	}
	m := hmac.New(sha256.New, a.secret[:])
	m.Write(b[:8])
	if !hmac.Equal(m.Sum(nil)[:12], b[8:]) {
		return 0, false
	}
	return time.Since(time.Unix(int64(binary.BigEndian.Uint64(b[:8])), 0)), true
}

// blocked reports a source that keeps failing authentication (password
// guessing): 20 failures within 5 minutes block it for 10.
func (a *Accounts) blocked(src netip.Addr, failed bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	recent := a.failures[src][:0]
	for _, t := range a.failures[src] {
		if now.Sub(t) < 10*time.Minute {
			recent = append(recent, t)
		}
	}
	if failed {
		recent = append(recent, now)
	}
	if len(recent) == 0 {
		delete(a.failures, src)
	} else {
		a.failures[src] = recent
	}
	n := 0
	for _, t := range recent {
		if now.Sub(t) < 5*time.Minute {
			n++
		}
	}
	return n >= 20
}

// authenticate checks digest credentials (Authorization for REGISTER,
// Proxy-Authorization for other requests) and challenges when they are
// missing, stale or wrong.
func (a *Accounts) authenticate(r *proxy.Request, proxyAuth bool) (User, bool) {
	cfg := a.Cfg().Accounts
	hdr, chal, code := sip.HdrAuthorization, sip.HdrWWWAuthenticate, 401
	if proxyAuth {
		hdr, chal, code = sip.HdrProxyAuthorization, sip.HdrProxyAuthenticate, 407
	}
	var src netip.Addr
	if r.In.Recv != nil {
		src = r.In.Recv.Src.Addr()
	}
	// Until the sender has proved who it is, it gets one answer and no
	// more: no retransmissions on a timer, nothing that names the
	// software. Its address may be forged, and it may be a scanner.
	r.ST.Quiet(true)
	if a.blocked(src, false) {
		r.Discard() // it has guessed too often: not another word
		return User{}, false
	}
	stale := false
	for _, v := range r.In.GetAll(hdr) {
		cred, err := sip.ParseAuth(v)
		if err != nil || !strings.EqualFold(cred.Scheme, "Digest") || cred.Get("realm") != cfg.Realm {
			continue
		}
		age, ours := a.nonceAge(cred.Get("nonce"))
		if !ours {
			continue
		}
		if age > 5*time.Minute {
			stale = true
			continue
		}
		u, ok := a.Users.Get(cred.Get("username"))
		want := ""
		if ok {
			want = sip.DigestResponse(md5.New, u.HA1, r.In.Method, cred.Get("uri"), cred.Get("nonce"), cred.Get("nc"), cred.Get("cnonce"), cred.Get("qop"), r.In.Body)
		}
		if !ok || !hmac.Equal([]byte(want), []byte(strings.ToLower(cred.Get("response")))) {
			a.blocked(src, true)
			a.Emit("accounts.auth", "accounts", cred.Get("username"), "Authentication failed from "+src.String(), nil)
			if a.strike(src, 2, "password") {
				r.Discard()
				return User{}, false
			}
			r.Reply(403, "Forbidden (wrong password)", nil)
			return User{}, false
		}
		if !u.Enabled {
			r.Reply(403, "Forbidden (account disabled)", nil)
			return User{}, false
		}
		a.pardon(src)
		r.ST.Quiet(false)
		if r.In.Method == sip.MethodInvite {
			// Known now: its phone is told the call is in hand.
			_ = r.ST.Respond(sip.NewResponse(r.In, 100, "Trying", ""))
		}
		return u, true
	}
	// No credentials of ours: every phone begins that way and answers the
	// challenge; what never answers is counted until it is banned.
	if !stale && a.strike(src, 1, "challenge") {
		r.Discard()
		return User{}, false
	}
	ch := `Digest realm="` + cfg.Realm + `", nonce="` + a.nonce() + `", qop="auth", algorithm=MD5`
	if stale {
		ch += ", stale=true"
	}
	r.Reply(code, "", []sip.Header{{Name: chal, Value: ch}})
	return User{}, false
}

// strike counts an offence by an address with the SIP guard and tells
// whether the address is banned now; pardon forgets its offences.
func (a *Accounts) strike(src netip.Addr, weight float64, reason string) bool {
	if a.Engine == nil || !src.IsValid() {
		return false
	}
	g := a.Engine.Guard.Load()
	return g != nil && g.Strike(src, weight, reason)
}

func (a *Accounts) pardon(src netip.Addr) {
	if a.Engine == nil || !src.IsValid() {
		return
	}
	if g := a.Engine.Guard.Load(); g != nil {
		g.Pardon(src)
	}
}

// ---------------------------------------------------------------- requests

// OnRequest implements proxy.Function.
func (a *Accounts) OnRequest(r *proxy.Request) {
	a.M.Requests.With("accounts", r.In.Method).Inc()
	if r.IsInDialog() {
		a.inDialog(r)
		return
	}
	switch r.In.Method {
	case sip.MethodRegister:
		a.register(r)
	case sip.MethodOptions:
		if r.Out.First(sip.HdrRoute) == "" {
			r.Reply(200, "OK", []sip.Header{{Name: sip.HdrAllow, Value: "INVITE, ACK, BYE, CANCEL, OPTIONS, UPDATE, INFO, PRACK, REFER, NOTIFY, MESSAGE, SUBSCRIBE"}})
			return
		}
		a.originating(r)
	default:
		if num := a.VerifyAccount(r.In); num != "" {
			a.terminating(r, num)
			return
		}
		if num := a.trustedCall(r); num != "" {
			// A carrier can deliver directly to a public Home Voice socket.
			// A trusted private application still uses the core media interface.
			for _, iface := range a.Cfg().Media.Builtin.Interfaces {
				if iface.Name == a.Cfg().Accounts.MediaInterface && iface.Address == r.In.Recv.Local.Addr().String() && !r.In.Recv.Loopback {
					r.ExternalUpstream = true
					break
				}
			}
			a.terminating(r, num)
			return
		}
		a.originating(r)
	}
}

// trustedCall is the account number a request from a trusted source
// (accounts.trusted) is for: "" when the source is not trusted or the
// request is not for an account's number, so it is treated as any other.
func (a *Accounts) trustedCall(r *proxy.Request) string {
	cfg := a.Cfg()
	if len(cfg.Accounts.Trusted) == 0 || r.In.Recv == nil {
		return ""
	}
	src := r.In.Recv.Src
	trusted := false
	for _, c := range cfg.Accounts.Trusted {
		if ap, err := netip.ParseAddrPort(c); err == nil {
			if ap.Addr().Unmap() == src.Addr().Unmap() && ap.Port() == src.Port() {
				trusted = true
			}
			continue
		}
		if p, err := netip.ParsePrefix(config.CIDR(c)); err == nil && p.Contains(src.Addr().Unmap()) {
			trusted = true
		}
	}
	if !trusted {
		return ""
	}
	u, err := sip.ParseURI(r.In.RequestURI)
	if err != nil {
		return ""
	}
	num, _, _ := strings.Cut(u.User, ";")
	ims := cfg.IMS
	switch {
	case strings.HasPrefix(num, "+"):
		num = num[1:]
	case ims.InternationalPrefix != "" && strings.HasPrefix(num, ims.InternationalPrefix):
		num = num[len(ims.InternationalPrefix):]
	case ims.NationalPrefix != "" && strings.HasPrefix(num, ims.NationalPrefix) && len(num) >= 9:
		num = ims.CountryCode + num[len(ims.NationalPrefix):]
	}
	if _, ok := a.Users.ByNumber(num); ok {
		return num
	}
	return ""
}

func (a *Accounts) register(r *proxy.Request) {
	cfg := a.Cfg().Accounts
	u, ok := a.authenticate(r, false)
	if !ok {
		// A challenge is not a refusal; a 403 is (wrong password, account
		// disabled, too many attempts).
		if r.Replied() == 403 {
			a.M.Registrations.With("accounts", "rejected").Inc()
		}
		return
	}
	to, toErr := r.In.ToAddr()
	from, fromErr := r.In.FromAddr()
	if toErr != nil || fromErr != nil || !a.Users.ownsRegistrationIdentity(u, to.URI.User) || !a.Users.ownsRegistrationIdentity(u, from.URI.User) {
		a.M.Registrations.With("accounts", "rejected").Inc()
		r.Reply(403, "Forbidden (the account registers its own address only)", nil)
		return
	}
	// The parser can retain slices into the complete authenticated
	// datagram. Detach these small fields before indexing a long lease.
	callID := strings.Clone(r.In.CallID())
	cseq, _, _ := r.In.CSeq()
	received := ""
	proto := "UDP"
	var flow *transport.Conn
	if r.In.Recv != nil {
		received = r.In.Recv.Src.String()
		proto = r.In.Recv.Proto
		flow, _ = r.In.Recv.Conn.(*transport.Conn)
	}
	listener := ""
	if l := r.ST.Listener(); l != nil {
		listener = l.Cfg.Name
	}
	expiresHdr := r.In.Expires()
	clamp := func(e int) int {
		switch {
		case e == 0:
			return 0
		case e < cfg.Registration.Min:
			return cfg.Registration.Min
		case e > cfg.Registration.Max:
			return cfg.Registration.Max
		}
		return e
	}
	contacts := r.In.Values(sip.HdrContact)
	// Parse and validate contact syntax outside the shared registrar lock.
	type change struct {
		uri      string
		seconds  int
		wildcard bool
	}
	updates := make([]change, 0, len(contacts))
	for _, cv := range contacts {
		c, err := sip.ParseAddr(cv)
		if err != nil {
			continue
		}
		if c.Wildcard {
			if expiresHdr == 0 {
				updates = append(updates, change{wildcard: true})
			}
			continue
		}
		exp := expiresHdr
		if v, ok := c.Param("expires"); ok {
			exp, _ = strconv.Atoi(v)
		}
		if exp < 0 {
			exp = cfg.Registration.Default
		}
		exp = clamp(exp)
		updates = append(updates, change{uri: c.URI.String(), seconds: exp})
	}
	agent := strings.Clone(r.In.Get(sip.HdrUserAgent))
	a.mu.Lock()
	bs := a.binds[u.Username]
	for _, b := range bs {
		a.unindexBindingLocked(b)
		if b.flow != nil {
			delete(a.flowUsers[b.flow], u.Username)
		}
	}
	now := time.Now()
	bs = slices.DeleteFunc(bs, func(b *Binding) bool { return !b.live(now) })
	had := len(bs)
	for _, update := range updates {
		if update.wildcard {
			bs = nil
			continue
		}
		uri, exp := update.uri, update.seconds
		keep := bs[:0]
		srtp := false
		for _, b := range bs {
			if b.Contact != uri {
				keep = append(keep, b)
			} else {
				srtp = b.SRTP
			}
		}
		bs = keep
		if exp > 0 {
			bs = append(bs, &Binding{User: u.Username, Contact: uri, Received: received, Proto: proto, Listener: listener,
				Expires: now.Add(time.Duration(exp) * time.Second), CallID: callID, CSeq: cseq, UserAgent: agent,
				SRTP: srtp, flow: flow})
		}
	}
	max := cfg.MaxContacts
	if u.MaxContacts > 0 {
		max = u.MaxContacts
	}
	if len(bs) > max {
		bs = bs[len(bs)-max:] // the newest win
	}
	if len(bs) == 0 {
		delete(a.binds, u.Username)
	} else {
		a.binds[u.Username] = bs
		for _, b := range bs {
			a.indexBindingLocked(b)
		}
	}
	// Binding objects are immutable after registration. Copy the slice
	// before releasing the lock so response formatting cannot block refreshes.
	bs = slices.Clone(bs)
	a.mu.Unlock()
	resp := r.Response(200, "OK")
	for _, b := range bs {
		resp.Add(sip.HdrContact, "<"+b.Contact+">;expires="+strconv.Itoa(int(b.Expires.Sub(now).Seconds()+0.5)))
	}
	left := len(bs)
	resp.Add(sip.HdrDate, time.Now().UTC().Format(time.RFC1123))
	r.Send(resp)
	if len(contacts) > 0 { // not a query for the current registrations
		switch {
		case left == 0:
			a.M.Registrations.With("accounts", "deregistered").Inc()
		case had == 0:
			a.M.Registrations.With("accounts", "registered").Inc()
		default:
			a.M.Registrations.With("accounts", "refreshed").Inc()
		}
	}
	if f := a.OnBindings; f != nil {
		go f(u.Username)
	}
	a.changed()
	if len(contacts) > 0 {
		a.Emit("accounts.register", "accounts", u.Username, "Registered from "+received, nil)
	}
}

// dialledURI formats the called number in the original domain, leaving
// authentication names and registered Contacts untouched. A phone may
// send a local dial string without the user=phone marker.
func (a *Accounts) dialledURI(raw string) string {
	u, err := sip.ParseURI(raw)
	if err != nil {
		return raw
	}
	if u.UserIsPhone() {
		return sip.UKIdentity(raw)
	}
	cfg := a.Cfg()
	if !u.IsSIP() || u.HasParam("user") || u.HasParam("phone-context") ||
		(!strings.EqualFold(u.Host, cfg.Accounts.Domain) && !cfg.IsHomeDomain(u.Host)) {
		return raw
	}
	if number := sip.UKNumber(u.User); number != u.User {
		u.User = number
		return u.String()
	}
	return raw
}

// coreURI turns what a phone dialled into a Request-URI for the IMS: a
// dial string becomes a number in the home domain, other addresses stay.
func (a *Accounts) coreURI(ruri string) string {
	ruri = a.dialledURI(ruri)
	u, err := sip.ParseURI(ruri)
	if err != nil || u.Scheme == "tel" {
		return ruri
	}
	user, _, _ := strings.Cut(u.User, ";")
	isDial := user != ""
	for _, c := range strings.ReplaceAll(user, "%23", "#") {
		if !(c >= '0' && c <= '9' || c == '*' || c == '#' || c == '+') {
			isDial = false
			break
		}
	}
	cfg := a.Cfg()
	if isDial || strings.EqualFold(u.Host, cfg.Accounts.Domain) {
		return "sip:" + user + "@" + cfg.IMS.Domain + ";user=phone"
	}
	return ruri
}

// phoneHeaders are removed from what phones send before it enters the IMS.
var phoneHeaders = []string{sip.HdrPAssertedIdentity, sip.HdrPPreferredIdentity, sip.HdrPServedUser, sip.HdrPChargingVector,
	sip.HdrPChargingFunctionAddresses, sip.HdrPAccessNetworkInfo, sip.HdrPAssertedService, sip.HdrProxyAuthorization, sip.HdrAuthorization,
	core.HdrAccount, hdrLocalOnly}

// hdrLocalOnly marks a call another node of the cluster forked here: ring
// this node's phones only.
const hdrLocalOnly = "X-Hyperion-Local-Phones"

// originating hands an account's request to the S-CSCF.
func (a *Accounts) originating(r *proxy.Request) {
	u, ok := a.authenticate(r, true)
	if !ok {
		return
	}
	cfg := a.Cfg()
	if u.Number == "" {
		r.Reply(403, "Forbidden (the account has no number)", nil)
		return
	}
	restricted := u.Rated && cfg.Accounts.BlockRatedForwarding
	if restricted && r.In.Method == sip.MethodRefer {
		r.Reply(403, core.ForwardingUnavailable, nil)
		return
	}
	callID := r.In.CallID()
	key := calls.Key("accounts", callID, "o")
	if r.In.Method == sip.MethodInvite {
		a.Calls.Start(&calls.Call{Key: key, CallID: callID, Function: "accounts", Leg: "orig", Caller: "+" + u.Number, Callee: a.dialledURI(r.In.RequestURI),
			FromTag: r.In.FromTag(), UE: u.Username})
		if restricted {
			a.RestrictAccountForwarding(key, r)
		}
		if core.HasSDP(r.In) && savpRe.Match(r.In.SDP()) {
			a.noteSRTP(r.In.Get(sip.HdrContact))
		}
		if !a.media(r, key, true, u.Record) {
			return
		}
	}
	t := proxy.Target{URI: a.coreURI(r.Out.RequestURI), Routes: []string{"<" + cfg.Accounts.SCSCF + ";lr;orig>"}, RecordRoute: true, RRParams: ";acc=o",
		Modify: func(m *sip.Message) {
			for _, h := range phoneHeaders {
				m.Del(h)
			}
			m.Set(sip.HdrPAssertedIdentity, "<tel:+"+u.Number+">")
			m.Set(core.HdrAccount, a.SignAccount(u.Number, callID))
		}}
	a.forward(r, t, key)
}

// terminating delivers a call for an account's number to its phones.
func (a *Accounts) terminating(r *proxy.Request, number string) {
	u, ok := a.Users.ByNumber(number)
	if !ok || !u.Enabled {
		r.Reply(404, "Not Found", nil)
		return
	}
	if r.In.Method == sip.MethodRefer && u.Rated && a.Cfg().Accounts.BlockRatedForwarding {
		r.Reply(403, core.ForwardingUnavailable, nil)
		return
	}
	bs, remote := a.CallTargets(u.Username)
	// Even a local-only fork must suppress a superseded local UDP contact.
	// It must never fork the request back out to the cluster.
	if r.In.Get(hdrLocalOnly) != "" {
		remote = nil
	} else if a.PeerURI == nil && a.ForkRemote != nil {
		remote = a.ForkRemote(u.Username)
	}
	if len(bs) == 0 && len(remote) == 0 {
		r.Reply(480, "Temporarily Unavailable (not registered)", nil)
		return
	}
	callID := r.In.CallID()
	key := calls.Key("accounts", callID, "t")
	if r.In.Method == sip.MethodInvite {
		a.Calls.Start(&calls.Call{Key: key, CallID: callID, Function: "accounts", Leg: "term", Caller: recordCaller(r.In), Callee: "+" + u.Number,
			FromTag: r.In.FromTag(), UE: u.Username})
		if u.Rated && a.Cfg().Accounts.BlockRatedForwarding {
			a.RestrictAccountForwarding(key, r)
		}
		a.calleeWebRTC.Store(key, allWebSocket(bs))
		ok := a.media(r, key, false, u.Record)
		a.calleeWebRTC.Delete(key)
		if !ok {
			return
		}
	}
	// Desk phones show From: it carries the caller's number with its '+'
	// for the phone, and is put back on the way to the network.
	var shownFrom string
	if r.In.Method == sip.MethodInvite {
		if orig, shown := a.presentCaller(r.Out); shown != "" {
			shownFrom = shown
			a.Calls.Update(key, func(c *calls.Call) { c.Data[dataFrom] = [2]string{orig, shown} })
			prev := r.OnReply
			r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
				resp.Set(sip.HdrFrom, orig)
				if prev != nil {
					return prev(b, resp)
				}
				return true
			}
		}
	}
	forked := 0
	ml := a.MediaLegOf(key)
	for i := range bs {
		b := bs[i]
		dst, l, ok := a.target(&b)
		if !ok {
			continue
		}
		secure := ml != nil && a.offerSRTP(&b)
		t := proxy.Target{URI: b.Contact, Dst: &dst, Listener: l, Data: &b, RecordRoute: true, RRParams: ";acc=t",
			Modify: func(m *sip.Message) {
				for _, h := range []string{core.HdrAccount, sip.HdrPServedUser, sip.HdrPChargingVector, sip.HdrPChargingFunctionAddresses,
					sip.HdrPAccessNetworkInfo, sip.HdrPCalledPartyID, sip.HdrPAssertedService} {
					m.Del(h)
				}
				// Phones do not do the IMS's preconditions or security
				// agreement: a handset's call would get a 420.
				sip.DropIMSExtensions(m)
				if shownFrom != "" {
					m.Set(sip.HdrFrom, shownFrom)
				}
				// A phone is outside the network: it is never given the
				// identity of a caller who withholds it (RFC 3325 §7).
				if sip.Withheld(m) {
					for _, h := range []string{sip.HdrPAssertedIdentity, sip.HdrPPreferredIdentity, "Remote-Party-ID"} {
						m.Del(h)
					}
				}
				// Phones using SRTP get an SDES offer; the others plain RTP.
				if secure && core.HasSDP(m) {
					if body, err := ml.SecureOffer(false, m.SDP()); err == nil {
						m.SetSDP(body)
					} else {
						a.Log.Warn("SRTP offer failed", "call", key, "err", err)
					}
				}
			}}
		if _, err := r.Forward(t); err == nil {
			forked++
		}
	}
	for _, uri := range remote {
		num := u.Number
		t := proxy.Target{Routes: []string{"<" + uri + ";lr>"}, RecordRoute: true, RRParams: ";acc=t",
			Modify: func(m *sip.Message) {
				m.Set(hdrLocalOnly, "1")
				m.Set(core.HdrAccount, a.SignAccount(num, m.CallID()))
			}}
		if _, err := r.Forward(t); err == nil {
			forked++
		}
	}
	if forked == 0 {
		r.Reply(480, "Temporarily Unavailable (no reachable phone)", nil)
		a.Calls.End(key, 480, "No reachable phone", "network")
		return
	}
	a.watch(r, key)
}

// target is where to send to a binding: the address and listener it
// registered from.
func (a *Accounts) target(b *Binding) (transport.Target, *transport.Listener, bool) {
	ap, err := netip.ParseAddrPort(b.Received)
	if err != nil {
		return transport.Target{}, nil, false
	}
	var l *transport.Listener
	for _, x := range a.Node.Listeners() {
		if x.Cfg.Name == b.Listener {
			l = x
		}
	}
	if l == nil {
		l = a.Node.Listener(b.Proto, ap.Addr())
	}
	if l == nil {
		return transport.Target{}, nil, false
	}
	if b.flow != nil && b.flow.Closed() {
		return transport.Target{}, nil, false
	}
	return transport.Target{Proto: strings.ToUpper(b.Proto), Addr: ap, Conn: b.flow, ExactConn: b.flow != nil}, l, true
}

// Keep the same comparison as dialog routing: user, host and defaulted
// port, ignoring URI parameters. Multiple flows may share a private Contact.
func contactKey(contact string) string {
	u, err := sip.ParseURI(contact)
	if err != nil {
		return ""
	}
	return u.User + "@" + sip.HostPort(u.Host, u.PortOrDefault())
}

// bindingFor finds the live binding a Contact URI belongs to.
func (a *Accounts) bindingFor(contact string) *Binding {
	k := contactKey(contact)
	a.mu.RLock()
	defer a.mu.RUnlock()
	now := time.Now()
	for _, b := range a.byContact[k] {
		if b.live(now) {
			x := *b
			return &x
		}
	}
	return nil
}

func (a *Accounts) forward(r *proxy.Request, t proxy.Target, key string) {
	if !r.ForwardOrFail(t) {
		if r.In.Method == sip.MethodInvite {
			a.Calls.End(key, r.Replied(), "", "network")
		}
		return
	}
	a.watch(r, key)
}

func (a *Accounts) watch(r *proxy.Request, key string) {
	if r.In.Method != sip.MethodInvite {
		return
	}
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		switch {
		case resp.StatusCode >= 180 && resp.StatusCode < 200:
			a.Calls.Early(key)
		case resp.StatusCode/100 == 2:
			a.Calls.Answer(key, resp.ToTag())
			a.keepPhoneDialog(key, r, b, resp)
			if ml := a.MediaLegOf(key); ml != nil {
				ml.Answered()
			}
		}
		if prev != nil {
			return prev(b, resp)
		}
		return true
	}
	r.OnDone = func(final *sip.Message) {
		if final == nil || final.StatusCode/100 != 2 {
			code, reason := 0, ""
			if final != nil {
				code, reason = final.StatusCode, final.Reason
			}
			a.Calls.End(key, code, reason, "network")
		}
	}
}

// media anchors the call's media at the relay (phones on one side, the
// core on the other). It replies and returns false when that fails.
func (a *Accounts) media(r *proxy.Request, key string, phoneOffers, record bool) bool {
	cfg := a.Cfg().Accounts
	if cfg.Media != "builtin" {
		return true
	}
	phone, coreSide := cfg.MediaInterface, "core"
	known := false
	if rl := a.Env.Anchor("builtin"); rl != nil {
		if r2, ok := rl.(interface{ Interfaces() []string }); ok {
			for _, n := range r2.Interfaces() {
				known = known || n == "core"
			}
		}
	}
	if !known {
		coreSide = ""
	}
	// The relay speaks SRTP with phones that use it, plays the hold
	// announcement when a phone holds the other party, and ringback while
	// the far end's early media is silent. An offer that reaches a phone
	// with no codec a desk phone takes (a VoLTE handset's AMR-WB and AMR)
	// gets G.722 and G.711 added, translated by the relay.
	srtp := cfg.SRTP != "off"
	takes := a.Takes(core.PhoneCodecs)
	o := core.MediaOptions{CallerIface: phone, CalleeIface: coreSide, Transcode: cfg.Transcode, CallerTakes: takes,
		CallerSRTP: srtp, CallerHold: true, EarlyRingback: config.On(cfg.EarlyRingback)}
	if !phoneOffers {
		if r.ExternalUpstream {
			coreSide = phone
		}
		o = core.MediaOptions{CallerIface: coreSide, CalleeIface: phone, Transcode: cfg.Transcode, CalleeTakes: takes, CalleeSRTP: srtp, CalleeHold: true}
		// Browsers (registered over WebSocket) get WebRTC media.
		if v, ok := a.calleeWebRTC.Load(key); ok && v.(bool) {
			o.CalleeWebRTC, o.CalleeSRTP = true, false
		}
	}
	o.Record = record
	ml := a.AnchorLeg("builtin", key, r.In.CallID(), r.In.FromTag(), o)
	if ml == nil {
		return true
	}
	lateOffer := !core.HasSDP(r.Out)
	if !lateOffer {
		ctx, cancel := context.WithTimeout(r.Ctx, 2*time.Second)
		body, err := ml.Pass(ctx, core.SDPOffer, true, r.In.FromTag(), r.Out.SDP())
		cancel()
		if errors.Is(err, media.ErrNoCodec) {
			r.Reply(488, "Not Acceptable Here (no codec in common)", nil)
			a.Calls.End(key, 488, "No codec in common", "network")
			return false
		}
		if errors.Is(err, media.ErrNoCrypto) {
			r.Reply(488, "Not Acceptable Here (no SRTP crypto suite in common)", nil)
			a.Calls.End(key, 488, "No SRTP crypto suite in common", "network")
			return false
		}
		r.Out.SetSDP(body)
	}
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if core.HasSDP(resp) && resp.StatusCode < 300 {
			kind := core.SDPAnswer
			if lateOffer {
				kind = core.SDPOffer
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			b, _ := ml.Pass(ctx, core.KindOf(kind, resp), false, resp.ToTag(), resp.SDP())
			resp.SetSDP(b)
			cancel()
		}
		if prev != nil {
			return prev(b, resp)
		}
		return true
	}
	return true
}

// dataFrom keeps, on a call to a phone, the caller's From as the network
// sent it and as the phone was shown it.
const dataFrom = "acc_from"

func assertedNumber(m *sip.Message) string {
	for _, v := range m.Values(sip.HdrPAssertedIdentity) {
		if pa, err := sip.ParseAddr(v); err == nil {
			if number := pa.URI.GlobalNumber(); number != "" {
				return number
			}
		}
	}
	return ""
}

// Keep the original From for the call record. An unmarked SIP user is
// a number only when the network asserted that same telephone number.
func recordCaller(m *sip.Message) string {
	from, err := m.FromAddr()
	if err != nil {
		return ""
	}
	u := &from.URI
	if number := sip.UKNumber(u.User); number != u.User && u.IsSIP() &&
		!u.HasParam("user") && !u.HasParam("phone-context") && !sip.Withheld(m) &&
		number == assertedNumber(m) {
		u.User = number
	}
	return u.String()
}

// presentCaller returns the From a phone is shown for a call: the caller's
// number with its '+' (from P-Asserted-Identity, else From) on this
// registrar's domain, with From's display name and tag; or, for a caller
// who asked for privacy, Anonymous. shown is "" when From already shows
// that, or there is no number to show.
func (a *Accounts) presentCaller(m *sip.Message) (orig, shown string) {
	from, err := m.FromAddr()
	if err != nil {
		return "", ""
	}
	if sip.Withheld(m) {
		// The caller withholds their number: the phone is shown no one.
		if anon, ok := sip.AnonymousFrom(m.Get(sip.HdrFrom)); ok {
			return m.Get(sip.HdrFrom), anon
		}
		return "", ""
	}
	if strings.Contains(strings.ToLower(from.URI.Host), "anonymous") {
		return "", ""
	}
	number := assertedNumber(m)
	if number == "" {
		number = from.URI.GlobalNumber()
	}
	if number == "" {
		return "", ""
	}
	// Some handsets show the display name ahead of the URI. Only change
	// a numeric display name when it repeats the known caller number.
	display := from.Display
	if sip.UKNumber(display) == number {
		display = number
	}
	if strings.HasPrefix(from.URI.User, number) {
		if display == from.Display {
			return "", ""
		}
		from.Display = display
		return m.Get(sip.HdrFrom), from.String()
	}
	u, err := sip.ParseURI("sip:" + number + "@" + a.Cfg().Accounts.Domain + ";user=phone")
	if err != nil {
		return "", ""
	}
	shownAddr := sip.Addr{Display: display, URI: u, Params: from.Params}
	return m.Get(sip.HdrFrom), shownAddr.String()
}

// savpRe finds an SRTP (SDES) media line in an SDP body.
var savpRe = regexp.MustCompile(`(?m)^m=\S+ \d+ RTP/SAVPF? `)

// offerSRTP tells whether calls to a binding are offered SRTP.
func (a *Accounts) offerSRTP(b *Binding) bool {
	switch a.Cfg().Accounts.SRTP {
	case "always":
		return true
	case "off":
		return false
	}
	return b.SRTP || strings.EqualFold(b.Proto, "TLS")
}

// noteSRTP remembers that the phone at a Contact offers SRTP.
func (a *Accounts) noteSRTP(contact string) {
	c, err := sip.ParseAddr(contact)
	if err != nil {
		return
	}
	b := a.bindingFor(c.URI.String())
	if b == nil || b.SRTP {
		return
	}
	a.mu.Lock()
	for i, x := range a.binds[b.User] {
		if x.Contact == b.Contact && !x.SRTP {
			// Snapshots and keepalives may still hold the old pointer.
			next := *x
			next.SRTP = true
			a.unindexBindingLocked(x)
			a.binds[b.User][i] = &next
			a.indexBindingLocked(&next)
		}
	}
	a.mu.Unlock()
	a.changed()
}

// inDialog relays a subsequent request: to the phone's registered address
// when it is for a phone, along the route set otherwise, with its SDP
// through the call's media anchor.
func (a *Accounts) inDialog(r *proxy.Request) {
	blocked := a.AccountCallForwardingBlocked(r.In.CallID())
	if blocked && r.In.Method == sip.MethodRefer {
		r.Reply(403, core.ForwardingUnavailable, nil)
		return
	}
	if blocked && r.In.Method == sip.MethodInvite {
		core.BlockAccountRedirects(r)
	}
	leg := ""
	for _, p := range r.PoppedRoutes {
		if v, ok := p.URI.Param("acc"); ok {
			leg = v
		}
	}
	if leg == "" && r.Out.First(sip.HdrRoute) == "" {
		r.Reply(481, "Call/Transaction Does Not Exist", nil)
		return
	}
	key := calls.Key("accounts", r.In.CallID(), leg)
	t := a.dialogTarget(r.Out, leg)
	if c, ok := a.Calls.Get(key); ok {
		if pair, ok := c.Data[dataFrom].([2]string); ok {
			// The caller's identity as the phone knows it, and as the
			// network does.
			fromCaller := core.FromCaller(r.In, c.FromTag)
			if fromCaller {
				r.Out.Set(sip.HdrFrom, pair[1])
			} else {
				r.Out.Set(sip.HdrTo, pair[0])
			}
			prev := r.OnReply
			r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
				if fromCaller {
					resp.Set(sip.HdrFrom, pair[0])
				} else {
					resp.Set(sip.HdrTo, pair[1])
				}
				if prev != nil {
					return prev(b, resp)
				}
				return true
			}
		}
		if ml := a.MediaLegOf(key).ForDialog(r); ml != nil && r.In.Method != sip.MethodBye && r.In.Method != sip.MethodCancel {
			fromCaller := core.FromCaller(r.In, c.FromTag)
			if core.HasSDP(r.Out) {
				ctx, cancel := context.WithTimeout(r.Ctx, 2*time.Second)
				b, err := ml.Pass(ctx, core.SDPAuto, fromCaller, r.In.FromTag(), r.Out.SDP())
				cancel()
				if err != nil && ml.RefuseFailedChange(r, r.In) {
					return
				}
				r.Out.SetSDP(b)
			}
			prev := r.OnReply
			r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
				if core.HasSDP(resp) && resp.StatusCode < 300 {
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					b, err := ml.Pass(ctx, core.KindOf(core.SDPAuto, resp), !fromCaller, resp.ToTag(), resp.SDP())
					cancel()
					if err != nil && ml.RefuseFailedChange(r, resp) {
						return false
					}
					resp.SetSDP(b)
				}
				if prev != nil {
					return prev(b, resp)
				}
				return true
			}
		}
		a.DialogSeen([]string{key}, r.In, r.Out)
	}
	if r.In.Method == sip.MethodBye {
		r.OnDone = func(*sip.Message) { a.Calls.End(key, 200, "", "party") }
	}
	r.ForwardOrFail(t)
}

// OnAck implements proxy.Function: an ACK for a phone goes to its
// registered address; an ACK with SDP answers a late offer.
func (a *Accounts) OnAck(ack *proxy.Ack) {
	leg, _ := ack.PoppedParam("acc")
	t := a.dialogTarget(ack.Out, leg)
	for _, p := range ack.PoppedRoutes {
		if leg, ok := p.URI.Param("acc"); ok && leg == "t" {
			if c, ok := a.Calls.Get(calls.Key("accounts", ack.In.CallID(), leg)); ok {
				if pair, ok := c.Data[dataFrom].([2]string); ok && core.FromCaller(ack.In, c.FromTag) {
					ack.Out.Set(sip.HdrFrom, pair[1])
				}
			}
		}
	}
	if core.HasSDP(ack.Out) {
		for _, p := range ack.PoppedRoutes {
			if leg, ok := p.URI.Param("acc"); ok {
				key := calls.Key("accounts", ack.In.CallID(), leg)
				if c, ok := a.Calls.Get(key); ok {
					if ml := a.MediaLegOf(key); ml != nil {
						ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
						b, _ := ml.Pass(ctx, core.SDPAnswer, core.FromCaller(ack.In, c.FromTag), ack.In.FromTag(), ack.Out.SDP())
						ack.Out.SetSDP(b)
						cancel()
					}
				}
			}
		}
	}
	_ = ack.Forward(t)
}

// EndCall cuts off an account's answered call.
func (a *Accounts) EndCall(key string, rel core.Release, wait time.Duration) (caller, callee int, ok bool) {
	return a.EndCallFrom(a.Node, key, rel, wait)
}
