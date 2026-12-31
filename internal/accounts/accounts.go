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
	"encoding/json"
	"errors"
	"io"
	"log/slog"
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
	"lodestarnetworks.co.uk/hyperion-ims/internal/metrics"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/statefile"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// Accounts is the SIP accounts function.
type Accounts struct {
	releaseHooks atomic.Pointer[ReleaseHooks]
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
	// anchorMu makes the requests of one call leg (forks.go) share one
	// media anchor.
	anchorMu sync.Mutex
	// ForkRemote lists the other nodes of a cluster holding phones of a
	// user (their accounts function's URI), whose phones ring as well.
	ForkRemote func(user string) []string
	// PeerURI resolves a live peer's accounts endpoint for per-contact routing.
	// When provided this replaces the legacy node-only ForkRemote lookup.
	PeerURI func(node string) string

	nonces nonceTable // Digest nonces answered, with their counts

	// subs holds the subscription dialogs relayed (subscriptions.go), and
	// hostAddrs this host's addresses, which no relayed request goes to
	// but at a SIP listener (hops.go).
	subs      subscriptions
	hostAddrs hostAddrs
	ended     endedCalls // what ACKs of calls that are over go by
	// refused counts the subsequent requests and ACKs not relayed, by
	// kind and reason (dialog_target.go).
	refused *metrics.Vec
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
	// The nonce the REGISTER that made the binding answered, and when the
	// binding was made; not serialized or replicated either (a nonce is
	// good only on the node that made it).
	nonce  string
	stored time.Time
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
	if env != nil && env.M != nil && env.M.Reg != nil {
		a.refused = env.M.Reg.Vec("ims_accounts_dialog_refused_total",
			"Subsequent requests and ACKs the SIP accounts function did not relay, and responses whose dialog it did not keep, by kind (request, ack, response) and reason (no_dialog, sender, next_hop, unreachable, capped)",
			"kind", "reason")
		a.subs.capped = env.M.Reg.Vec("ims_accounts_subscriptions_capped_total",
			"Subscriptions the SIP accounts function refused (503) or forgot at its bounds (accounts.subscriptions), by leg (o: its phones' own, t: towards them), bound (account, total) and action (refused, evicted: one no 2xx had accepted yet, or on leg o the account's own ending soonest)",
			"leg", "bound", "action")
		env.M.Reg.Gauge("ims_accounts_subscriptions", "Subscription dialogs the SIP accounts function keeps a record of (accounts.subscriptions.max bounds them)",
			func() float64 { return float64(a.subs.len()) })
	}
	a.subs.limits = func() (int, int) {
		if a.Env == nil {
			return 0, 0 // the defaults
		}
		return a.Cfg().Accounts.Subscriptions.Limits()
	}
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

// ownHost reports whether a URI names this node: the accounts domain, the
// network's home domain, or an address or alias of its listeners.
func (a *Accounts) ownHost(u *sip.URI) bool {
	cfg := a.Cfg()
	return strings.EqualFold(u.Host, cfg.Accounts.Domain) || cfg.IsHomeDomain(u.Host) || (a.Node != nil && a.Node.IsLocal(u))
}

// NodeConfig derives the proxy settings.
func NodeConfig(c *config.Config) proxy.NodeConfig {
	aliases := append([]string(nil), c.Accounts.Aliases...)
	if u, err := sip.ParseURI(c.Accounts.Name); err == nil {
		aliases = append(aliases, sip.HostPort(u.Host, u.PortOrDefault()))
	}
	// No 100 Trying before the caller is known: authenticate sends it.
	return proxy.NodeConfig{NoResponse: c.Timers.NoResponse.Duration, Ringing: c.Timers.Ringing.Duration, Aliases: aliases}
}

// logger is the function's logger for recovered panics (nil, slog's
// default, without an environment).
func (a *Accounts) logger() *slog.Logger {
	if a.Env == nil {
		return nil
	}
	return a.Log
}

// Start runs expiry, NAT keepalives, snapshots and the account sync. A
// panic in one round of any of them is logged and counted, and the next
// round goes on.
func (a *Accounts) Start() {
	a.startOnce.Do(func() {
		log := a.logger()
		safe.Go(log, "accounts sync loop", a.syncLoop)
		safe.Go(log, "accounts snapshot loop", a.runSnapshots)
		safe.Go(log, "accounts sweep loop", func() {
			sweep := time.NewTicker(10 * time.Second)
			defer sweep.Stop()
			var lastKeepalive time.Time
			for {
				select {
				case <-a.stop:
					return
				case now := <-sweep.C:
					a.sweep(now, &lastKeepalive)
				}
			}
		})
	})
}

// sweep is one round of the sweep: the bindings and subscriptions that
// expired go, and the phones behind NAT get their keepalives when due.
// Each runs on its own: a panic in one is logged and counted, and the
// others, and the next round, go on.
func (a *Accounts) sweep(now time.Time, lastKeepalive *time.Time) {
	log := a.logger()
	safe.Run(log, "accounts expiry", func() { a.expire(now) })
	safe.Run(log, "accounts subscription expiry", func() { a.subs.sweep(now) })
	safe.Run(log, "accounts keepalive", func() {
		if ka := a.Cfg().Accounts.Keepalive.Duration; ka > 0 && now.Sub(*lastKeepalive) >= ka {
			*lastKeepalive = now
			a.keepalive()
		}
	})
}

// Debounce bursts without delaying shutdown or NAT keepalives. A failed
// publication queues a retry even if no further REGISTER arrives. A panic
// in one publication is logged and counted, and the next goes on.
func (a *Accounts) runSnapshots() {
	defer close(a.done)
	save := func() { safe.Run(a.logger(), "accounts snapshot", a.save) }
	for {
		select {
		case <-a.stop:
			save()
			return
		case <-a.dirty:
			select {
			case <-a.stop:
				save()
				return
			case <-time.After(a.snapshotDelay()):
				save()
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
	// The registrar's lock is let go by a deferred call: a panic while
	// the bindings are walked must not leave it held (a cluster member
	// publishes an account's bindings on a recovered goroutine).
	out := func() (out []Binding) {
		a.mu.RLock()
		defer a.mu.RUnlock()
		now := time.Now()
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
		return out
	}()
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
	u, _, ok := a.authenticateNonce(r, proxyAuth)
	return u, ok
}

// usedNonce is the nonce a request was authenticated with, and when it
// was made.
type usedNonce struct {
	nonce  string
	issued time.Time
}

// newSequence reports whether a REGISTER authenticated with n begins a
// new CSeq sequence for the Call-ID of binding b. RFC 3261 §10.3 wants a
// REGISTER under a binding's Call-ID to have a higher CSeq, so that one
// delayed in the network changes nothing. A phone that restarts with the
// same Call-ID (one made from its MAC address, say) counts from 1 again,
// though; it answers a new challenge first, and its nonce was made after
// the binding was. One delayed in the network answered the nonce of the
// binding's REGISTER, or an older one. Nonce times are in whole seconds.
func (n usedNonce) newSequence(b *Binding) bool {
	return n.nonce != b.nonce && !n.issued.Before(b.stored.Truncate(time.Second))
}

// authenticateNonce is authenticate, and tells which nonce the request
// answered.
func (a *Accounts) authenticateNonce(r *proxy.Request, proxyAuth bool) (User, usedNonce, bool) {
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
		return User{}, usedNonce{}, false
	}
	stale := false
	for _, v := range r.In.GetAll(hdr) {
		cred, err := sip.ParseAuth(v)
		if err != nil || !strings.EqualFold(cred.Scheme, "Digest") || cred.Get("realm") != cfg.Realm {
			continue
		}
		nonce := cred.Get("nonce")
		issued, sameSource, ours := a.checkNonce(nonce, src)
		if !ours {
			continue
		}
		if time.Since(issued) > nonceLifetime || !sameSource {
			stale = true
			continue
		}
		// With qop the answer carries a nonce count and the phone's own
		// nonce (RFC 2617 §3.2.2); an answer without either is not one.
		qop := cred.Get("qop")
		nc, counted := nonceCount(cred.Get("nc"))
		switch {
		case qop == "":
		case (strings.EqualFold(qop, "auth") || strings.EqualFold(qop, "auth-int")) && counted && cred.Get("cnonce") != "":
		default:
			continue
		}
		u, ok := a.Users.Get(cred.Get("username"))
		want := ""
		if ok {
			want = sip.DigestResponse(md5.New, u.HA1, r.In.Method, cred.Get("uri"), nonce, cred.Get("nc"), cred.Get("cnonce"), qop, r.In.Body)
		}
		if !ok || !hmac.Equal([]byte(want), []byte(strings.ToLower(cred.Get("response")))) {
			a.blocked(src, true)
			a.Emit("accounts.auth", "accounts", cred.Get("username"), "Authentication failed from "+src.String(), nil)
			if a.strike(src, 2, "password") {
				r.Discard()
				return User{}, usedNonce{}, false
			}
			r.Reply(403, "Forbidden (wrong password)", nil)
			return User{}, usedNonce{}, false
		}
		// The answer is right; it must also be for this request, and new.
		// A phone that gets the uri wrong is refused but not counted
		// against: it knows the password, and its address may be shared.
		if !sameTarget(cred.Get("uri"), r.In.RequestURI, a.ownHost) {
			a.Emit("accounts.auth", "accounts", u.Username, "Credentials for another request from "+src.String()+" (Authorization uri is not the Request-URI)", nil)
			r.Reply(400, "Bad Request (credentials for another Request-URI)", nil)
			return User{}, usedNonce{}, false
		}
		if !a.nonces.accept(nonce, issued.Add(nonceLifetime), qop != "", nc, time.Now()) {
			// Sent before: a phone that reuses a count answers a new
			// challenge at once (stale=true); a copy cannot.
			stale = true
			continue
		}
		if !u.Enabled {
			r.Reply(403, "Forbidden (account disabled)", nil)
			return User{}, usedNonce{}, false
		}
		a.pardon(src)
		r.ST.Quiet(false)
		if r.In.Method == sip.MethodInvite {
			// Known now: its phone is told the call is in hand.
			_ = r.ST.Respond(sip.NewResponse(r.In, 100, "Trying", ""))
		}
		return u, usedNonce{nonce, issued}, true
	}
	// No credentials of ours: every phone begins that way and answers the
	// challenge; what never answers is counted until it is banned.
	if !stale && a.strike(src, 1, "challenge") {
		r.Discard()
		return User{}, usedNonce{}, false
	}
	ch := `Digest realm="` + cfg.Realm + `", nonce="` + a.nonce(src) + `", qop="auth", algorithm=MD5`
	if stale {
		ch += ", stale=true"
	}
	r.Reply(code, "", []sip.Header{{Name: chal, Value: ch}})
	return User{}, usedNonce{}, false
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

// trustedSource reports whether a request came from a trusted source
// (accounts.trusted): an address, a prefix, or one address and port.
func (a *Accounts) trustedSource(src netip.AddrPort) bool {
	for _, c := range a.Cfg().Accounts.Trusted {
		if ap, err := netip.ParseAddrPort(c); err == nil {
			if ap.Addr().Unmap() == src.Addr().Unmap() && ap.Port() == src.Port() {
				return true
			}
			continue
		}
		if p, err := netip.ParsePrefix(config.CIDR(c)); err == nil && p.Contains(src.Addr().Unmap()) {
			return true
		}
	}
	return false
}

// trustedCall is the account number a request from a trusted source
// (accounts.trusted) is for: "" when the source is not trusted or the
// request is not for an account's number, so it is treated as any other.
func (a *Accounts) trustedCall(r *proxy.Request) string {
	cfg := a.Cfg()
	if len(cfg.Accounts.Trusted) == 0 || r.In.Recv == nil || !a.trustedSource(r.In.Recv.Src) {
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
	u, used, ok := a.authenticateNonce(r, false)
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
	used.nonce = strings.Clone(used.nonce)
	// The registrar's lock is let go by a deferred call: a panic while the
	// bindings change (contactKey parses their Contact URIs) ends this
	// REGISTER only, and must not leave every later registration, binding
	// lookup and call to an account waiting on the lock.
	var now time.Time
	bs, had, stale := func() ([]*Binding, int, bool) {
		a.mu.Lock()
		defer a.mu.Unlock()
		bs := a.binds[u.Username]
		now = time.Now()
		// A contact bound under this Call-ID changes only with a higher CSeq
		// (RFC 3261 §10.3 steps 6 and 7), so a REGISTER sent again, by the
		// network or by whoever copied it, changes nothing; one answering a
		// new challenge begins a new sequence (newSequence).
		for _, b := range bs {
			if !b.live(now) || b.CallID != callID || cseq > b.CSeq || used.newSequence(b) {
				continue
			}
			for _, update := range updates {
				if update.wildcard || update.uri == b.Contact {
					return nil, 0, true
				}
			}
		}
		for _, b := range bs {
			a.unindexBindingLocked(b)
			if b.flow != nil {
				delete(a.flowUsers[b.flow], u.Username)
			}
		}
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
					SRTP: srtp, flow: flow, nonce: used.nonce, stored: now})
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
		return slices.Clone(bs), had, false
	}()
	if stale {
		a.M.Registrations.With("accounts", "rejected").Inc()
		r.Reply(400, "Invalid CSeq number", nil)
		return
	}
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
		user := u.Username
		safe.Go(a.logger(), "accounts bindings callback", func() { f(user) })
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
	core.HdrAccount, core.HdrExit, hdrLocalOnly}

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
	// The dialogs the request sets up, with the phone as their caller: only
	// their parties' subsequent requests are relayed (inDialog).
	var ds *dialogSet
	if invite := r.In.Method == sip.MethodInvite; invite || subscribes(r.In.Method) {
		ds = newDialogSet("o", callID, r.In.FromTag(), u.Username, invite, a.phoneFrom(r, u.Username))
	}
	if r.In.Method == sip.MethodInvite {
		if !a.joinLeg(r, func() *calls.Call {
			return &calls.Call{Key: key, CallID: callID, Function: "accounts", Leg: "orig", Caller: "+" + u.Number, Callee: a.dialledURI(r.In.RequestURI),
				FromTag: r.In.FromTag(), UE: u.Username}
		}) {
			return
		}
		ds = a.keepDialogs(key, ds)
		if restricted {
			a.RestrictAccountForwarding(key, r)
		}
		if core.HasSDP(r.In) && savpRe.Match(r.In.SDP()) {
			a.noteSRTP(r.In.Get(sip.HdrContact))
		}
		if !a.media(r, key, true, u.Record, false) {
			return
		}
	} else if ds != nil && !a.subscribe(r, ds) {
		return
	}
	t := proxy.Target{URI: a.coreURI(r.Out.RequestURI), Routes: []string{"<" + cfg.Accounts.SCSCF + ";lr;orig>"}, RecordRoute: true, RRParams: ";acc=o",
		Modify: func(m *sip.Message) {
			for _, h := range phoneHeaders {
				m.Del(h)
			}
			m.Set(sip.HdrPAssertedIdentity, "<tel:+"+u.Number+">")
			m.Set(core.HdrAccount, a.SignAccount(u.Number, callID))
		}}
	a.forward(r, t, key, ds)
}

// terminating delivers a call for an account's number to its phones.
//
// A REFER outside a dialog never reaches them: nothing in the network
// sends one to a phone, and a phone that acted on it would call whoever
// its sender named, in its account's name (the "click to dial" of desk
// phones). It is refused alike for every number, whatever the account
// and its settings (whether its rated calls may be forwarded), so that
// the reply tells its sender nothing of the account.
func (a *Accounts) terminating(r *proxy.Request, number string) {
	if r.In.Method == sip.MethodRefer {
		r.Reply(403, "Forbidden", nil)
		return
	}
	u, ok := a.Users.ByNumber(number)
	if !ok || !u.Enabled {
		r.Reply(404, "Not Found", nil)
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
	// The dialogs the request sets up, with the network as their caller:
	// only their parties' subsequent requests are relayed (inDialog).
	var ds *dialogSet
	if invite := r.In.Method == sip.MethodInvite; invite || subscribes(r.In.Method) {
		ds = newDialogSet("t", callID, r.In.FromTag(), u.Username, invite, a.networkSide(r.In, r.In.Values(sip.HdrRecordRoute)))
	}
	if r.In.Method == sip.MethodInvite {
		// A call the network forked to several accounts arrives once for
		// each, on one leg (forks.go).
		if !a.joinLeg(r, func() *calls.Call {
			return &calls.Call{Key: key, CallID: callID, Function: "accounts", Leg: "term", Caller: recordCaller(r.In), Callee: "+" + u.Number,
				FromTag: r.In.FromTag(), UE: u.Username}
		}) {
			return
		}
		ds = a.keepDialogs(key, ds)
		if u.Rated && a.Cfg().Accounts.BlockRatedForwarding {
			a.RestrictAccountForwarding(key, r)
		}
		if !a.media(r, key, false, u.Record, allWebSocket(bs)) {
			return
		}
	} else if ds != nil && !a.subscribe(r, ds) {
		return
	}
	// Desk phones show From: it carries the caller's number with its '+'
	// for the phone, and is put back on the way to the network.
	var shownFrom string
	if r.In.Method == sip.MethodInvite {
		if orig, shown := a.presentCaller(r.Out); shown != "" {
			shownFrom = shown
			a.Calls.Update(key, func(c *calls.Call) { c.Data[dataFrom] = [2]string{orig, shown} })
			ds.show(shown)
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
				for _, h := range []string{core.HdrAccount, core.HdrExit, sip.HdrPServedUser, sip.HdrPChargingVector, sip.HdrPChargingFunctionAddresses,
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
		if r.In.Method == sip.MethodInvite {
			a.leaveLeg(key, 480, "No reachable phone", "network")
		}
		return
	}
	if r.In.Method == sip.MethodInvite {
		number, user := "+"+u.Number, u.Username
		prev := r.OnReply
		r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
			if resp.StatusCode/100 == 2 {
				a.answeredBy(key, resp, number, user)
			}
			if prev != nil {
				return prev(b, resp)
			}
			return true
		}
	}
	a.watch(r, key, ds)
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

func (a *Accounts) forward(r *proxy.Request, t proxy.Target, key string, ds *dialogSet) {
	if !r.ForwardOrFail(t) {
		if r.In.Method == sip.MethodInvite {
			a.leaveLeg(key, r.Replied(), "", "network")
		}
		return
	}
	a.watch(r, key, ds)
}

// watch follows a call's answers: the early and confirmed dialogs they set
// up (ds, by the callee's tag), and the call's progress, until the request
// leaves the leg (forks.go).
func (a *Accounts) watch(r *proxy.Request, key string, ds *dialogSet) {
	if r.In.Method != sip.MethodInvite {
		return
	}
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if resp.StatusCode > 100 && resp.StatusCode < 300 {
			a.noteAnswer(ds, b, resp)
		}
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
		code, reason := 0, ""
		if final != nil {
			code, reason = final.StatusCode, final.Reason
		}
		a.leaveLeg(key, code, reason, "network")
	}
}

// media anchors the call's media at the relay (phones on one side, the
// core on the other); webRTC: the phones called are all browsers. It
// replies and returns false when that fails.
func (a *Accounts) media(r *proxy.Request, key string, phoneOffers, record, webRTC bool) bool {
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
		if webRTC {
			o.CalleeWebRTC, o.CalleeSRTP = true, false
		}
	}
	o.Record = record
	// The forks of a call share the anchor the first set up, with its
	// settings: the offer passes through it once for them all (passOffer),
	// and the answer of the phone that takes the call is what the anchor
	// carries on with.
	// The lock is let go by a deferred call: a panic while the anchor is
	// set up must not leave it held, for every call's media after.
	ml, fm := func() (*core.MediaLeg, *forkMedia) {
		a.anchorMu.Lock()
		defer a.anchorMu.Unlock()
		ml := a.MediaLegOf(key)
		if ml == nil {
			ml = a.AnchorLeg("builtin", key, r.In.CallID(), r.In.FromTag(), o)
		}
		return ml, a.forkMediaOf(key)
	}()
	if ml == nil {
		return true
	}
	lateOffer := !core.HasSDP(r.Out)
	if !lateOffer {
		// The offer's writer is the caller: the phone, the core, or a
		// trusted carrier. A phone behind NAT sends its media from where
		// its INVITE came from, whatever its SDP says.
		ctx, cancel := context.WithTimeout(r.Ctx, 2*time.Second)
		body, err := fm.passOffer(r.Out.SDP(), func(offer []byte) ([]byte, error) {
			return ml.PassFrom(ctx, core.SDPOffer, true, r.In.FromTag(), offer, a.SignalOf(r.In))
		})
		cancel()
		if errors.Is(err, media.ErrNoCodec) {
			r.Reply(488, "Not Acceptable Here (no codec in common)", nil)
			a.leaveLeg(key, 488, "No codec in common", "network")
			return false
		}
		if errors.Is(err, media.ErrNoCrypto) {
			r.Reply(488, "Not Acceptable Here (no SRTP crypto suite in common)", nil)
			a.leaveLeg(key, 488, "No SRTP crypto suite in common", "network")
			return false
		}
		if core.TooLarge(err) {
			r.Reply(488, core.TooLargeReason, nil)
			a.leaveLeg(key, 488, "Session description too large", "network")
			return false
		}
		if err != nil {
			ml.Unanchored(err)
		}
		r.Out.SetSDP(body)
	}
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		switch {
		case core.HasSDP(resp) && resp.StatusCode < 300:
			a.answerMedia(key, ml, fm, resp, lateOffer)
		case resp.StatusCode/100 == 2 && !lateOffer:
			a.reanswer(key, ml, fm, resp)
		}
		if prev != nil {
			return prev(b, resp)
		}
		return true
	}
	return true
}

// answerMedia passes the session description of a response to a call's
// INVITE (resp) through the leg's anchor: the callee's answer, or its
// offer when the INVITE had none (lateOffer).
//
// Once the leg is answered, the anchor carries on with the dialog that
// answered it, and a response in another dialog does not reach it: the
// 2xx of a fork that answered at the same time (it crossed the CANCEL,
// and the forking proxy forwards every 2xx, RFC 3261 §16.7), or a late
// provisional response of one. Passed as an answer, it would move the
// anchor's callee side to that fork's phone, and the call kept would lose
// its audio. Nor does the caller get it as it came, with where that phone
// (or the far end) is. A 2xx to the caller's offer is given the answer
// the caller was given in the dialog that answered: the relay's address,
// where the caller's media goes anyway, so that the caller can
// acknowledge that dialog and end it with a BYE (RFC 3261 §13.2.2.4). It
// goes on with no session description when that answer is still on its
// way in another fork's transaction, or when the 2xx carries the callee's
// offer (the INVITE had none): the caller then has nothing to answer, and
// ends the dialog all the same. A provisional response loses its
// description too. Later offers and answers in that dialog are refused
// (inDialog, ackAnswer).
//
// The forks pass their descriptions through the anchor one at a time
// (the forks' lock), and the dialog that answered is looked up under that
// lock: otherwise a fork's description could pass as the leg is answered
// in another dialog, and move the anchor after that dialog's own answer
// (reanswer).
func (a *Accounts) answerMedia(key string, ml *core.MediaLeg, fm *forkMedia, resp *sip.Message, lateOffer bool) {
	tag := resp.ToTag()
	defer fm.lock()()
	if answered, ok := a.answeredTag(key); ok && tag != answered {
		var body []byte
		if !lateOffer && resp.StatusCode/100 == 2 {
			body = fm.answerIn(answered)
		}
		if body == nil {
			dropSDP(resp)
		} else {
			resp.SetSDP(body)
		}
		return
	}
	kind := core.SDPAnswer
	if lateOffer {
		kind = core.SDPOffer
	}
	// From the callee: a phone answers from where it registered, the core
	// in memory or from one of its nodes.
	own := resp.SDP()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	body, err := ml.PassFrom(ctx, core.KindOf(kind, resp), false, tag, own, a.SignalOf(resp))
	cancel()
	given := body
	if err != nil {
		ml.Unanchored(err)
		given, own = nil, nil
	}
	if lateOffer || resp.StatusCode >= 200 {
		own = nil // only an early answer is taken again
	}
	fm.passed(tag, given, own)
	if resp.StatusCode/100 == 2 {
		fm.answered()
	}
	resp.SetSDP(body)
}

// reanswer is for a 2xx with no session description (resp) to a call's
// INVITE that carried an offer: in the dialog the leg goes on in, the
// callee gave its answer in a reliable provisional response (RFC 3262
// §5), which its 2xx need not repeat (RFC 3261 §13.3.1.4). When the
// anchor took another fork's description after that one (its early
// answer, or one of an offer and answer in its dialog), it still sends the
// call's media to that fork's phone (or the far end that wrote it): the
// callee's own answer passes the anchor again, its latest (retake).
func (a *Accounts) reanswer(key string, ml *core.MediaLeg, fm *forkMedia, resp *sip.Message) {
	tag := resp.ToTag()
	defer fm.lock()()
	if answered, ok := a.answeredTag(key); !ok || tag != answered {
		return
	}
	own := fm.retake(tag)
	fm.answered()
	if own == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, err := ml.PassFrom(ctx, core.SDPAnswer, false, tag, own, a.SignalOf(resp))
	cancel()
	if err != nil {
		ml.Unanchored(err)
	}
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
	// The registrar's lock is let go by a deferred call: a panic while the
	// binding is replaced (contactKey parses its Contact URI) ends this
	// request only, and must not leave the lock held.
	func() {
		a.mu.Lock()
		defer a.mu.Unlock()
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
	}()
	a.changed()
}

// passFrom passes a session description of a call's dialog through the
// call's anchor (core.MediaLeg.PassFrom). A test makes it panic, as a
// fault in the relay would.
var passFrom = (*core.MediaLeg).PassFrom

// inDialog relays a subsequent request in a dialog this function set up,
// from a party of it, to the other party (dialog_target.go): to a phone on
// its own flow, to the network along the dialog's route set, with its SDP
// through the call's media anchor. A request in no such dialog is answered
// 481, one from anyone else 403. A BYE from a party ends its call however
// it is answered, but for one that ends the dialog of a fork that answered
// after another (carriesLeg).
//
// The records of dialogs live in memory only: after a restart a BYE for a
// call set up before it is in no dialog, answered 481 (and counted, reason
// no_dialog) and not relayed. Relaying it without a record would hand the
// S-CSCF, whose own records went with the same restart, a route set and
// Request-URI the phone wrote, as a request from the core. The far end
// releases the call by its own media or session timers.
func (a *Accounts) inDialog(r *proxy.Request) {
	blocked := a.AccountCallForwardingBlocked(r.In.CallID())
	if blocked && r.In.Method == sip.MethodInvite {
		core.BlockAccountRedirects(r)
	}
	// The leg of the Route entry this function wrote, which a request
	// addressed to this node itself, with no Route, does not have.
	leg, ok := legOf(r.PoppedRoutes)
	var ds *dialogSet
	if ok {
		ds = a.dialogOf(leg, r.In)
	}
	if ds == nil {
		if ok && a.recoverRelease(r, leg) {
			return
		}
		a.refuse("request", refusedNoDialog, r.In)
		r.Reply(481, "Call/Transaction Does Not Exist", nil)
		return
	}
	from, to, toCallee, known := ds.ends(r.In.FromTag(), r.In.ToTag())
	if !known {
		p, why := a.notifier(r, ds, toCallee)
		if why != "" {
			a.refuse("request", why, r.In)
			r.Reply(481, "Call/Transaction Does Not Exist", nil)
			return
		}
		from = p
	}
	if !a.sentBy(from, r.In) {
		a.refuse("request", refusedSender, r.In)
		r.Reply(403, "Forbidden (not a party of this dialog)", nil)
		return
	}
	// A REFER in a call whose rated calls may not be forwarded is refused
	// once its sender is known to be a party of the call: anyone else is
	// refused above, as in any account's call, and learns nothing of the
	// account from the reply.
	if blocked && r.In.Method == sip.MethodRefer {
		r.Reply(403, a.blockedReferReason(r, from), nil)
		return
	}
	a.vouchTransfer(r.Out, ds, from, to)
	key := calls.Key("accounts", r.In.CallID(), leg)
	// A BYE in a call (not in a subscription's dialog with the same
	// Call-ID) ends it, but for one in the dialog of a fork that answered
	// after another (carriesLeg), which ends that dialog only. No session
	// description of such a dialog reaches the call's anchor, where it
	// would move the media of the call kept to that fork's phone
	// (answerMedia), or the other party, who would learn where that phone
	// is. An offer there, or a request whose response could make one (an
	// INVITE or UPDATE), is refused. A BYE ends the dialog whatever it
	// carries (RFC 3261 §15.1.1): it goes on without its description.
	// Other requests go on, and their responses lose theirs (a 200 to an
	// OPTIONS may carry one, RFC 3261 §11.2).
	inLeg := !ds.call || a.carriesLeg(key, r.In, toCallee)
	if inLeg && ds.call && known {
		// Once either party can change a confirmed dialog, its ACK-time
		// targets and sequence floors are no longer sufficient for takeover.
		a.disableRelease(r.In.CallID())
	}
	bye := r.In.Method == sip.MethodBye && ds.call && inLeg
	var byeOwner *calls.Call
	if bye {
		byeOwner, _ = a.Calls.Get(key)
	}
	if !inLeg {
		ends := r.In.Method == sip.MethodBye || r.In.Method == sip.MethodCancel
		if !ends && (core.HasSDP(r.In) || r.In.Method == sip.MethodInvite || r.In.Method == sip.MethodUpdate) {
			r.Reply(488, "Not Acceptable Here (the call goes on in another dialog)", nil)
			return
		}
		if core.HasSDP(r.Out) {
			dropSDP(r.Out)
		}
		prev := r.OnReply
		r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
			if core.HasSDP(resp) {
				dropSDP(resp)
			}
			if prev != nil {
				return prev(b, resp)
			}
			return true
		}
	}
	t, code, phrase, why := a.hopTo(r.Ctx, to, r.Out)
	if code != 0 {
		a.refuse("request", why, r.In)
		if bye {
			// Its sender has hung up whatever the answer (RFC 3261
			// §15.1.1): the call ends here, as when the other party does
			// not answer, so that its media anchor and record do not
			// outlive it (as the S-CSCF does).
			reason := "BYE (next hop refused)"
			if code != 403 {
				reason = "BYE (next hop unreachable)"
			}
			a.Calls.EndOwned(key, byeOwner, 200, reason, "party")
		}
		r.Reply(code, phrase, nil)
		return
	}
	a.dialogUsage(r, ds, from, to, toCallee)
	if c, ok := a.Calls.Get(key); ok {
		if pair, ok := a.Calls.Value(key, dataFrom).([2]string); ok {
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
		// Only the dialog the call goes on in reaches its anchor (above).
		var ml *core.MediaLeg
		if inLeg {
			ml = a.MediaLegOf(key).ForDialog(r)
		}
		if ml != nil && r.In.Method != sip.MethodBye && r.In.Method != sip.MethodCancel {
			fromCaller := core.FromCaller(r.In, c.FromTag)
			// The descriptions of a dialog pass the anchor one at a time
			// with those of the forks (the forks' lock). An offer here and
			// its answer in a 2xx change what the anchor has of the
			// callee of this dialog (callee: its tag), and are noted as
			// that 2xx passes (moved, reanswer). An offer that a non-2xx
			// refuses leaves the session as it was (RFC 3311 §5.1): it is
			// not noted.
			//
			// A request of a fork's early dialog (an UPDATE, or a PRACK
			// with an offer) can be let in while the leg is unanswered and
			// answered after another fork has answered the leg. Its
			// response's description then does not reach the anchor
			// either, which carries on with the dialog that answered
			// (answerMedia), looked up under the forks' lock: a 2xx to an
			// UPDATE or INVITE is refused 488 as one whose answer the
			// anchor failed (RefuseFailedChange), so that the session of
			// this dialog stays as it was and its staged offer is dropped
			// (ForDialog), and any other response goes on without its
			// description.
			fm, _ := a.Calls.Value(key, dataMedia).(*forkMedia)
			callee := r.In.FromTag()
			if toCallee {
				callee = r.In.ToTag()
			}
			offered := core.HasSDP(r.Out)
			if offered {
				// The lock and the timeout are let go by deferred calls:
				// a panic in the anchor ends this request only, and must
				// not leave the forks' lock held for every later
				// description of the call.
				b, err := func() ([]byte, error) {
					defer fm.lock()()
					ctx, cancel := context.WithTimeout(r.Ctx, 2*time.Second)
					defer cancel()
					return passFrom(ml, ctx, core.SDPAuto, fromCaller, r.In.FromTag(), r.Out.SDP(), a.SignalOf(r.In))
				}()
				if err != nil {
					if ml.RefuseFailedChange(r, r.In) {
						return
					}
					if core.TooLarge(err) {
						// An offer in a PRACK, refused as at the start of the call.
						r.Reply(488, core.TooLargeReason, nil)
						return
					}
					ml.Unanchored(err)
				}
				r.Out.SetSDP(b)
			}
			prev := r.OnReply
			r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
				if core.HasSDP(resp) && resp.StatusCode < 300 {
					answer := resp.SDP()
					elsewhere := false
					body, err := func() ([]byte, error) {
						defer fm.lock()()
						if answered, ok := a.answeredTag(key); ok && answered != callee {
							elsewhere = true
							return nil, nil
						}
						ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
						defer cancel()
						out, err := passFrom(ml, ctx, core.KindOf(core.SDPAuto, resp), !fromCaller, resp.ToTag(), answer, a.SignalOf(resp))
						if err == nil && resp.StatusCode/100 == 2 {
							switch {
							case toCallee && offered:
								fm.moved(callee, answer) // its answer to the caller's offer
							case toCallee || offered:
								fm.moved(callee, nil) // the callee's offer
							}
						}
						return out, err
					}()
					switch {
					case elsewhere && resp.StatusCode/100 == 2 && (r.In.Method == sip.MethodInvite || r.In.Method == sip.MethodUpdate):
						r.Reply(488, "Not Acceptable Here (the call goes on in another dialog)", nil)
						return false
					case elsewhere:
						dropSDP(resp)
					default:
						if err != nil {
							if ml.RefuseFailedChange(r, resp) {
								return false
							}
							ml.Unanchored(err)
						}
						resp.SetSDP(body)
					}
				}
				if prev != nil {
					return prev(b, resp)
				}
				return true
			}
		}
		a.DialogSeen([]string{key}, r.In, r.Out)
	}
	forwarded := r.ForwardOrFail(t)
	if bye {
		// The verified sender has ended its leg, even if the other
		// phone is silent. Waiting for the response can hold media and
		// postpone the call record until after the writer has closed.
		reason := ""
		if !forwarded {
			reason = "BYE (next hop unreachable)"
		}
		a.Calls.EndOwned(key, byeOwner, 200, reason, "party")
	}
}

// notifier is the party a NOTIFY comes from that sets up the dialog of a
// subscription before the 2xx to its SUBSCRIBE or REFER does (RFC 6665
// §4.1.2.4), which is recorded as an early answer until that 2xx comes:
// the network, from the core, when a phone subscribed; a phone of the
// account, from where it is registered, when the network did. Anything
// else, a request with a callee tag this node did not record, is no
// dialog of it: the reason to refuse it is returned.
func (a *Accounts) notifier(r *proxy.Request, ds *dialogSet, toCallee bool) (party, string) {
	if r.In.Method != sip.MethodNotify || ds.call || toCallee {
		return party{}, refusedNoDialog
	}
	var p party
	if ds.callerSide().phone {
		if !a.fromCore(r.In) {
			return party{}, refusedNoDialog
		}
		p = a.networkSide(r.In, nil)
	} else {
		rv := r.In.Recv
		if rv == nil || rv.Loopback || !a.registeredAt(ds.user, rv.Src.Addr().Unmap()) {
			return party{}, refusedNoDialog
		}
		p = a.phoneFrom(r, ds.user)
		p.routes = nil
	}
	if !ds.answered(r.In.FromTag(), p) {
		return party{}, refusedCapped
	}
	return p, ""
}

// dialogUsage follows what a subsequent request does to its dialog's
// record: a target refresh moves where a side's requests go once it is
// accepted (RFC 3261 §12.2, refreshed); a NOTIFY or a
// refreshing SUBSCRIBE says how long a subscription lasts (RFC 6665
// §4.1.2.2, §4.2.1); a REFER or SUBSCRIBE inside a call keeps the dialog's
// record for the subscription it sets up (keepUsage).
func (a *Accounts) dialogUsage(r *proxy.Request, ds *dialogSet, from, to party, toCallee bool) {
	in := r.In
	if in.Method == sip.MethodNotify {
		ds.notified(in)
	}
	refresh := targetRefresh(in.Method)
	usage := subscribes(in.Method)
	if !refresh && !usage {
		return
	}
	fromCaller := toCallee
	fromTag, toTag, contact := in.FromTag(), in.ToTag(), contactOf(in)
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if resp.StatusCode/100 == 2 {
			if refresh {
				a.refreshed(ds, fromCaller, fromTag, from, contact)
				a.refreshed(ds, !fromCaller, toTag, to, contactOf(resp))
			}
			switch {
			case usage && ds.call:
				a.keepUsage(ds, in, resp)
			case usage:
				ds.setExpiry(time.Now().Add(subLifetime(subExpires(in, resp)) + subGrace))
			}
		}
		if prev != nil {
			return prev(b, resp)
		}
		return true
	}
}

// ackResolve bounds the resolution of an ACK's next hop: an ACK is relayed
// on the transport's reader, and the 2xx it acknowledges is sent again.
const ackResolve = 2 * time.Second

// OnAck implements proxy.Function: the ACK of a 2xx in a call this
// function set up is relayed as its other subsequent requests are
// (inDialog), with SDP answering a late offer through the media anchor,
// also when the call has just ended (endedCalls); any other ACK is dropped.
func (a *Accounts) OnAck(ack *proxy.Ack) {
	leg, ok := legOf(ack.PoppedRoutes)
	var ds *dialogSet
	if ok {
		ds = a.dialogOf(leg, ack.In)
	}
	if ds == nil || !ds.call {
		a.refuse("ack", refusedNoDialog, ack.In)
		return
	}
	from, to, _, known := ds.ends(ack.In.FromTag(), ack.In.ToTag())
	if !known {
		a.refuse("ack", refusedNoDialog, ack.In)
		return
	}
	if !a.sentBy(from, ack.In) {
		a.refuse("ack", refusedSender, ack.In)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), ackResolve)
	t, code, _, why := a.hopTo(ctx, to, ack.Out)
	cancel()
	if code != 0 {
		a.refuse("ack", why, ack.In)
		return
	}
	if shown := ds.shownFrom(); shown != "" && core.FromCaller(ack.In, ds.callerTag) {
		ack.Out.Set(sip.HdrFrom, shown)
	}
	a.ackAnswer(ack)
	a.publishRelease(ack, leg)
	_ = ack.Forward(t)
}

// ackAnswer passes the answer to a late offer, in an ACK, through the
// media anchoring of the legs the ACK goes through. A Record-Route doubled
// across two listeners pops two entries of one leg, and each leg takes the
// answer once: a second pass would take the relay's own rewrite for the
// party's media. The first leg is next to the ACK's sender; what later
// ones see is the relay's SDP, which says nothing about where the sender
// is.
func (a *Accounts) ackAnswer(ack *proxy.Ack) {
	if !core.HasSDP(ack.Out) {
		return
	}
	signal := a.SignalOf(ack.In)
	var done []string
	for _, p := range ack.PoppedRoutes {
		leg, ok := p.URI.Param("acc")
		if !ok {
			continue
		}
		key := calls.Key("accounts", ack.In.CallID(), leg)
		if slices.Contains(done, key) {
			continue
		}
		done = append(done, key)
		c, ok := a.Calls.Get(key)
		if !ok {
			// The call is over, and there is no audio to settle. What the ACK
			// says of its sender's is nobody's business.
			dropSDP(ack.Out)
			return
		}
		ml := a.MediaLegOf(key)
		if ml == nil {
			continue
		}
		fromCaller := core.FromCaller(ack.In, c.FromTag)
		if !a.carriesLeg(key, ack.In, fromCaller) {
			// An ACK in the dialog of a fork that answered after another
			// has nothing for the anchor, which carries on with the call
			// in the other (answerMedia), nor for that fork's callee.
			dropSDP(ack.Out)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		b, err := ml.PassFrom(ctx, core.SDPAnswer, fromCaller, ack.In.FromTag(), ack.Out.SDP(), signal)
		cancel()
		if err != nil {
			ml.Unanchored(err)
		}
		ack.Out.SetSDP(b)
		signal = netip.Addr{}
	}
}

// EndCall cuts off an account's answered call.
func (a *Accounts) EndCall(key string, rel core.Release, wait time.Duration) (caller, callee int, ok bool) {
	return a.EndCallFrom(a.Node, key, rel, wait)
}
