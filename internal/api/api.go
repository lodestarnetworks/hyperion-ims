// Package api serves the operator console and its REST API (/api/v1),
// Prometheus metrics and health probes.
package api

import (
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"lodestarnetworks.co.uk/hyperion-ims/internal/app"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ifc"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/pcscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/routing"
	"lodestarnetworks.co.uk/hyperion-ims/internal/trace"
	"lodestarnetworks.co.uk/hyperion-ims/internal/web"
)

// Server is the HTTP API.
type Server struct {
	App        *app.App
	ConfigPath string
	Log        *slog.Logger

	mu       sync.Mutex
	sessions map[string]session
	hash     string // pbkdf2 hash of the admin password
	salt     []byte
	cfgMu    sync.Mutex             // serialises configuration changes
	applying sync.WaitGroup         // settings that another node shared
	failures map[string][]time.Time // console sign-in failures by address
	handler  http.Handler           // the routes (requests forwarded by other nodes run here)
	routes   []route                // the API routes and the key scopes that may call them
	live     liveness               // the last liveness check (health.go)
}

// route is an API route and the scopes, besides admin, that may call it.
type route struct {
	pattern string
	scopes  []string
}

type session struct {
	user    string
	expires time.Time
}

// New creates the API server.
func New(a *app.App, configPath string, log *slog.Logger) *Server {
	s := &Server{App: a, ConfigPath: configPath, Log: log, sessions: map[string]session{}}
	sec := a.Env.Cfg().Security
	s.salt = make([]byte, 16)
	_, _ = rand.Read(s.salt)
	// A password given in the file or HIMS_ADMIN_PASSWORD wins over a
	// stored hash, so an operator can always reset access.
	if sec.AdminPassword != "" {
		s.hash = hashPassword(sec.AdminPassword, s.salt)
		// From here on the running configuration holds the hash only:
		// every change carries the security settings forward, and nothing
		// that shows, saves or shares the configuration should find the
		// password itself.
		c := *a.Env.Cfg()
		c.Security.AdminPassword, c.Security.PasswordHash = "", s.hash
		a.Env.SetConfig(&c)
	} else if sec.PasswordHash != "" {
		s.hash = sec.PasswordHash
	}
	return s
}

// fileConfig is the configuration as written to disk: the console password
// only as a hash.
func (s *Server) fileConfig(cfg *config.Config) *config.Config {
	out := cfg.Clone()
	out.Security = cfg.Security
	if s.hash != "" {
		out.Security.AdminPassword, out.Security.PasswordHash = "", s.hash
	}
	return out
}

func hashPassword(pw string, salt []byte) string {
	k, _ := pbkdf2.Key(sha256.New, pw, salt, 210000, 32)
	return "pbkdf2-sha256$210000$" + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(k)
}

func checkPassword(pw, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, _ := strconv.Atoi(parts[1])
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[2])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[3])
	if err1 != nil || err2 != nil || iter <= 0 {
		return false
	}
	got, _ := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// Handler returns the HTTP handler.
// MetricsHandler serves what a monitoring host needs and nothing else:
// /metrics, /healthz and /readyz (http.metrics_listen).
func (s *Server) MetricsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /readyz", s.ready)
	mux.HandleFunc("GET /metrics", s.metrics)
	return mux
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /readyz", s.ready)
	mux.HandleFunc("GET /metrics", s.metrics)
	mux.HandleFunc("POST /api/v1/auth/login", s.login)
	mux.HandleFunc("POST /api/v1/auth/logout", s.logout)
	// Each route names the API key scopes that may call it besides admin,
	// which may call every route; a route that names none is for
	// administrators only (keyAllows).
	api := func(pattern string, h http.HandlerFunc, scopes ...string) {
		s.routes = append(s.routes, route{pattern, scopes})
		handler := s.auth(h, scopes)
		if pattern == lookupPattern {
			handler = lookupGuard(handler)
		} else if pattern == "GET /api/v1/maintenance" || pattern == "POST /api/v1/maintenance" {
			handler = maintenanceGuard(handler)
		}
		mux.Handle(pattern, handler)
	}
	everyKey := []string{scopeRead, scopeAccounts, scopeServices, scopeContent, scopeTrace}
	api("GET /api/v1/auth/me", s.me, everyKey...)
	api("GET /api/v1/system", s.system, scopeRead)
	api("GET /api/v1/overview", s.overview, scopeRead)
	api("GET /api/v1/checks", s.checks, scopeRead)
	api(lookupPattern, s.lookupHandler(), scopeRead)
	api("GET /api/v1/maintenance", s.maintenanceStatus, scopeRead)
	api("POST /api/v1/maintenance", s.setMaintenance)
	api("GET /api/v1/config", s.getConfig)
	api("PUT /api/v1/config", s.putConfig)
	api("POST /api/v1/config/validate", s.validateConfig)
	api("GET /api/v1/config/yaml", s.getYAML)
	api("PUT /api/v1/config/yaml", s.putYAML)
	api("GET /api/v1/config/versions", s.versions)
	api("GET /api/v1/config/versions/{id}", s.version)
	api("POST /api/v1/config/versions/{id}/restore", s.restore)
	api("GET /api/v1/registrations", s.registrations, scopeRead)
	api("GET /api/v1/registrations/{impu}", s.registration, scopeRead)
	api("DELETE /api/v1/registrations/{impu}", s.deregister)
	api("GET /api/v1/pcscf/ues", s.ues, scopeRead)
	api("POST /api/v1/pcscf/ues/check", s.checkUE)
	api("POST /api/v1/pcscf/ues/bearer", s.checkBearer)
	api("GET /api/v1/calls", s.liveCalls, scopeRead)
	api("POST /api/v1/calls/end", s.endCall)
	api("POST /api/v1/calls/record", s.recordCall)
	api("GET /api/v1/recordings", s.recording, scopeContent)
	api("GET /api/v1/cdrs", s.cdrs, scopeRead)
	api("GET /api/v1/trunks", s.trunks, scopeRead)
	api("POST /api/v1/routing/test", s.routeTest)
	api("POST /api/v1/routing/preview", s.routePreview)
	api("GET /api/v1/diameter/peers", s.peers, scopeRead)
	api("GET /api/v1/transport", s.transport, scopeRead)
	api("GET /api/v1/media", s.media, scopeRead)
	api("GET /api/v1/codecs", s.codecs, scopeRead)
	api("GET /api/v1/trace", s.trace, scopeTrace)
	api("GET /api/v1/trace/stream", s.traceStream, scopeTrace)
	api("GET /api/v1/events", s.events, scopeRead)
	api("GET /api/v1/events/stream", s.eventStream, scopeRead)
	api("GET /api/v1/accounts", s.accountList, scopeRead, scopeAccounts)
	api("PUT /api/v1/accounts/{user}", s.accountPut, scopeAccounts)
	api("DELETE /api/v1/accounts/{user}", s.accountDelete, scopeAccounts)
	api("POST /api/v1/accounts/import", s.accountImport, scopeAccounts)
	api("GET /api/v1/accounts/sync", s.accountSyncStatus, scopeRead, scopeAccounts)
	api("POST /api/v1/accounts", s.accountCreate, scopeAccounts)
	api("GET /api/v1/accounts/settings", s.accountSettings, scopeRead, scopeAccounts)
	api("GET /api/v1/security/bans", s.listBans, scopeRead)
	api("DELETE /api/v1/security/bans/{ip}", s.unban)
	api("GET /api/v1/apikeys", s.listKeys)
	api("POST /api/v1/apikeys", s.createKey)
	api("PATCH /api/v1/apikeys/{name}", s.rescopeKey)
	api("DELETE /api/v1/apikeys/{name}", s.deleteKey)
	api("POST /api/v1/accounts/sync", s.accountSync, scopeAccounts)
	api("GET /api/v1/tas", s.tasStatus, scopeRead, scopeServices)
	api("GET /api/v1/tas/subscribers", s.tasSubscribers, scopeRead, scopeServices)
	api("GET /api/v1/tas/subscribers/{id}", s.tasSubscriber, scopeRead, scopeServices)
	api("PUT /api/v1/tas/subscribers/{id}", s.tasSetSubscriber, scopeServices)
	api("DELETE /api/v1/tas/subscribers/{id}", s.tasResetSubscriber, scopeServices)
	api("GET /api/v1/tas/subscribers/{id}/voicemail/{msg}", s.tasMessageAudio, scopeServices, scopeContent)
	api("DELETE /api/v1/tas/subscribers/{id}/voicemail/{msg}", s.tasDeleteMessage, scopeServices)
	api("POST /api/v1/tas/voicemail/import", s.tasImportFreeSWITCH, scopeServices)
	api("GET /api/v1/tas/call-completion", s.tasCallCompletion, scopeRead, scopeServices)
	api("GET /api/v1/tas/mcid", s.tasMCID)
	api("GET /api/v1/tas/subscribers/{id}/faxes/{fax}", s.tasFaxDocument, scopeServices, scopeContent)
	api("POST /api/v1/tas/subscribers/{id}/faxes/{fax}/read", s.tasFaxRead, scopeServices)
	api("DELETE /api/v1/tas/subscribers/{id}/faxes/{fax}", s.tasDeleteFax, scopeServices)
	api("POST /api/v1/tas/subscribers/{id}/faxes", s.tasSendFax, scopeServices)
	api("DELETE /api/v1/tas/call-completion/{id}", s.tasCancelCallCompletion, scopeServices)
	api("GET /api/v1/sms", s.smsStatus, scopeRead)
	api("GET /api/v1/turn", s.turnStatus, scopeRead)
	api("POST /api/v1/turn/credentials", s.turnCredentials)
	api("GET /api/v1/cluster", s.clusterStatus, scopeRead)
	api("POST /api/v1/cluster/tokens", s.clusterToken)
	api("DELETE /api/v1/cluster/members/{name}", s.clusterForget)
	api("POST /api/v1/cluster/members/{name}/revoke", s.clusterRevoke)
	api("POST /api/v1/cluster/renew", s.clusterRenew)
	api("POST /api/v1/cluster/authority/{step}", s.clusterRotate)
	s.handler = mux
	if cl := s.App.Cluster; cl != nil {
		cl.HandleRPC("api", s.serveForwarded)
		cl.HandleRPC(legsRPC, s.legsHandler())
		cl.Handle(app.NSCfg, s.applyShared)
		s.App.OnUnlinked(s.applying.Wait)
	}
	static := web.FS()
	files := http.FileServer(http.FS(static))
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			if _, err := fs.Stat(static, strings.TrimPrefix(r.URL.Path, "/")); err == nil {
				w.Header().Set("Cache-Control", "no-cache")
				files.ServeHTTP(w, r)
				return
			}
		}
		b, _ := fs.ReadFile(static, "index.html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(b)
	})
	return securityHeaders(mux)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'")
		h.ServeHTTP(w, r)
	})
}

// ---------------------------------------------------------------- helpers

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func fail(w http.ResponseWriter, code int, err error) {
	body := map[string]any{"error": err.Error()}
	var p config.Problems
	if errors.As(err, &p) {
		body["error"] = "The configuration has problems"
		body["problems"] = []string(p)
	}
	writeJSON(w, code, body)
}

func limit(r *http.Request, def, max int) int {
	n, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

// ---------------------------------------------------------------- auth

const cookieName = "hyp_ims_session"

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var body struct{ Username, Password string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		fail(w, 400, errors.New("send a username and password"))
		return
	}
	sec := s.App.Env.Cfg().Security
	time.Sleep(150 * time.Millisecond) // slow down guessing
	from := remoteHost(r)
	if s.lockedOut(from) {
		fail(w, 429, errors.New("too many failed sign-ins from this address; try again in 15 minutes"))
		return
	}
	if s.hash == "" || subtle.ConstantTimeCompare([]byte(body.Username), []byte(sec.AdminUser)) != 1 || !checkPassword(body.Password, s.hash) {
		s.noteFailure(from)
		s.App.Env.Emit("auth.console", "system", body.Username, "Console sign-in refused", map[string]any{"remote": r.RemoteAddr})
		fail(w, 401, errors.New("wrong username or password"))
		return
	}
	tok := make([]byte, 32)
	_, _ = rand.Read(tok)
	t := hex.EncodeToString(tok)
	s.mu.Lock()
	s.sessions[t] = session{user: body.Username, expires: time.Now().Add(12 * time.Hour)}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: t, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: r.TLS != nil, MaxAge: 12 * 3600})
	writeJSON(w, 200, map[string]any{"name": body.Username, "role": "admin"})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, 200, map[string]any{"ok": true})
}

type ctxKey struct{}

func (s *Server) auth(h http.HandlerFunc, scopes []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Another node of the cluster authorised this request. When it
		// came with an API key, the key's scopes come along and are held
		// to this node's routes too.
		if u, ok := r.Context().Value(forwardedCtx{}).(string); ok {
			if ks, ok := r.Context().Value(scopesCtx{}).([]string); ok && !keyAllows(ks, scopes) {
				fail(w, 403, fmt.Errorf("%s may not do this (scopes: %s)", u, strings.Join(ks, ", ")))
				return
			}
			h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, u)))
			return
		}
		// Programs use an API key; the console its session cookie.
		if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
			key, ok := s.apiKey(strings.TrimSpace(tok))
			if !ok {
				fail(w, 401, errors.New("unknown API key"))
				return
			}
			if !keyAllows(key.Scopes, scopes) {
				fail(w, 403, fmt.Errorf("the API key %q may not do this (scopes: %s)", key.Name, strings.Join(key.Scopes, ", ")))
				return
			}
			ctx := context.WithValue(context.WithValue(r.Context(), ctxKey{}, "key:"+key.Name), scopesCtx{}, key.Scopes)
			s.dispatch(h, w, r.WithContext(ctx))
			return
		}
		c, err := r.Cookie(cookieName)
		if err != nil {
			fail(w, 401, errors.New("sign in first"))
			return
		}
		s.mu.Lock()
		sess, ok := s.sessions[c.Value]
		if ok && time.Now().After(sess.expires) {
			delete(s.sessions, c.Value)
			ok = false
		}
		s.mu.Unlock()
		if !ok {
			fail(w, 401, errors.New("your session has ended"))
			return
		}
		if r.Method != http.MethodGet && r.Header.Get("X-Hyperion-CSRF") != "1" {
			fail(w, 403, errors.New("missing CSRF header"))
			return
		}
		s.dispatch(h, w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, sess.user)))
	})
}

func userOf(r *http.Request) string {
	u, _ := r.Context().Value(ctxKey{}).(string)
	return u
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	if ks, ok := keyScopes(r); ok {
		writeJSON(w, 200, map[string]any{"name": userOf(r), "role": "key", "scopes": ks})
		return
	}
	writeJSON(w, 200, map[string]any{"name": userOf(r), "role": "admin"})
}

// ---------------------------------------------------------------- system

// metricsWriteTimeout bounds how long a scrape may take to read the page.
const metricsWriteTimeout = 30 * time.Second

// metrics serves the Prometheus page. It is rendered completely before the
// first byte goes to the client, so nothing that counts or holds a lock
// waits for a client that reads slowly or not at all, and the write gives
// up after metricsWriteTimeout.
func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	var page bytes.Buffer
	a := s.App
	a.WriteMetrics(&page)
	nodes := a.DiameterNodes()
	s.edgeMetrics(&page, nodes["pcscf"])
	for fn, n := range nodes {
		fmt.Fprintf(&page, "ims_diameter_open_peers{function=%q} %d\n", fn, n.OpenPeers())
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(metricsWriteTimeout))
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	w.Header().Set("Content-Length", strconv.Itoa(page.Len()))
	_, _ = w.Write(page.Bytes())
}

func (s *Server) system(w http.ResponseWriter, r *http.Request) {
	cfg := s.App.Env.Cfg()
	writeJSON(w, 200, map[string]any{"product": "Hyperion IMS", "version": app.Version, "node": cfg.Node, "domain": cfg.IMS.Domain,
		"started": s.App.Started, "functions": map[string]bool{"pcscf": cfg.PCSCF.Enabled, "icscf": cfg.ICSCF.Enabled, "scscf": cfg.SCSCF.Enabled}})
}

type peerView struct {
	Function string `json:"function"`
	d.PeerInfo
}

func (s *Server) peerList() []peerView {
	var out []peerView
	for fn, n := range s.App.DiameterNodes() {
		for _, p := range n.Peers() {
			out = append(out, peerView{Function: fn, PeerInfo: p})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Function+out[i].Host < out[j].Function+out[j].Host })
	return out
}

// checks is the getting-started list: what works and what to do next.
func (s *Server) checks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"items": s.App.Checks()})
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	a := s.App
	cfg := a.Env.Cfg()
	fns := map[string]any{}
	listeners := map[string][]string{}
	for _, l := range a.TM.Listeners() {
		listeners[l.Cfg.Name] = append(listeners[l.Cfg.Name], strings.ToLower(l.Cfg.Proto)+":"+l.Cfg.Addr.String())
	}
	lst := func(names []string) []string {
		var out []string
		for _, n := range names {
			out = append(out, listeners[n]...)
		}
		return out
	}
	if a.P != nil {
		ues, prot := a.P.Count()
		fns["pcscf"] = map[string]any{"enabled": true, "ues": ues, "ipsec": prot, "listeners": lst(cfg.PCSCF.Listeners), "active": a.P.Node.Active.Load(),
			"origin_host": cfg.PCSCF.Diameter.OriginHost}
	} else {
		fns["pcscf"] = map[string]any{"enabled": false}
	}
	if a.I != nil {
		fns["icscf"] = map[string]any{"enabled": true, "listeners": lst(cfg.ICSCF.Listeners), "active": a.I.Node.Active.Load(), "origin_host": cfg.ICSCF.Diameter.OriginHost}
	} else {
		fns["icscf"] = map[string]any{"enabled": false}
	}
	if a.S != nil {
		recs, contacts, subs := a.S.Reg.Counts()
		fns["scscf"] = map[string]any{"enabled": true, "registrations": recs, "contacts": contacts, "subscriptions": subs, "listeners": lst(cfg.SCSCF.Listeners),
			"active": a.S.Node.Active.Load(), "name": cfg.SCSCF.Name, "origin_host": cfg.SCSCF.Diameter.OriginHost}
	} else {
		fns["scscf"] = map[string]any{"enabled": false}
	}
	live, answered := a.Calls.Count()
	srv, cli := a.TL.Counts()
	st := &a.TM.Stats
	peers := s.peerList()
	open := 0
	for _, p := range peers {
		if p.State == "open" {
			open++
		}
	}
	writeJSON(w, 200, map[string]any{
		"version": app.Version, "node": cfg.Node, "domain": cfg.IMS.Domain, "uptime_seconds": int(time.Since(a.Started).Seconds()),
		"functions": fns, "calls": map[string]int{"live": live, "answered": answered},
		"diameter": map[string]int{"peers": len(peers), "open": open},
		"transport": map[string]uint64{"rx": st.RxMessages.Load(), "tx": st.TxMessages.Load(), "parse_errors": st.ParseErrors.Load(),
			"loopback": st.Loopback.Load(), "send_errors": st.SendErrors.Load()},
		"transactions": map[string]int{"server": srv, "client": cli},
		"series":       a.Env.M.Reg.Series.Snapshot(),
		"events":       a.Events.Recent(12, "", ""),
		"trunks":       s.trunkList(),
	})
}

// ---------------------------------------------------------------- configuration

// The configuration as the API shows it has every credential masked
// (app.RedactedVersion) and none of the console password, its hash or the
// API keys. A change sent back with a credential still masked keeps the
// running value while the credential is for the same thing
// (app.RestoreSecrets).
func (s *Server) getConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, app.RedactedVersion(s.App.Env.Cfg()))
}

// configYAML is the running configuration for the YAML editor: credentials
// masked, and of the security settings only the administrator's name.
func configYAML(c *config.Config) ([]byte, error) {
	var doc yaml.Node
	if err := doc.Encode(app.RedactedVersion(c)); err != nil {
		return nil, err
	}
	for i := 0; i+1 < len(doc.Content); i += 2 {
		if doc.Content[i].Value != "security" {
			continue
		}
		sec := doc.Content[i+1]
		var keep []*yaml.Node
		for j := 0; j+1 < len(sec.Content); j += 2 {
			if sec.Content[j].Value == "admin_user" {
				keep = append(keep, sec.Content[j], sec.Content[j+1])
			}
		}
		sec.Content = keep
	}
	return yaml.Marshal(&doc)
}

// decodeFailed answers a configuration that could not be taken: 422 for
// what the operator has to change, 400 for a request that is not one.
func decodeFailed(w http.ResponseWriter, err error) {
	var p config.Problems
	if errors.As(err, &p) {
		fail(w, 422, err)
		return
	}
	fail(w, 400, err)
}

func (s *Server) decodeConfig(r *http.Request) (*config.Config, string, error) {
	var body struct {
		Config  json.RawMessage `json:"config"`
		Comment string          `json:"comment"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&body); err != nil {
		return nil, "", fmt.Errorf("invalid JSON: %w", err)
	}
	cfg := &config.Config{}
	if err := json.Unmarshal(body.Config, cfg); err != nil {
		return nil, "", fmt.Errorf("invalid configuration: %w", err)
	}
	cur := s.App.Env.Cfg()
	cfg.Security = cur.Security
	// Defaults first, so a field left out compares with the running
	// value it defaults to when masked credentials are matched.
	cfg.ApplyDefaults()
	if err := app.RestoreSecrets(cfg, cur); err != nil {
		return nil, "", err
	}
	return cfg, body.Comment, nil
}

func (s *Server) validateConfig(w http.ResponseWriter, r *http.Request) {
	cfg, _, err := s.decodeConfig(r)
	if err != nil {
		decodeFailed(w, err)
		return
	}
	if err := cfg.Validate(); err != nil {
		fail(w, 422, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ReloadConfig handles SIGHUP in the same order as console, API key and
// cluster changes. It never writes back the operator's file or republishes it.
func (s *Server) ReloadConfig() ([]string, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		return nil, err
	}
	cfg.Security = s.App.Env.Cfg().Security
	notes, err := s.App.Apply(cfg)
	if err == nil {
		// Empty comment gives the same duplicate suppression as startup.
		if _, saveErr := s.App.Versions.Save(cfg, "SIGHUP", ""); saveErr != nil {
			s.Log.Warn("configuration reloaded but history not saved", "err", saveErr)
		}
	}
	return notes, err
}

func (s *Server) applyConfig(w http.ResponseWriter, r *http.Request, cfg *config.Config, comment string) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	s.applyConfigLocked(w, r, cfg, comment)
}

func (s *Server) applyConfigLocked(w http.ResponseWriter, r *http.Request, cfg *config.Config, comment string) {
	cfg.RederiveDomain(s.App.Env.Cfg().IMS.Domain)
	prev := s.App.Env.Cfg()
	before, _ := prev.Marshal()
	notes, err := s.App.Apply(cfg)
	if err != nil {
		var p config.Problems
		if errors.As(err, &p) {
			fail(w, 422, err)
			return
		}
		fail(w, 500, err)
		return
	}
	info, err := s.App.Versions.Save(cfg, userOf(r), comment)
	if err != nil {
		notes = append(notes, "History not saved: "+err.Error())
	}
	if err := app.WriteConfigFile(s.ConfigPath, s.fileConfig(cfg)); err != nil {
		notes = append(notes, "Configuration file not written: "+err.Error())
	}
	s.shareConfig(prev, cfg)
	after, _ := cfg.Marshal()
	changed := 0
	for _, l := range app.Diff(before, after) {
		if !strings.HasPrefix(l, "  ") {
			changed++
		}
	}
	s.App.Env.Emit("config.change", "system", userOf(r), fmt.Sprintf("Configuration version %d applied (%d lines changed)", info.ID, changed),
		map[string]any{"comment": comment})
	writeJSON(w, 200, map[string]any{"version": info, "notes": notes, "changed_lines": changed})
}

func (s *Server) putConfig(w http.ResponseWriter, r *http.Request) {
	cfg, comment, err := s.decodeConfig(r)
	if err != nil {
		decodeFailed(w, err)
		return
	}
	s.applyConfig(w, r, cfg, comment)
}

func (s *Server) getYAML(w http.ResponseWriter, r *http.Request) {
	b, err := configYAML(s.App.Env.Cfg())
	if err != nil {
		fail(w, 500, err)
		return
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	_, _ = w.Write(b)
}

func (s *Server) putYAML(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		fail(w, 400, err)
		return
	}
	cfg, err := config.Parse(b)
	if err != nil {
		fail(w, 422, fmt.Errorf("YAML: %w", err))
		return
	}
	cur := s.App.Env.Cfg()
	cfg.Security = cur.Security
	if err := app.RestoreSecrets(cfg, cur); err != nil {
		fail(w, 422, err)
		return
	}
	s.applyConfig(w, r, cfg, r.URL.Query().Get("comment"))
}

func (s *Server) versions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"items": s.App.Versions.List()})
}

func (s *Server) version(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	c, _, err := s.App.Versions.Load(id)
	if err != nil {
		fail(w, 404, errors.New("no such version"))
		return
	}
	live, preview := func() (*config.Config, restorePreview) {
		s.cfgMu.Lock()
		defer s.cfgMu.Unlock()
		cur := s.App.Env.Cfg()
		return cur, s.previewRestore(id, c, cur)
	}()
	cur, _ := app.RedactedVersion(live).Marshal()
	old, _ := app.RedactedVersion(c).Marshal()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"id": id, "yaml": string(old), "diff": app.Diff(old, cur), "preview": preview})
}

func (s *Server) restore(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	c, _, err := s.App.Versions.Load(id)
	if err != nil {
		fail(w, 404, errors.New("no such version"))
		return
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	// Console requests include the state reviewed by the operator. Older
	// API clients may still use the original endpoint without a precondition.
	if expected, present := r.URL.Query()["expected"]; present {
		check := s.previewRestore(id, c, s.App.Env.Cfg())
		if len(expected) != 1 || !check.Allowed || expected[0] == "" || expected[0] != check.Expected {
			fail(w, http.StatusConflict, errors.New("configuration or history changed, review the version again"))
			return
		}
	}
	if err := app.PrepareRestore(c, s.App.Env.Cfg()); err != nil {
		fail(w, http.StatusConflict, err)
		return
	}
	s.applyConfigLocked(w, r, c, fmt.Sprintf("Restored version %d", id))
}

// ---------------------------------------------------------------- registrations

func (s *Server) registrations(w http.ResponseWriter, r *http.Request) {
	if s.App.S == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "total": 0})
		return
	}
	items, total := s.App.S.Reg.List(r.URL.Query().Get("q"), limit(r, 200, 5000))
	writeJSON(w, 200, map[string]any{"items": items, "total": total})
}

func (s *Server) registration(w http.ResponseWriter, r *http.Request) {
	if s.App.S == nil {
		fail(w, 404, errors.New("no S-CSCF here"))
		return
	}
	rec, ok := s.App.S.Reg.Get(r.PathValue("impu"))
	if !ok {
		fail(w, 404, errors.New("not registered"))
		return
	}
	var profile *ifc.Subscription
	if len(rec.UserData) > 0 {
		profile, _ = ifc.Parse(rec.UserData)
	}
	rec.UserData = nil
	writeJSON(w, 200, map[string]any{"record": rec, "profile": profile})
}

func (s *Server) deregister(w http.ResponseWriter, r *http.Request) {
	if s.App.S == nil {
		fail(w, 404, errors.New("no S-CSCF here"))
		return
	}
	impu := r.PathValue("impu")
	if !s.App.S.AdminDeregister(impu, userOf(r)) {
		fail(w, 404, errors.New("not registered"))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) ues(w http.ResponseWriter, r *http.Request) {
	if s.App.P == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}})
		return
	}
	items := s.App.P.UEs(r.URL.Query().Get("q"))
	if n := limit(r, 500, 5000); len(items) > n {
		items = items[:n]
	}
	// policy: whether calls ask policy control for a bearer (and so
	// whether a bearer check can run).
	writeJSON(w, 200, map[string]any{"items": items, "policy": s.App.Env.Cfg().PCSCF.Rx.Enabled})
}

// checkUE asks a handset registered at the P-CSCF for an answer (OPTIONS),
// over the path a call to it takes.
func (s *Server) checkUE(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Contact string `json:"contact"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil || body.Contact == "" {
		fail(w, 400, errors.New("give the handset's contact"))
		return
	}
	if s.App.P == nil {
		fail(w, 404, errors.New("this node has no P-CSCF"))
		return
	}
	res, err := s.App.P.Check(body.Contact, 8*time.Second)
	if err != nil {
		fail(w, 404, err)
		return
	}
	writeJSON(w, 200, res)
}

// checkBearer asks policy control for a voice bearer to a handset, as a
// call does, and releases it again.
func (s *Server) checkBearer(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Contact string `json:"contact"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil || body.Contact == "" {
		fail(w, 400, errors.New("give the handset's contact"))
		return
	}
	if s.App.P == nil {
		fail(w, 404, errors.New("this node has no P-CSCF"))
		return
	}
	res, err := s.App.P.CheckBearer(body.Contact, 4*time.Second)
	switch {
	case errors.Is(err, pcscf.ErrBearerCheckRunning):
		fail(w, 409, err)
	case err != nil:
		fail(w, 404, err)
	default:
		writeJSON(w, 200, res)
	}
}

// ---------------------------------------------------------------- calls, trunks, routing

// liveCalls lists call legs with what their media anchor relays so far.
func (s *Server) liveCalls(w http.ResponseWriter, r *http.Request) {
	anchored := map[string]media.SessionInfo{}
	for _, a := range s.App.Env.Anchors() {
		for _, si := range a.Sessions() {
			if si.Key != "" {
				anchored[si.Key] = si
			}
		}
	}
	type liveCall struct {
		calls.Call
		MediaLive *media.SessionInfo `json:"media_live,omitempty"`
	}
	items := []liveCall{}
	for _, c := range s.App.Calls.Live() {
		lc := liveCall{Call: c}
		if si, ok := anchored[c.Key]; ok {
			lc.MediaLive = &si
		}
		items = append(items, lc)
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// endCall cuts off an answered call: BYE to both parties from the function
// that owns the leg ({"key": "scscf|<Call-ID>|orig"}).
func (s *Server) endCall(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil || body.Key == "" {
		fail(w, 400, errors.New("give the call leg key"))
		return
	}
	caller, callee, err := s.App.EndCall(body.Key, userOf(r))
	if err != nil {
		fail(w, 404, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "caller_answer": caller, "callee_answer": callee})
}

func (s *Server) cdrs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"items": s.App.Calls.Recent(limit(r, 200, 5000), r.URL.Query().Get("q"))})
}

type trunkView struct {
	config.Trunk
	Registered bool      `json:"registered"`
	RegError   string    `json:"registration_error,omitempty"`
	RegUntil   time.Time `json:"registered_until,omitempty"`
	Healthy    bool      `json:"healthy"`
	Active     int64     `json:"active_calls"`
	Total      uint64    `json:"total_calls"`
	Failed     uint64    `json:"failed_calls"`
	RTTms      float64   `json:"ping_rtt_ms,omitempty"`
}

func (s *Server) trunkList() []trunkView {
	cfg := s.App.Env.Cfg()
	rt := s.App.Env.Routing()
	var out []trunkView
	for _, t := range cfg.Routing.Trunks {
		v := trunkView{Trunk: t}
		if v.Password != "" {
			v.Password = app.SecretMask
		}
		if st := rt.Trunk(t.ID); st != nil {
			v.Registered, v.Healthy, v.Active, v.Total, v.Failed = st.Registered.Load(), st.Healthy.Load(), st.Active.Load(), st.Total.Load(), st.Failed.Load()
			if e := st.RegError.Load(); e != nil {
				v.RegError = *e
			}
			if u := st.RegUntil.Load(); u > 0 {
				v.RegUntil = time.Unix(u, 0).UTC()
			}
			v.RTTms = float64(st.PingRTT.Load()) / 1e6
		}
		out = append(out, v)
	}
	return out
}

func (s *Server) trunks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"items": s.trunkList()})
}

func (s *Server) routeTest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Number    string `json:"number"`
		From      string `json:"from"`
		Direction string `json:"direction"`
		Source    string `json:"source"`
		Trunk     string `json:"trunk"`
		Method    string `json:"method"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&body); err != nil {
		fail(w, 400, err)
		return
	}
	rt := s.App.Env.Routing()
	if body.Direction == "" {
		body.Direction = "originating"
	}
	if body.Method == "" {
		body.Method = "INVITE"
	}
	num := rt.Nums.E164(body.Number)
	q := &routing.Request{Direction: body.Direction, Method: body.Method, Number: num, From: body.From, Trunk: body.Trunk}
	if ip, err := netip.ParseAddr(body.Source); err == nil {
		q.Source = ip
	}
	onNet := rt.IsOnNet(num)
	var refusal string
	if body.Direction == "originating" {
		class := rt.Classify(body.Method, num)
		onNet = class.Local()
		if code, why := class.Rejection(); code != 0 {
			refusal = fmt.Sprintf("%d %s", code, why)
		}
	}
	dec, trail := rt.Explain(q)
	outcome := ""
	cfg := s.App.Env.Cfg()
	switch {
	case refusal != "":
		outcome = refusal
	case body.Direction == "originating" && onNet:
		outcome = "On-net: sent to the I-CSCF as tel:+" + num
	case dec.Action == "none":
		outcome = "No rule matched: sent to the I-CSCF as tel:+" + num + " (404 if the number is unknown)"
	case dec.Action == "route":
		var names []string
		for _, id := range dec.Trunks {
			t := cfg.Trunk(id)
			if t != nil {
				names = append(names, t.Name+" as "+rt.Nums.Format(dec.Number, t.DialFormat))
			}
		}
		outcome = "Routed by rule " + dec.Rule.ID + " to " + strings.Join(names, ", then ")
	case dec.Action == "reject":
		outcome = fmt.Sprintf("Rejected by rule %s with %d %s", dec.Rule.ID, dec.Code, dec.Reason)
	default:
		outcome = "Rule " + dec.Rule.ID + ": " + dec.Action
	}
	writeJSON(w, 200, map[string]any{"normalised": num, "on_net": onNet, "decision": dec, "trail": trail, "outcome": outcome})
}

// ---------------------------------------------------------------- diameter, transport, media

func (s *Server) peers(w http.ResponseWriter, r *http.Request) {
	ids := map[string]any{}
	for fn, n := range s.App.DiameterNodes() {
		h, realm := n.Identity()
		ids[fn] = map[string]string{"origin_host": h, "origin_realm": realm}
	}
	writeJSON(w, 200, map[string]any{"peers": s.peerList(), "identities": ids})
}

func (s *Server) transport(w http.ResponseWriter, r *http.Request) {
	var ls []map[string]any
	for _, l := range s.App.TM.Listeners() {
		ls = append(ls, map[string]any{"name": l.Cfg.Name, "proto": l.Cfg.Proto, "address": l.Cfg.Addr.String(), "advertise": l.Host(), "port": l.Port(),
			"workers": l.Cfg.Workers})
	}
	srv, cli := s.App.TL.Counts()
	st := &s.App.TM.Stats
	writeJSON(w, 200, map[string]any{"listeners": ls, "connections": s.App.TM.Connections(),
		"stats": map[string]uint64{"rx": st.RxMessages.Load(), "tx": st.TxMessages.Load(), "rx_bytes": st.RxBytes.Load(), "tx_bytes": st.TxBytes.Load(),
			"parse_errors": st.ParseErrors.Load(), "send_errors": st.SendErrors.Load(), "loopback": st.Loopback.Load(),
			"retransmissions": s.App.TL.Stats.Retransmissions.Load(), "timeouts": s.App.TL.Stats.Timeouts.Load()},
		"transactions": map[string]int{"server": srv, "client": cli}})
}

// codecs lists what the built-in relay can transcode on this host.
func (s *Server) codecs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"available": codec.Available(), "missing": codec.Missing(), "plugins": codec.Plugins(), "install": app.CodecInstallHint})
}

func (s *Server) media(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{}
	for name, a := range s.App.Env.Anchors() {
		out[name] = a.Sessions()
	}
	writeJSON(w, 200, map[string]any{"anchors": out})
}

// ---------------------------------------------------------------- trace and events

func (s *Server) trace(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	after, _ := strconv.ParseUint(q.Get("after"), 10, 64)
	items := s.App.Trace.Recent(trace.Filter{CallID: q.Get("call_id"), Text: q.Get("q"), After: after, Limit: limit(r, 200, 2000)})
	writeJSON(w, 200, map[string]any{"items": items, "enabled": s.App.Env.Cfg().Trace.Enabled})
}

func sse(w http.ResponseWriter) (http.Flusher, bool) {
	f, ok := w.(http.Flusher)
	if !ok {
		return nil, false
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	return f, true
}

func (s *Server) traceStream(w http.ResponseWriter, r *http.Request) {
	f, ok := sse(w)
	if !ok {
		fail(w, 500, errors.New("streaming unsupported"))
		return
	}
	ch, cancel := s.App.Trace.Subscribe()
	defer cancel()
	callID, text := r.URL.Query().Get("call_id"), strings.ToLower(r.URL.Query().Get("q"))
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			_, _ = io.WriteString(w, ": ping\n\n")
			f.Flush()
		case e := <-ch:
			if callID != "" && e.CallID != callID || text != "" && !strings.Contains(strings.ToLower(e.Text), text) {
				continue
			}
			b, _ := json.Marshal(e)
			fmt.Fprintf(w, "data: %s\n\n", b)
			f.Flush()
		}
	}
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	writeJSON(w, 200, map[string]any{"items": s.App.Events.Recent(limit(r, 200, 4000), q.Get("type"), q.Get("q"))})
}

func (s *Server) eventStream(w http.ResponseWriter, r *http.Request) {
	f, ok := sse(w)
	if !ok {
		fail(w, 500, errors.New("streaming unsupported"))
		return
	}
	ch, cancel := s.App.Events.Subscribe(r.URL.Query().Get("type"))
	defer cancel()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			_, _ = io.WriteString(w, ": ping\n\n")
			f.Flush()
		case e := <-ch:
			b, _ := json.Marshal(e)
			fmt.Fprintf(w, "data: %s\n\n", b)
			f.Flush()
		}
	}
}
