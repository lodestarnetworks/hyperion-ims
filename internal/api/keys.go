package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/app"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/guard"
)

// API keys for programs, and console sign-in lockout.

func hashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// apiKey finds the key a token belongs to.
func (s *Server) apiKey(tok string) (config.APIKey, bool) {
	if !strings.HasPrefix(tok, "hims_") {
		return config.APIKey{}, false
	}
	h := hashKey(tok)
	for _, k := range s.App.Env.Cfg().Security.APIKeys {
		if subtle.ConstantTimeCompare([]byte(k.Hash), []byte(h)) == 1 {
			return k, true
		}
	}
	return config.APIKey{}, false
}

// The scopes of API keys (config.APIScopes). Each route names the ones
// that may call it; admin may call every route.
const (
	scopeRead     = "read"     // what the network does: status, registrations, calls, CDRs, events
	scopeAccounts = "accounts" // SIP accounts
	scopeServices = "services" // subscribers' services, their voicemail and faxes
	scopeContent  = "content"  // what people said or sent: recordings, voicemail, faxes
	scopeTrace    = "trace"    // SIP traces, which hold whole messages
	scopeAdmin    = "admin"    // everything
)

// keyAllows reports whether a key with the given scopes may call a route
// that names routeScopes. Only admin reaches a route that names none, so
// a route added without a decision is not opened to every key.
func keyAllows(keyScopes, routeScopes []string) bool {
	for _, sc := range keyScopes {
		if sc == scopeAdmin || slices.Contains(routeScopes, sc) {
			return true
		}
	}
	return false
}

// scopesCtx holds the scopes of the API key a request came with.
type scopesCtx struct{}

// keyScopes returns the scopes of the API key a request came with; false
// for the console, whose administrator may do everything.
func keyScopes(r *http.Request) ([]string, bool) {
	ks, ok := r.Context().Value(scopesCtx{}).([]string)
	return ks, ok
}

// may reports whether a request may see what a scope covers.
func may(r *http.Request, scope string) bool {
	ks, ok := keyScopes(r)
	return !ok || keyAllows(ks, []string{scope})
}

var keyNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,48}$`)

func (s *Server) listKeys(w http.ResponseWriter, r *http.Request) {
	keys := s.App.Env.Cfg().Security.APIKeys
	if keys == nil {
		keys = []config.APIKey{}
	}
	writeJSON(w, 200, map[string]any{"keys": keys, "scopes": config.APIScopes})
}

// createKey makes a key and returns it once; only its hash is stored.
func (s *Server) createKey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
		fail(w, 400, err)
		return
	}
	if !keyNameRe.MatchString(in.Name) {
		fail(w, 400, errors.New("name: 1 to 48 letters, digits and . _ -"))
		return
	}
	if err := checkScopes(in.Scopes); err != nil {
		fail(w, 400, err)
		return
	}
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	key := "hims_" + base64.RawURLEncoding.EncodeToString(raw)
	err := s.changeSecurity(r, "API key "+in.Name+" created", func(sec *config.Security) error {
		for _, k := range sec.APIKeys {
			if k.Name == in.Name {
				return fmt.Errorf("there is already a key called %s", in.Name)
			}
		}
		sec.APIKeys = append(sec.APIKeys, config.APIKey{Name: in.Name, Hash: hashKey(key), Scopes: in.Scopes, Created: time.Now().UTC()})
		return nil
	})
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSON(w, 200, map[string]any{"name": in.Name, "scopes": in.Scopes, "key": key,
		"note": "Store this key now: it is not shown again. Send it as Authorization: Bearer <key>."})
}

// checkScopes checks the scopes given for a key.
func checkScopes(scopes []string) error {
	if len(scopes) == 0 {
		return errors.New("give at least one scope: " + strings.Join(config.APIScopes, ", "))
	}
	for _, sc := range scopes {
		if !slices.Contains(config.APIScopes, sc) {
			return fmt.Errorf("unknown scope %q (%s)", sc, strings.Join(config.APIScopes, ", "))
		}
	}
	return nil
}

// errNoSuchKey: the key named is not one of the node's.
var errNoSuchKey = errors.New("no such key")

// rescopeKey changes what a key may do, at once and without a new secret,
// so the programs that use it need not change: the scopes a key has are
// otherwise fixed until the node restarts with an edited file.
func (s *Server) rescopeKey(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var in struct {
		Scopes []string `json:"scopes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
		fail(w, 400, err)
		return
	}
	if !keyNameRe.MatchString(name) {
		fail(w, 404, errNoSuchKey)
		return
	}
	if err := checkScopes(in.Scopes); err != nil {
		fail(w, 400, err)
		return
	}
	err := s.changeSecurity(r, "API key "+name+" now has the scopes "+strings.Join(in.Scopes, ", "), func(sec *config.Security) error {
		for i := range sec.APIKeys {
			if sec.APIKeys[i].Name == name {
				sec.APIKeys[i].Scopes = slices.Clone(in.Scopes)
				return nil
			}
		}
		return errNoSuchKey
	})
	switch {
	case errors.Is(err, errNoSuchKey):
		fail(w, 404, err)
	case err != nil:
		fail(w, 400, err)
	default:
		writeJSON(w, 200, map[string]any{"name": name, "scopes": in.Scopes})
	}
}

func (s *Server) deleteKey(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	err := s.changeSecurity(r, "API key "+name+" deleted", func(sec *config.Security) error {
		n := len(sec.APIKeys)
		sec.APIKeys = slices.DeleteFunc(sec.APIKeys, func(k config.APIKey) bool { return k.Name == name })
		if len(sec.APIKeys) == n {
			return errors.New("no such key")
		}
		return nil
	})
	if err != nil {
		fail(w, 404, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// changeSecurity applies a change to the security settings and saves the
// configuration file.
func (s *Server) changeSecurity(r *http.Request, what string, change func(sec *config.Security) error) error {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	prev := s.App.Env.Cfg()
	cfg := prev.Clone()
	cfg.Security = prev.Security
	cfg.Security.APIKeys = append([]config.APIKey(nil), cfg.Security.APIKeys...)
	if err := change(&cfg.Security); err != nil {
		return err
	}
	if _, err := s.App.Apply(cfg); err != nil {
		return err
	}
	s.shareConfig(prev, cfg)
	if err := app.WriteConfigFile(s.ConfigPath, s.fileConfig(cfg)); err != nil {
		return fmt.Errorf("the change is live but the configuration file was not written: %w", err)
	}
	s.App.Env.Emit("config.security", "system", userOf(r), what, nil)
	return nil
}

// ---------------------------------------------------------------- sign-in lockout

const (
	maxFailures   = 10
	failureWindow = 15 * time.Minute
)

func remoteHost(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

func (s *Server) noteFailure(from string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failures == nil {
		s.failures = map[string][]time.Time{}
	}
	now := time.Now()
	s.failures[from] = append(recent(s.failures[from], now), now)
}

func (s *Server) lockedOut(from string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failures == nil {
		return false
	}
	f := recent(s.failures[from], time.Now())
	s.failures[from] = f
	return len(f) >= maxFailures
}

func recent(ts []time.Time, now time.Time) []time.Time {
	out := ts[:0]
	for _, t := range ts {
		if now.Sub(t) < failureWindow {
			out = append(out, t)
		}
	}
	return out
}

// ---------------------------------------------------------------- flood guard

func (s *Server) listBans(w http.ResponseWriter, r *http.Request) {
	g := s.App.Engine.Guard.Load()
	if g == nil {
		writeJSON(w, 200, map[string]any{"enabled": false, "bans": []any{}})
		return
	}
	bans := g.Bans()
	if bans == nil {
		bans = []guard.Ban{}
	}
	writeJSON(w, 200, map[string]any{"enabled": true, "bans": bans})
}

func (s *Server) unban(w http.ResponseWriter, r *http.Request) {
	ip, err := netip.ParseAddr(r.PathValue("ip"))
	g := s.App.Engine.Guard.Load()
	if err == nil {
		s.App.ClusterUnbanned(ip)
	}
	if err != nil || g == nil || !g.Unban(ip) {
		fail(w, 404, errors.New("that address is not banned"))
		return
	}
	s.App.Env.Emit("security.unban", "system", ip.String(), "Ban on "+ip.String()+" lifted by "+userOf(r), nil)
	writeJSON(w, 200, map[string]any{"ok": true})
}
