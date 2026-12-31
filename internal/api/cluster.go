package api

// The cluster from the console: every node's state, join tokens, removing
// nodes, running any API request on another node (one console manages the
// whole cluster), and configuration sections kept the same everywhere.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"lodestarnetworks.co.uk/hyperion-ims/internal/app"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// hdrNode names the node a console request is for.
const hdrNode = "X-Hyperion-Node"

// forwardedCtx marks a request another node authorised and forwarded.
type forwardedCtx struct{}

func (s *Server) clusterStatus(w http.ResponseWriter, r *http.Request) {
	cl := s.App.Cluster
	if cl == nil {
		writeJSON(w, 200, map[string]any{"enabled": false})
		return
	}
	st := cl.Status()
	writeJSON(w, 200, map[string]any{"enabled": true, "status": st, "share": s.App.Env.Cfg().Cluster.Share,
		"pools": s.App.Env.Cfg().Cluster.Pools})
}

func (s *Server) clusterToken(w http.ResponseWriter, r *http.Request) {
	cl := s.App.Cluster
	if cl == nil {
		fail(w, 409, errors.New("this node is not in a cluster"))
		return
	}
	var in struct {
		Hours int `json:"hours"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in)
	ttl := 24 * time.Hour
	if in.Hours > 0 && in.Hours <= 24*14 {
		ttl = time.Duration(in.Hours) * time.Hour
	}
	tok, err := cluster.NewToken(cl.Dir(), cl.Addr(), ttl)
	if err != nil {
		fail(w, 409, err)
		return
	}
	s.App.Env.Emit("cluster.token", "cluster", userOf(r), "Join token made by "+userOf(r), map[string]any{"expires": time.Now().Add(ttl).UTC()})
	writeJSON(w, 200, map[string]any{"token": tok, "expires": time.Now().Add(ttl).UTC(),
		"command": "hyperion-ims cluster join -config /etc/hyperion-ims/hyperion-ims.yaml -token " + tok})
}

func (s *Server) clusterForget(w http.ResponseWriter, r *http.Request) {
	cl := s.App.Cluster
	name := r.PathValue("name")
	if cl == nil || !cl.ForgetNode(name) {
		fail(w, 404, errors.New("no such node"))
		return
	}
	s.App.Env.Emit("cluster.forget", "cluster", name, "Node "+name+" removed from the list by "+userOf(r), nil)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) clusterRevoke(w http.ResponseWriter, r *http.Request) {
	cl := s.App.Cluster
	name := r.PathValue("name")
	if cl == nil {
		fail(w, 409, errors.New("this node is not in a cluster"))
		return
	}
	if err := cl.Revoke(name); err != nil {
		fail(w, 400, err)
		return
	}
	s.App.Env.Emit("cluster.revoke", "cluster", name, "Node "+name+" revoked by "+userOf(r)+": no node accepts it any more", nil)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// clusterRenew renews this node's certificate now.
func (s *Server) clusterRenew(w http.ResponseWriter, r *http.Request) {
	cl := s.App.Cluster
	if cl == nil {
		fail(w, 409, errors.New("this node is not in a cluster"))
		return
	}
	if err := cl.Renew(r.Context()); err != nil {
		fail(w, 502, err)
		return
	}
	s.App.Env.Emit("cluster.certificate", "cluster", cl.Name(), "Certificate renewed by "+userOf(r)+", valid until "+cl.CertExpiry().Format("2 Jan 2006"), nil)
	writeJSON(w, 200, cl.Status())
}

// clusterRotate starts (POST .../authority/rotate) or finishes (POST
// .../authority/finish, ?force=1 for nodes that are down) the rotation of
// the cluster's authority, on a node that holds it.
func (s *Server) clusterRotate(w http.ResponseWriter, r *http.Request) {
	cl := s.App.Cluster
	if cl == nil {
		fail(w, 409, errors.New("this node is not in a cluster"))
		return
	}
	var err error
	msg := ""
	switch r.PathValue("step") {
	case "rotate":
		err, msg = cl.RotateCA(), "Authority rotation started by "+userOf(r)+": every node renews from the new authority"
	case "finish":
		err, msg = cl.FinishCARotation(r.URL.Query().Get("force") == "1"), "Authority rotation finished by "+userOf(r)+": the old authority is retired"
	default:
		fail(w, 404, errors.New("rotate or finish"))
		return
	}
	if err != nil {
		fail(w, 409, err)
		return
	}
	s.App.Env.Emit("cluster.authority", "cluster", cl.Name(), msg, nil)
	writeJSON(w, 200, cl.Status())
}

// ---------------------------------------------------------------- requests for other nodes

// targetNode is the node a request is for ("" for this one).
func (s *Server) targetNode(r *http.Request) string {
	n := r.Header.Get(hdrNode)
	if n == "" {
		n = r.URL.Query().Get("node")
	}
	cl := s.App.Cluster
	if n == "" || cl == nil || n == cl.Name() {
		return ""
	}
	return n
}

type apiCall struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Query  string `json:"query,omitempty"`
	Type   string `json:"type,omitempty"`
	Body   []byte `json:"body,omitempty"`
	User   string `json:"user"`
	// Scopes are those of the API key the request came with (none from
	// the console).
	Scopes []string `json:"scopes,omitempty"`
	// Version is apiCallVersion from a node that sends a key's scopes
	// (none from older nodes).
	Version int `json:"version,omitempty"`
}

// apiCallVersion: calls with an API key carry its scopes.
const apiCallVersion = 1

type apiReply struct {
	Status      int    `json:"status"`
	Type        string `json:"type,omitempty"`
	Disposition string `json:"disposition,omitempty"`
	Body        []byte `json:"body,omitempty"`
}

// dispatch runs an authorised request here or on the node it names.
func (s *Server) dispatch(h http.HandlerFunc, w http.ResponseWriter, r *http.Request) {
	if node := s.targetNode(r); node != "" {
		s.forward(w, r, node)
		return
	}
	h(w, r)
}

func (s *Server) forward(w http.ResponseWriter, r *http.Request, node string) {
	if strings.HasSuffix(r.URL.Path, "/stream") {
		fail(w, 501, errors.New("live streams are only available from the node itself"))
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 48<<20))
	if err != nil {
		fail(w, 400, err)
		return
	}
	q := r.URL.Query()
	q.Del("node")
	call := apiCall{Method: r.Method, Path: r.URL.Path, Query: q.Encode(), Type: r.Header.Get("Content-Type"), Body: body, User: userOf(r), Version: apiCallVersion}
	call.Scopes, _ = keyScopes(r)
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	var rep apiReply
	if err := s.App.Cluster.Call(ctx, node, "api", call, &rep); err != nil {
		if errors.Is(err, cluster.ErrUnreachable) {
			err = fmt.Errorf("node %s is not reachable", node)
		}
		fail(w, 502, err)
		return
	}
	if rep.Type != "" {
		w.Header().Set("Content-Type", rep.Type)
	}
	if rep.Disposition != "" {
		w.Header().Set("Content-Disposition", rep.Disposition)
	}
	w.Header().Set("X-Hyperion-Served-By", node)
	if rep.Status == 0 {
		rep.Status = 200
	}
	w.WriteHeader(rep.Status)
	_, _ = w.Write(rep.Body)
}

// serveForwarded answers a request another node authorised and forwarded.
func (s *Server) serveForwarded(ctx context.Context, from string, body json.RawMessage) (any, error) {
	var call apiCall
	if err := json.Unmarshal(body, &call); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(call.Path, "/api/v1/") || strings.HasSuffix(call.Path, "/stream") || strings.HasPrefix(call.Path, "/api/v1/auth/") {
		return nil, errors.New("not available from another node")
	}
	u := call.Path
	if call.Query != "" {
		u += "?" + call.Query
	}
	req, err := http.NewRequestWithContext(ctx, call.Method, u, bytes.NewReader(call.Body))
	if err != nil {
		return nil, err
	}
	if call.Type != "" {
		req.Header.Set("Content-Type", call.Type)
	}
	user := call.User
	if user == "" {
		user = "cluster"
	}
	ctx = context.WithValue(req.Context(), forwardedCtx{}, user+"@"+from)
	if scopes := forwardedScopes(call); scopes != nil {
		ctx = context.WithValue(ctx, scopesCtx{}, scopes)
	}
	req = req.WithContext(ctx)
	rec := &replyRecorder{header: http.Header{}, status: 200}
	s.handler.ServeHTTP(rec, req)
	if rec.over {
		why, _ := json.Marshal(map[string]string{"error": "too large to pass from one node to another: get it from the console of " + s.App.Env.Cfg().Node.Name})
		return apiReply{Status: 502, Type: "application/json", Body: why}, nil
	}
	return apiReply{Status: rec.status, Type: rec.header.Get("Content-Type"), Disposition: rec.header.Get("Content-Disposition"), Body: rec.buf.Bytes()}, nil
}

// forwardedScopes returns the scopes a forwarded call has here: those of
// the API key it came with, and nil for the console's administrator. A
// call with a key but without its scopes comes from a node older than
// scopes in forwarded calls, which let a read key make any GET: it may do
// what the read scope allows now, and no more. One from a newer node
// would have them (an empty list is not sent), so it may do nothing.
// What a call may do is decided by its user, not by how many scopes it
// has.
func forwardedScopes(call apiCall) []string {
	switch {
	case call.Scopes != nil:
		return call.Scopes
	case !strings.HasPrefix(call.User, "key:"):
		return nil
	case call.Version == 0:
		return []string{scopeRead}
	}
	return []string{}
}

// maxReply is the largest answer that passes from one node to another: what a
// frame of their link has room for once it is encoded. A recording of 12 minutes
// in 16 kHz is as large.
const maxReply = 47 << 20

type replyRecorder struct {
	header http.Header
	status int
	wrote  bool
	over   bool // it was too large
	buf    bytes.Buffer
}

func (r *replyRecorder) Header() http.Header { return r.header }
func (r *replyRecorder) WriteHeader(c int) {
	if !r.wrote {
		r.status, r.wrote = c, true
	}
}
func (r *replyRecorder) Write(b []byte) (int, error) {
	r.wrote = true
	if r.over = r.over || r.buf.Len()+len(b) > maxReply; r.over {
		return 0, errors.New("the answer is too large for another node")
	}
	return r.buf.Write(b)
}

// ---------------------------------------------------------------- shared configuration

// sectionData is a configuration section as YAML (API keys included,
// which JSON leaves out).
func sectionData(c *config.Config, sec string) ([]byte, error) {
	if sec == "security.api_keys" {
		return yaml.Marshal(c.Security.APIKeys)
	}
	b, err := yaml.Marshal(c)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := yaml.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return yaml.Marshal(m[sec])
}

// withSection returns a copy of c with one section replaced.
func withSection(c *config.Config, sec string, data []byte) (*config.Config, error) {
	out := c.Clone()
	if sec == "security.api_keys" {
		var keys []config.APIKey
		if err := yaml.Unmarshal(data, &keys); err != nil {
			return nil, err
		}
		out.Security.APIKeys = keys
		return out, nil
	}
	b, err := yaml.Marshal(out)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := yaml.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	var v any
	if err := yaml.Unmarshal(data, &v); err != nil {
		return nil, err
	}
	m[sec] = v
	if b, err = yaml.Marshal(m); err != nil {
		return nil, err
	}
	n := &config.Config{}
	if err := yaml.Unmarshal(b, n); err != nil {
		return nil, err
	}
	n.Security = out.Security
	return n, nil
}

// shareConfig publishes the shared sections a local change altered.
func (s *Server) shareConfig(before, after *config.Config) {
	cl := s.App.Cluster
	if cl == nil {
		return
	}
	for _, sec := range after.Cluster.Share {
		a, err1 := sectionData(before, sec)
		b, err2 := sectionData(after, sec)
		if err1 != nil || err2 != nil || bytes.Equal(a, b) {
			continue
		}
		go func(sec string, b []byte) { _, _ = cl.Put(app.NSCfg, sec, string(b), time.Time{}) }(sec, b)
	}
}

// applyShared applies a section changed on another node.
func (s *Server) applyShared(it cluster.Item) {
	if it.Del {
		return
	}
	var data string
	if err := json.Unmarshal(it.Data, &data); err != nil {
		return
	}
	s.applying.Go(func() {
		s.cfgMu.Lock()
		defer s.cfgMu.Unlock()
		if s.App.Cluster.Stopping() {
			return // the next start has it from the others
		}
		cur := s.App.Env.Cfg()
		if !slices.Contains(cur.Cluster.Share, it.Key) {
			return // this node keeps its own
		}
		if old, err := sectionData(cur, it.Key); err == nil && string(old) == data {
			return
		}
		cfg, err := withSection(cur, it.Key, []byte(data))
		if err == nil {
			cfg.ApplyDefaults()
			err = cfg.Validate()
		}
		if err == nil {
			_, err = s.App.Apply(cfg)
		}
		if err != nil {
			s.Log.Warn("shared configuration not applied", "section", it.Key, "from", it.Node, "err", err)
			s.App.Env.Emit("cluster.config_refused", "cluster", it.Node, "The "+it.Key+" settings from "+it.Node+" were not applied: "+err.Error(), nil)
			return
		}
		info, _ := s.App.Versions.Save(cfg, "cluster:"+it.Node, "shared "+it.Key+" from "+it.Node)
		if err := app.WriteConfigFile(s.ConfigPath, s.fileConfig(cfg)); err != nil {
			s.Log.Warn("configuration file not written", "err", err)
		}
		s.App.Env.Emit("config.change", "cluster", it.Node, fmt.Sprintf("Shared %s settings from %s applied (version %d)", it.Key, it.Node, info.ID), nil)
	})
}
