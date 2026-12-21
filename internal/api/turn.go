package api

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/app"
	"lodestarnetworks.co.uk/hyperion-ims/internal/turn"
)

func (s *Server) turnStatus(w http.ResponseWriter, r *http.Request) {
	cfg := s.App.Env.Cfg()
	out := map[string]any{"enabled": cfg.TURN.Enabled}
	if t := s.App.TURN.Load(); t != nil {
		out["status"] = t.Status()
	}
	writeJSON(w, 200, out)
}

var turnName = regexp.MustCompile(`^[A-Za-z0-9._@+-]{1,64}$`)

// turnCredentials issues time-limited TURN credentials for a WebRTC
// client ({"name": ...}), with the URLs to use (an RTCIceServer).
func (s *Server) turnCredentials(w http.ResponseWriter, r *http.Request) {
	cfg := s.App.Env.Cfg()
	if !cfg.TURN.Enabled || s.App.TURN.Load() == nil {
		fail(w, 404, errors.New("the TURN server is off"))
		return
	}
	secret, err := app.TURNSecret(cfg)
	if err != nil || secret == "" {
		fail(w, 409, errors.New("TURN has no shared secret to issue credentials with"))
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
	if req.Name == "" {
		req.Name = "webrtc"
	}
	if !turnName.MatchString(req.Name) {
		fail(w, 400, errors.New("name: letters, digits and ._@+- only"))
		return
	}
	ttl := cfg.TURN.CredentialTTL.Duration
	user, pass := turn.RESTCredentials(secret, req.Name, ttl)
	host := cfg.TURN.Advertise
	if host == "" {
		host = cfg.TURN.Relay
	}
	_, port, _ := net.SplitHostPort(cfg.TURN.Listen)
	urls := []string{"turn:" + net.JoinHostPort(host, port) + "?transport=udp", "turn:" + net.JoinHostPort(host, port) + "?transport=tcp"}
	if cfg.TURN.TLSListen != "" {
		_, tp, _ := net.SplitHostPort(cfg.TURN.TLSListen)
		urls = append(urls, "turns:"+net.JoinHostPort(host, tp)+"?transport=tcp")
	}
	writeJSON(w, 200, map[string]any{"urls": urls, "username": user, "credential": pass, "ttl": int(ttl.Seconds()),
		"expires": time.Now().Add(ttl).UTC().Format(time.RFC3339), "ttl_text": strconv.Itoa(int(ttl.Hours())) + "h"})
}
