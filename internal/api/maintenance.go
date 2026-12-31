package api

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
)

// Run before authentication and forwarding. State changes carry a reviewed
// node revision in JSON only. A forwarded request is checked again there.
func maintenanceGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		if r.URL.RawQuery != "" {
			fail(w, 400, errors.New("use the node selector header and no query string"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) maintenanceStatus(w http.ResponseWriter, r *http.Request) {
	state := s.App.Maintenance()
	if target := r.Header.Get(hdrNode); target != "" && target != state.Node {
		fail(w, 409, errors.New("node selector does not match this server"))
		return
	}
	writeJSON(w, 200, state)
}

func (s *Server) setMaintenance(w http.ResponseWriter, r *http.Request) {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		fail(w, 415, errors.New("send application/json"))
		return
	}
	if target := r.Header.Get(hdrNode); target != "" && target != s.App.Maintenance().Node {
		fail(w, 409, errors.New("node selector does not match this server"))
		return
	}
	want, revision, ok := readMaintenance(r.Body)
	if !ok {
		fail(w, 400, errors.New("send draining and the expected node revision"))
		return
	}
	state, applied := s.App.SetMaintenance(want, revision, userOf(r))
	if !applied {
		fail(w, 409, errors.New("node or maintenance state changed, refresh and review again"))
		return
	}
	writeJSON(w, 200, state)
}

// Both fields are required exactly once. In particular null, omitted
// booleans, mixed-case aliases and trailing values must never resume a node.
func readMaintenance(body io.Reader) (bool, string, bool) {
	d := json.NewDecoder(body)
	token := func(want any) bool { v, err := d.Token(); return err == nil && v == want }
	if !token(json.Delim('{')) {
		return false, "", false
	}
	var want, hasWant bool
	var rev string
	for range 2 {
		k, err := d.Token()
		if err != nil {
			return false, "", false
		}
		v, err := d.Token()
		if err != nil {
			return false, "", false
		}
		switch k {
		case "draining":
			if hasWant {
				return false, "", false
			}
			want, hasWant = v.(bool)
			if !hasWant {
				return false, "", false
			}
		case "expected":
			if rev != "" {
				return false, "", false
			}
			rev, _ = v.(string)
			if len(rev) != 32 {
				return false, "", false
			}
			if _, err := hex.DecodeString(rev); err != nil {
				return false, "", false
			}
		default:
			return false, "", false
		}
	}
	if !token(json.Delim('}')) {
		return false, "", false
	}
	_, err := d.Token()
	return want, rev, err == io.EOF && hasWant && rev != ""
}
