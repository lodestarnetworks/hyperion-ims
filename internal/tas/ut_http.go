package tas

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Bind the Digest URI, including query and escaping, to the HTTP request.
// TS 24.109 permits the absolute URI as well as the path form.
func utDigestTarget(r *http.Request, target string) bool {
	if target == r.URL.RequestURI() {
		return true
	}
	u, err := url.Parse(target)
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return err == nil && u.User == nil && u.Fragment == "" && u.Scheme == scheme &&
		strings.EqualFold(u.Host, r.Host) && u.RequestURI() == r.URL.RequestURI()
}

// Outside the server-authenticated TLS profile auth-int protects the entity.
func utDigestCount(r *http.Request, a *sip.Auth) (uint32, bool) {
	qop := a.Get("qop")
	if (qop != "auth-int" && !(r.TLS != nil && qop == "auth")) || a.Get("cnonce") == "" || len(a.Get("nc")) != 8 ||
		!utDigestTarget(r, a.Get("uri")) {
		return 0, false
	}
	n, err := strconv.ParseUint(a.Get("nc"), 16, 32)
	return uint32(n), err == nil && n > 0
}

// nafNonce is the nonce count state of a nonce a client has answered with
// a good digest (ut_nonce.go).
type nafNonce struct {
	issued time.Time
	btid   string
	high   uint32
	seen   uint64
}

// Accept concurrent requests arriving out of order within a 64-request
// window. Call only after verifying the client's digest, under utState.mu.
func (n *nafNonce) accept(btid string, count uint32) bool {
	if n.btid != "" && n.btid != btid {
		return false
	}
	if count > n.high {
		n.seen <<= count - n.high
		n.high = count
	}
	delta := n.high - count
	if delta >= 64 || n.seen&(uint64(1)<<delta) != 0 {
		return false
	}
	n.btid = btid
	n.seen |= uint64(1) << delta
	return true
}

func utBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		status := http.StatusBadRequest
		if _, big := err.(*http.MaxBytesError); big {
			status = http.StatusRequestEntityTooLarge
		}
		http.Error(w, "invalid request body", status)
		return nil, false
	}
	return b, true
}

func utAuthInfo(a *sip.Auth, ha1 string, out []byte) string {
	response := sip.DigestResponse(sip.DigestHash(a.Get("algorithm")), ha1, "", a.Get("uri"), a.Get("nonce"),
		a.Get("nc"), a.Get("cnonce"), a.Get("qop"), out)
	info := sip.Auth{}
	info.Set("qop", a.Get("qop"), false)
	info.Set("rspauth", response, true)
	info.Set("cnonce", a.Get("cnonce"), true)
	info.Set("nc", a.Get("nc"), false)
	return strings.TrimSpace(info.String())
}

// The authentication header covers the serialized entity. All Ut response
// bodies are small, locally generated XML documents or error messages.
type nafReply struct {
	http.ResponseWriter
	body   bytes.Buffer
	status int
}

func (w *nafReply) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}
func (w *nafReply) Write(data []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	return w.body.Write(data)
}
func (w *nafReply) finish(a *sip.Auth, ha1 string) {
	w.WriteHeader(http.StatusOK)
	w.Header().Set("Authentication-Info", utAuthInfo(a, ha1, w.body.Bytes()))
	w.ResponseWriter.WriteHeader(w.status)
	if w.body.Len() > 0 {
		_, _ = w.ResponseWriter.Write(w.body.Bytes())
	}
}

// Resolve the element prefixes for the supported simservs selectors. Explicit
// namespace bindings take precedence over the historical ss and cp aliases.
func utSelector(encoded, query string) (string, error) {
	ns := map[string]string{"ss": simservsNS, "cp": commonPolicyNS}
	bindings := map[string]bool{}
	for _, part := range strings.Split(query, "&") {
		if part == "" {
			continue
		}
		decoded, err := url.PathUnescape(part)
		if err != nil || !strings.HasPrefix(decoded, "xmlns(") || !strings.HasSuffix(decoded, ")") {
			return "", fmt.Errorf("invalid namespace binding")
		}
		prefix, uri, ok := strings.Cut(decoded[6:len(decoded)-1], "=")
		if !ok || uri == "" || prefix == "" || bindings[prefix] {
			return "", fmt.Errorf("invalid namespace binding")
		}
		ns[prefix], bindings[prefix] = uri, true
	}
	parts := strings.Split(encoded, "/")
	for i, part := range parts {
		step, err := url.PathUnescape(part)
		if err != nil || step == "" || strings.Contains(step, "/") {
			return "", fmt.Errorf("invalid selector")
		}
		if step == "@active" && i == len(parts)-1 {
			parts[i] = step
			continue
		}
		qname, pred, _ := strings.Cut(step, "[")
		prefix, local, qualified := strings.Cut(qname, ":")
		if !qualified {
			local = prefix
		}
		want := simservsNS
		if local == "rule" || local == "ruleset" || local == "conditions" || local == "actions" {
			want = commonPolicyNS
		}
		if qualified && ns[prefix] != want {
			return "", fmt.Errorf("unknown element namespace")
		}
		if pred != "" {
			if local != "rule" || !strings.HasPrefix(pred, "@id=") || !strings.HasSuffix(pred, "]") {
				return "", fmt.Errorf("unsupported predicate")
			}
			val := pred[4 : len(pred)-1]
			if len(val) < 3 || val[0] != val[len(val)-1] || (val[0] != '"' && val[0] != '\'') ||
				strings.ContainsRune(val[1:len(val)-1], rune(val[0])) {
				return "", fmt.Errorf("invalid rule selector")
			}
			local += "[" + pred
		} else if strings.Contains(step, "[") {
			return "", fmt.Errorf("invalid selector")
		}
		parts[i] = local
	}
	if parts[0] != "simservs" {
		return "", fmt.Errorf("unknown document element")
	}
	return strings.Join(parts[1:], "/"), nil
}
