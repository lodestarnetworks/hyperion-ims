package proxy

// Topology hiding (THIG, TS 24.229 §5.10.4 and Annex F; Kamailio's topoh
// and topos): a peer outside the trust domain, such as a carrier, sees
// this node only. Requests to it carry this node's Via and Record-Route
// alone and a Contact naming this node; what was removed travels sealed
// (AES-GCM) in this node's own URIs, so the peer's responses and in-dialog
// requests are restored on the way back. No dialog state is kept for it.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

const (
	thParam  = "th"   // on our Record-Route entry facing a hidden peer: the routes hidden behind it
	thcUser  = "thig" // user part of a masked Contact
	thcParam = "thc"  // its parameter: the real Contact
)

// Hider seals hidden topology. Nodes of a cluster share its key, so any
// of them can restore what another hid.
type Hider struct{ aead cipher.AEAD }

// NewHider derives a sealing key from a secret.
func NewHider(secret []byte) *Hider {
	k := sha256.Sum256(append([]byte("hyperion-topology-hiding|"), secret...))
	blk, _ := aes.NewCipher(k[:])
	aead, _ := cipher.NewGCM(blk)
	return &Hider{aead: aead}
}

func (h *Hider) seal(parts []string) string {
	nonce := make([]byte, h.aead.NonceSize())
	_, _ = rand.Read(nonce)
	ct := h.aead.Seal(nonce, nonce, []byte(strings.Join(parts, "\x00")), nil)
	return base64.RawURLEncoding.EncodeToString(ct)
}

func (h *Hider) open(tok string) ([]string, bool) {
	b, err := base64.RawURLEncoding.DecodeString(tok)
	ns := h.aead.NonceSize()
	if err != nil || len(b) < ns {
		return nil, false
	}
	pt, err := h.aead.Open(nil, b[:ns], b[ns:], nil)
	if err != nil {
		return nil, false
	}
	if len(pt) == 0 {
		return nil, true
	}
	return strings.Split(string(pt), "\x00"), true
}

func setValues(m *sip.Message, name string, vals []string) {
	m.Del(name)
	for _, v := range vals {
		m.Add(name, v)
	}
}

// withParam returns a name-addr with a URI parameter set.
func withParam(v, name, value string) string {
	a, err := sip.ParseAddr(v)
	if err != nil {
		return v
	}
	var keep []string
	for _, p := range strings.Split(strings.TrimPrefix(a.URI.Params, ";"), ";") {
		if p == "" {
			continue
		}
		if k, _, _ := strings.Cut(p, "="); !strings.EqualFold(k, name) {
			keep = append(keep, p)
		}
	}
	keep = append(keep, name+"="+value)
	a.URI.Params = ";" + strings.Join(keep, ";")
	return a.String()
}

// maskContact replaces a request's or response's Contact with this node.
func (h *Hider) maskContact(m *sip.Message, sock *transport.Listener) {
	c := m.Get(sip.HdrContact)
	if c == "" || sock == nil {
		return
	}
	a, err := sip.ParseAddr(c)
	if err != nil || a.Wildcard {
		return
	}
	m.Set(sip.HdrContact, "<"+sock.URI(thcUser, false)+";"+thcParam+"="+h.seal([]string{a.URI.String()})+">")
}

// hideRequest strips a request for a hidden peer. ourRR is how many
// Record-Route entries this node put on top (0 for in-dialog requests).
func (h *Hider) hideRequest(m *sip.Message, sock *transport.Listener, ourRR int) {
	if vias := m.Values(sip.HdrVia); len(vias) > 1 {
		setValues(m, sip.HdrVia, vias[:1])
	}
	if ourRR > 0 {
		if rrs := m.Values(sip.HdrRecordRoute); len(rrs) >= 1 {
			// The callee's route set follows Record-Route order: what is
			// below our top entry comes back in that order.
			setValues(m, sip.HdrRecordRoute, []string{withParam(rrs[0], thParam, h.seal(rrs[1:]))})
		}
	}
	h.maskContact(m, sock)
	m.Del(sip.HdrUserAgent)
}

// unhideResponse restores a hidden peer's response for the caller: the
// caller's Via headers and the Record-Route entries hidden behind ours.
func (r *Request) unhideResponse(h *Hider, resp *sip.Message) {
	setValues(resp, sip.HdrVia, r.In.Values(sip.HdrVia))
	rrs := resp.Values(sip.HdrRecordRoute)
	for i, v := range rrs {
		a, err := sip.ParseAddr(v)
		if err != nil || !r.Node.IsLocal(&a.URI) {
			continue
		}
		tok, ok := a.URI.Param(thParam)
		if !ok {
			continue
		}
		hidden, ok := h.open(tok)
		if !ok {
			return
		}
		out := append(append(append([]string(nil), rrs[:i+1]...), hidden...), rrs[i+1:]...)
		setValues(resp, sip.HdrRecordRoute, out)
		return
	}
}

// hideResponse strips a response for a hidden peer (the caller): its
// Contact names this node, and the Record-Route entries above our entry
// facing the peer are sealed into it.
func (r *Request) hideResponse(h *Hider, resp *sip.Message) {
	if resp.StatusCode >= 300 {
		return
	}
	sock := r.ST.Listener()
	if r.HideUpstream && resp.StatusCode > 100 {
		rrs := resp.Values(sip.HdrRecordRoute)
		for i, v := range rrs {
			a, err := sip.ParseAddr(v)
			if err != nil || !r.Node.IsLocal(&a.URI) || !a.URI.HasParam(thParam) {
				continue
			}
			// The caller's route set is Record-Route reversed: what is
			// above our entry comes after it, nearest first.
			hidden := make([]string, 0, i)
			for j := i - 1; j >= 0; j-- {
				hidden = append(hidden, rrs[j])
			}
			setValues(resp, sip.HdrRecordRoute, append([]string{withParam(v, thParam, h.seal(hidden))}, rrs[i+1:]...))
			break
		}
	}
	h.maskContact(resp, sock)
	resp.Del(sip.HdrServer)
}

// unhideRequest restores an in-dialog request from a hidden peer: its
// Request-URI (our masked Contact) becomes the real target. It reports
// whether the request came from a hidden peer.
func (r *Request) unhideRequest(h *Hider) bool {
	m := r.Out
	u, err := sip.ParseURI(m.RequestURI)
	if err != nil || u.User != thcUser || !r.Node.IsLocal(&u) {
		return false
	}
	tok, ok := u.Param(thcParam)
	if !ok {
		return false
	}
	parts, ok := h.open(tok)
	if !ok || len(parts) != 1 {
		return false
	}
	m.RequestURI = parts[0]
	return true
}
