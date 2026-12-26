package pcscf

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"slices"
	"strconv"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/statefile"
)

// A handset's requests inside a dialog follow the route set it learnt
// when the dialog began (RFC 3261 §12.1, §12.2.1.1). The P-CSCF holds
// them to it, as TS 24.229 has the P-CSCF check a subsequent request's
// Route against the Record-Route recorded for the dialog: anything else
// would make it a relay that sends whatever a handset writes to any host,
// with the core's address as the source. Rather than keep every route
// set, the P-CSCF signs the Record-Route entry it gives the handset (the
// entry with the ue marker) with what lies behind it: the Call-ID, the
// entry itself and the rest of the route set as the handset will send it
// (with no rest, the remote target the request then goes to). A handset
// sends the entry back unchanged in every request of the dialog, and a
// request whose entry or route set does not match is refused. RFC 3261
// §16.7 lets a proxy rewrite its own Record-Route entry in a response,
// which is how the caller's side gets its signed entry; the callee's side
// gets it in the request.

// routeParam carries the signature on the handset-facing Record-Route.
const routeParam = "rs"

// routeKeyFile is where the signing key is kept, beside the registration
// snapshot, so that dialogs outlive a restart as registrations do.
const routeKeyFile = "pcscf-route.key"

// routeSecret is the key that signs handset route sets: the one kept on
// disk once Start has read it, a key of this process until then.
func (p *PCSCF) routeSecret() *[32]byte {
	if k := p.routeKey.Load(); k != nil {
		return k
	}
	k := new([32]byte)
	_, _ = rand.Read(k[:])
	if p.routeKey.CompareAndSwap(nil, k) {
		return k
	}
	return p.routeKey.Load()
}

// loadRouteKey reads the signing key from path, or keeps the current one
// there when there is none yet. It reports whether it made the file: the
// first start with route signing, when every dialog in progress was set
// up without it (legacy_route.go).
func (p *PCSCF) loadRouteKey(path string) (created bool) {
	missing := false
	if b, err := os.ReadFile(path); err == nil {
		raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err == nil && len(raw) == 32 {
			k := new([32]byte)
			copy(k[:], raw)
			p.routeKey.Store(k)
			return false
		}
		p.Log.Warn("P-CSCF dialog route key unreadable; a new one is made (handsets' requests in dialogs begun earlier are refused)", "file", path)
	} else if !os.IsNotExist(err) {
		p.Log.Warn("P-CSCF dialog route key not read; a key of this run is used", "file", path, "err", err)
		return false
	} else {
		missing = true
	}
	k := p.routeSecret()
	if err := statefile.Replace(path, []byte(hex.EncodeToString(k[:])+"\n")); err != nil {
		p.Log.Warn("P-CSCF dialog route key not saved; handsets' requests in dialogs begun before a restart will be refused", "file", path, "err", err)
		return false
	}
	return missing
}

// canonURI is a URI as routing sees it, so that a handset may rewrite the
// spelling of an entry (case, default port, parameter order) but not
// where it leads. The parameter drop is left out (the signature itself).
func canonURI(u sip.URI, drop string) string {
	var params []string
	for _, item := range strings.Split(u.Params, ";") {
		item = strings.ToLower(strings.TrimSpace(item))
		if item == "" {
			continue
		}
		if name, _, _ := strings.Cut(item, "="); strings.TrimSpace(name) == drop {
			continue
		}
		params = append(params, item)
	}
	slices.Sort(params)
	return u.Scheme + ":" + u.User + "@" + strings.ToLower(u.HostAddr()) + ":" + strconv.Itoa(u.PortOrDefault()) +
		";" + strings.Join(params, ";") + "?" + u.Headers
}

// canonRoute is canonURI for a Route or Record-Route value.
func canonRoute(v string) string {
	a, err := sip.ParseAddr(v)
	if err != nil {
		return "!" + strings.TrimSpace(v)
	}
	return canonURI(a.URI, "")
}

// canonTarget is where a request with no route set goes: the remote
// target's host, port, transport and maddr, not its user part.
func canonTarget(uri string) string {
	u, err := sip.ParseURI(sip.StripAngle(uri))
	if err != nil {
		return "!" + strings.TrimSpace(uri)
	}
	t, _ := u.Param("transport")
	maddr, _ := u.Param("maddr")
	return u.Scheme + ":" + strings.ToLower(u.HostAddr()) + ":" + strconv.Itoa(u.PortOrDefault()) + ";" +
		strings.ToLower(t) + ";" + strings.ToLower(maddr)
}

// routeMAC signs a handset's entry of a dialog with the route set behind
// it (rest, next hop first) and, when there is none, the remote target.
func (p *PCSCF) routeMAC(callID string, entry sip.URI, rest []string, target string) string {
	k := p.routeSecret()
	h := hmac.New(sha256.New, k[:])
	put := func(s string) {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	put("hyperion-pcscf-route-1")
	put(callID)
	put(canonURI(entry, routeParam))
	put(strconv.Itoa(len(rest)))
	for _, v := range rest {
		put(canonRoute(v))
	}
	if len(rest) == 0 {
		put(canonTarget(target))
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// beyondUs drops the leading entries of a route set that address this
// node: the P-CSCF removes them from a request (RFC 3261 §16.4) before it
// looks at the rest.
func (p *PCSCF) beyondUs(routes []string) []string {
	for len(routes) > 0 && p.Node.IsLocalString(routes[0]) {
		routes = routes[1:]
	}
	return routes
}

// signedEntry is a handset-facing Record-Route URI with its signature.
func (p *PCSCF) signedEntry(entry, callID string, rest []string, target string) string {
	u, err := sip.ParseURI(entry)
	if err != nil {
		return entry
	}
	return entry + ";" + routeParam + "=" + p.routeMAC(callID, u, p.beyondUs(rest), target)
}

// signReplies has every response that sets up a dialog with the handset
// (a 1xx with a To tag, a 2xx) carry the signed form of entry, the
// Record-Route this P-CSCF gave the handset in the request it sent: the
// route set behind it is known only once the response has come back.
func (p *PCSCF) signReplies(r *proxy.Request, entry string) {
	callID := r.In.CallID()
	entryURI, err := sip.ParseURI(entry)
	if err != nil {
		return
	}
	want := canonURI(entryURI, routeParam)
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if prev != nil && !prev(b, resp) {
			return false
		}
		if resp.StatusCode <= 100 || resp.StatusCode >= 300 || resp.ToTag() == "" || b == nil || b.Req == nil {
			return true
		}
		rr := resp.Values(sip.HdrRecordRoute)
		// Ours and the handset's own entries are the last ones, as the
		// request carried them: ours facing the core, then ours facing the
		// handset.
		at := len(rr) - len(b.Req.Values(sip.HdrRecordRoute)) + 1
		if at < 1 || at >= len(rr) {
			return true
		}
		a, err := sip.ParseAddr(rr[at])
		if err != nil || canonURI(a.URI, routeParam) != want {
			return true
		}
		rest := make([]string, 0, at)
		for i := at - 1; i >= 0; i-- {
			rest = append(rest, rr[i])
		}
		target := ""
		if c, err := sip.ParseAddr(resp.First(sip.HdrContact)); err == nil {
			target = c.URI.String()
		}
		rr[at] = "<" + p.signedEntry(entry, callID, rest, target) + ">"
		resp.Del(sip.HdrRecordRoute)
		for _, v := range rr {
			resp.Add(sip.HdrRecordRoute, v)
		}
		return true
	}
}

// handsetSide reports whether a request in a dialog came from the handset
// side: from anywhere but the core, or through the entry this P-CSCF gave
// a handset (the core never sends there).
func (p *PCSCF) handsetSide(m *sip.Message, popped []sip.Addr) bool {
	if !p.fromNetwork(m) {
		return true
	}
	return len(popped) > 0 && popped[0].URI.HasParam("ue") && m.Recv != nil && !m.Recv.Loopback
}

// handsetRoute checks a handset's request in a dialog against the signed
// entry it came through (out is the request with this node's own Route
// entries removed). It returns that entry, or the response that refuses
// the request: 481 when it names no dialog this P-CSCF set up for a
// handset, 403 when its route set is not the one recorded.
func (p *PCSCF) handsetRoute(popped []sip.Addr, out *sip.Message) (sip.Addr, int) {
	for _, a := range popped {
		sig, ok := a.URI.Param(routeParam)
		if !ok {
			continue
		}
		rest := out.Values(sip.HdrRoute)
		// Forwarding takes the first value of the first Route field
		// (proxy.Node.nextHops), and the Request-URI when that is empty,
		// which the signature covers only when no Route is left: the
		// route set checked must be the one the request goes by (as in
		// coreHop).
		if len(rest) > 0 && out.First(sip.HdrRoute) != rest[0] {
			return a, 403
		}
		want := p.routeMAC(out.CallID(), a.URI, rest, out.RequestURI)
		if hmac.Equal([]byte(strings.ToLower(sig)), []byte(want)) {
			return a, 0
		}
		return a, 403
	}
	return sip.Addr{}, 481
}
