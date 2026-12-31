package pcscf

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// EdgeReserve is used only after the standard incoming transaction budgets
// are full. It grants a slot, never permission to skip normal request checks.
// Bound work on the receive path and decline when a needed table is busy.
func (p *PCSCF) EdgeReserve(m *sip.Message) bool {
	defer safe.Recover(nil, "edge admission")
	if m == nil || !m.IsRequest() || m.Recv == nil || m.Recv.Loopback || !m.Recv.Src.IsValid() || len(m.Headers) > 64 {
		return false
	}
	n := len(m.RequestURI)
	for _, h := range m.Headers {
		n += len(h.Name) + len(h.Value)
	}
	if n > 8192 || m.Count(sip.HdrTo) != 1 || m.Count(sip.HdrFrom) != 1 || m.Count(sip.HdrCallID) != 1 {
		return false
	}
	switch m.Method {
	case sip.MethodRegister:
		return p.boundRenewal(m)
	case sip.MethodBye:
		return p.boundRelease(m)
	}
	return false
}

func (p *PCSCF) protectedServer(m *sip.Message) bool {
	l := sockOf(m)
	if l == nil || p.IPsec == nil || p.IPsec.Disabled || !p.protMu.TryRLock() {
		return false
	}
	defer p.protMu.RUnlock()
	return slices.Contains(p.protS[m.Recv.Proto], l)
}

func (p *PCSCF) boundRenewal(m *sip.Message) bool {
	r := m.Recv
	conn, _ := r.Conn.(*transport.Conn)
	tls := r.Secure && (r.Proto == "TLS" || r.Proto == "WSS") && conn != nil && !conn.Closed()
	if !tls && !p.protectedServer(m) {
		return false
	}
	if m.Count(sip.HdrAuthorization) != 1 || m.Count(sip.HdrExpires) > 1 || m.ToTag() != "" {
		return false
	}
	contacts := m.Values(sip.HdrContact)
	if len(contacts) != 1 {
		return false
	}
	c, err := sip.ParseAddr(contacts[0])
	if err != nil || c.Wildcard || !c.URI.IsSIP() {
		return false
	}
	expires := m.Expires()
	if v, ok := c.Param("expires"); ok {
		expires, err = strconv.Atoi(v)
		if err != nil {
			return false
		}
	}
	if expires <= 0 {
		return false
	}
	cred, err := sip.ParseAuth(m.Get(sip.HdrAuthorization))
	if err != nil || !strings.EqualFold(cred.Scheme, "Digest") {
		return false
	}
	impi := cred.Get("username")
	to, err := m.ToAddr()
	if err != nil || impi == "" {
		return false
	}
	impu := sip.IdentityKey(to.URI.String())
	from, err := m.FromAddr()
	if err != nil || impu == "" || sip.IdentityKey(from.URI.String()) != impu {
		return false
	}
	uri := c.URI.String()
	key := contactKey(uri)
	if !p.ues.mu.TryRLock() {
		return false
	}
	defer p.ues.mu.RUnlock()
	u := p.ues.byContact[key]
	if u == nil || u.Contact != uri || u.IMPI != impi || u.Proto != r.Proto || !u.Expires.After(time.Now()) ||
		!slices.Contains(u.IMPUs, impu) {
		return false
	}
	if tls {
		return u.conn == conn && u.Src == r.Src
	}
	// An SA offered for an unfinished authentication or already retiring
	// does not qualify. Only the active kernel-backed uplink does.
	sa := u.SA
	return sa != nil && sa.Kernel && int(r.Local.Port()) == sa.PortPS &&
		int(r.Src.Port()) == sa.PortUC && matchesAssociation(sa, r.Local, r.Src)
}

func (p *PCSCF) boundRelease(m *sip.Message) bool {
	if p.Node == nil || p.Env == nil || p.Calls == nil || p.routeKey.Load() == nil {
		return false
	}
	first, err := sip.ParseAddr(m.First(sip.HdrRoute))
	if err != nil || !first.URI.HasParam("ue") || !p.Node.IsLocal(&first.URI) {
		return false
	}
	key := p.legKeyOf([]sip.Addr{first}, m.CallID())
	from, to := m.FromTag(), m.ToTag()
	if first.URI.HasParam("term") {
		from, to = to, from
	}
	if key == "" || !p.Calls.MatchesRelease(key, m.CallID(), m.Recv.Src.Addr().Unmap().String(), from, to) {
		return false
	}
	// Verify the route supplied to this handset using the same check as
	// the handler. Leave the input untouched for the transaction layer.
	out := m.Clone()
	out.PopFirst(sip.HdrRoute)
	for p.Node.IsLocalString(out.First(sip.HdrRoute)) {
		out.PopFirst(sip.HdrRoute)
	}
	_, code := p.handsetRoute([]sip.Addr{first}, out)
	return code == 0
}
