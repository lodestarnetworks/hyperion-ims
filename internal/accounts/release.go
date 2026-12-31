package accounts

// A promoted standby may release one confirmed dialog through the same
// local services. This does not authorise call setup, transfers, target
// changes or content negotiation.
import (
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

type ReleaseHooks struct {
	Publish        func(ReleaseDialog)
	Withdraw       func(calls.Call)
	Lookup         func(string) (ReleaseDialog, string, func() ([2]media.Stats, bool), bool)
	PublishCarrier func(CarrierDialog)
	LookupCarrier  func(string) (CarrierDialog, string, func() (*media.Stats, bool), bool)
}

func (a *Accounts) SetReleaseHooks(h *ReleaseHooks) { a.releaseHooks.Store(h) }

// ReleaseDialog is sealed before replication. No SIP bodies, authentication
// headers, media keys or socket handles are transmitted.
type ReleaseDialog struct {
	Calls       [2]calls.Call
	Phones      [2]ReleasePhone
	CoreCreated time.Time
	CoreSteps   []string
	Highest     [2]uint32
}

type ReleasePhone struct {
	Local, Remote                   netip.AddrPort
	Listener, Contact, Registration string
	Sequence                        uint32
	// Header values for a request sent to this endpoint. They cannot
	// select a socket or an intermediate hop.
	From, To, Target string
}

const releaseKey = "acc_release"

func (a *Accounts) releaseRole(value, fn, params string) bool {
	u, err := sip.ParseURI(sip.StripAngle(value))
	if err != nil || u.Scheme != "sip" || u.User != "" || u.Password != "" || u.Headers != "" || u.Params != ";"+params {
		return false
	}
	for _, n := range a.Engine.Nodes() {
		if n.Fn.Name() == fn && n.IsLocal(&u) {
			return true
		}
	}
	return false
}

// Accept only a single local service chain independently seen from both
// sides. Keep roles instead of next-hop addresses from Record-Route.
func (a *Accounts) localSteps(out, back []string) ([]string, bool) {
	if len(out) != len(back) || len(out) < 2 || len(out) > 6 {
		return nil, false
	}
	role := a.releaseRole
	n := len(out) - 1
	if !role(out[n], "accounts", "lr;acc=t") || !role(back[n], "accounts", "lr;acc=o") {
		return nil, false
	}
	steps := make([]string, 0, n)
	for i, h := range out[:n] {
		if h != back[n-1-i] {
			return nil, false
		}
		switch {
		case role(h, "scscf", "lr;as"):
			steps = append(steps, "as")
		case role(h, "scscf", "lr;term"):
			steps = append(steps, "term")
		case role(h, "tas", "lr;tas=o"):
			steps = append(steps, "tas=o")
		case role(h, "tas", "lr;tas=t"):
			steps = append(steps, "tas=t")
		default:
			return nil, false
		}
	}
	return steps, validSteps(steps)
}

func validSteps(s []string) bool {
	return slices.Equal(s, []string{"term"}) || slices.Equal(s, []string{"as", "tas=o", "term"}) ||
		slices.Equal(s, []string{"as", "tas=t", "term"}) || slices.Equal(s, []string{"as", "tas=o", "as", "tas=t", "term"})
}

func releaseText(s string, max int) bool {
	return s != "" && len(s) <= max && !strings.ContainsAny(s, "\r\n\x00")
}

func (d *ReleaseDialog) Valid(id string) bool {
	x, y := d.Calls[0], d.Calls[1]
	if !releaseText(id, 512) || !validSteps(d.CoreSteps) || d.CoreCreated.IsZero() ||
		!releaseText(x.FromTag, 256) || !releaseText(x.ToTag, 256) || x.FromTag == x.ToTag ||
		x.UE == y.UE || d.Phones[0].Local != d.Phones[1].Local || d.Phones[0].Remote == d.Phones[1].Remote ||
		d.Highest[0] == 0 || d.Highest[0] >= 1<<31 || d.Highest[1] >= 1<<31 {
		return false
	}
	for i, c := range d.Calls {
		if c.CallID != id || c.Function != "accounts" || c.Leg != [2]string{"orig", "term"}[i] ||
			c.Key != calls.Key("accounts", id, [2]string{"o", "t"}[i]) || c.FromTag != x.FromTag || c.ToTag != x.ToTag ||
			c.State != "answered" || c.Created.IsZero() || c.Answered.Before(c.Created) || !c.Ended.IsZero() ||
			c.Charged || c.Emergency || c.Rx || c.Trunk != "" || c.Media != "builtin" || !userRe.MatchString(c.UE) ||
			!releaseText(c.Caller, 1024) || !releaseText(c.Callee, 1024) {
			return false
		}
		tags := [2]string{x.ToTag, x.FromTag}
		if !d.Phones[i].validPhone(tags[i], tags[1-i]) {
			return false
		}
	}
	return true
}

func (p ReleasePhone) validPhone(from, to string) bool {
	if !p.Local.Addr().IsGlobalUnicast() || p.Local.Port() == 0 || !p.Remote.Addr().IsGlobalUnicast() ||
		p.Remote.Port() == 0 || p.Remote.Addr() == p.Local.Addr() || p.Sequence == 0 || p.Sequence >= 1<<31 ||
		!releaseText(p.Listener, 128) || !releaseText(p.Registration, 512) || !releaseText(p.Contact, 1024) {
		return false
	}
	u, err := sip.ParseURI(p.Contact)
	return err == nil && u.Scheme == "sip" && u.Password == "" && u.Headers == "" && p.validHeaders(from, to)
}

func (p ReleasePhone) validHeaders(from, to string) bool {
	if !releaseText(p.From, 1024) || !releaseText(p.To, 1024) || !releaseText(p.Target, 1024) {
		return false
	}
	u, err := sip.ParseURI(p.Target)
	if err != nil || u.Scheme != "sip" || u.Password != "" || u.Headers != "" {
		return false
	}
	for j, value := range []string{p.From, p.To} {
		v, err := sip.ParseAddr(value)
		if err != nil || v.URI.Password != "" || v.URI.Headers != "" {
			return false
		}
		tag, ok := v.Param("tag")
		if !ok || tag != [2]string{from, to}[j] {
			return false
		}
	}
	return true
}

const noRelease = "acc_release_disabled"

func (a *Accounts) releaseUser(name string) bool {
	u, ok := a.Users.Get(name)
	return ok && u.Enabled && u.Username == name && !u.Record && !u.Rated
}

// ReleaseDisabled also fences a delayed ACK after a target refresh.
func (a *Accounts) ReleaseDisabled(key string) bool {
	return a.Calls.Value(key, noRelease) == true
}

func (a *Accounts) disableRelease(id string) {
	h := a.releaseHooks.Load()
	if h == nil {
		return
	}
	var withdraw calls.Call
	a.Calls.Update(calls.Key("accounts", id, "o"), func(c *calls.Call) {
		if c.State == "answered" && c.Data[noRelease] != true {
			c.Data[noRelease] = true
			withdraw = calls.Call{Function: c.Function, Key: c.Key, CallID: id, Created: c.Created}
		}
	})
	if withdraw.Key != "" {
		h.Withdraw(withdraw)
	}
}

func (a *Accounts) releasePhone(user string, p party, from, to, target string) (ReleasePhone, bool) {
	if !p.phone || len(p.routes) != 0 || p.user != user || p.bindContact == "" || p.flow.Proto != "UDP" || p.flow.Conn != nil || p.sock == nil {
		return ReleasePhone{}, false
	}
	b := a.bindingOf(user, p.bindContact)
	if b == nil || b.Listener != p.sock.Cfg.Name || b.Received != p.flow.Addr.String() || !strings.EqualFold(b.Proto, "udp") {
		return ReleasePhone{}, false
	}
	return ReleasePhone{Local: p.sock.LocalAddr(), Remote: p.flow.Addr, Listener: b.Listener, Contact: b.Contact,
		Registration: b.CallID, Sequence: b.CSeq, From: from, To: to, Target: target}, true
}

func (a *Accounts) releaseSnapshot(id string) (ReleaseDialog, bool) {
	var d ReleaseDialog
	var out, back []string
	for i, leg := range []string{"o", "t"} {
		k := calls.Key("accounts", id, leg)
		c, ok := a.Calls.Snapshot(k)
		if !ok || c.State != "answered" || a.ReleaseDisabled(k) || !a.releaseUser(c.UE) {
			return d, false
		}
		ds, _ := a.Calls.Value(k, dataDialogs).(*dialogSet)
		pd, _ := a.Calls.Value(k, "dialog").(*proxy.Dialog)
		if ds == nil || pd == nil || !ds.call || ds.callerTag != c.FromTag || ds.user != c.UE {
			return d, false
		}
		from, to, _, known := ds.ends(c.FromTag, c.ToTag)
		if !known || !to.confirmed {
			return d, false
		}
		p := from
		hdrFrom, hdrTo, target := pd.Caller.From, pd.Caller.To, pd.Caller.Target
		if i == 0 {
			if !to.core || to.phone {
				return d, false
			}
			out = to.routes
		} else {
			if !from.core || from.phone {
				return d, false
			}
			back = from.routes
			p = to
			hdrFrom, hdrTo, target = pd.Callee.From, pd.Callee.To, pd.Callee.Target
		}
		d.Phones[i], ok = a.releasePhone(c.UE, p, hdrFrom, hdrTo, target)
		if !ok {
			return d, false
		}
		d.Calls[i] = c
		forward, reverse := pd.Sequences()
		d.Highest[0], d.Highest[1] = max(d.Highest[0], forward), max(d.Highest[1], reverse)
	}
	serving, ok := a.Calls.Snapshot(calls.Key("scscf", id, "term"))
	if !ok || serving.State != "answered" || serving.FromTag != d.Calls[0].FromTag || serving.ToTag != d.Calls[0].ToTag ||
		serving.Trunk != "" || serving.Charged || serving.Emergency || serving.Media != "" {
		return d, false
	}
	d.CoreCreated = serving.Created
	d.CoreSteps, ok = a.localSteps(out, back)
	return d, ok && d.Valid(id)
}

func (a *Accounts) publishRelease(ack *proxy.Ack, leg string) {
	h := a.releaseHooks.Load()
	if h == nil || leg != "o" || ack.In.Recv == nil || ack.In.Recv.Loopback {
		return
	}
	if h.Publish != nil {
		if d, ok := a.releaseSnapshot(ack.In.CallID()); ok {
			if ack.In.FromTag() == d.Calls[0].FromTag && ack.In.ToTag() == d.Calls[0].ToTag && d.Phones[0].source(ack.In.Recv) {
				h.Publish(d)
			}
			return
		}
	}
	if h.PublishCarrier != nil {
		if d, ok := a.carrierSnapshot(ack); ok {
			h.PublishCarrier(d)
		}
	}
}

func (p ReleasePhone) source(rv *sip.RecvInfo) bool {
	if rv == nil || rv.Loopback || rv.Conn != nil || rv.Proto != "UDP" || rv.Local != p.Local || rv.Src != p.Remote {
		return false
	}
	l, _ := rv.Socket.(*transport.Listener)
	return l != nil && l.Cfg.Name == p.Listener && l.LocalAddr() == p.Local && l.Proto() == "UDP"
}

// An expired, withdrawn or superseded binding cannot prove ownership.
func (a *Accounts) releaseBindings(d *ReleaseDialog, owner string) bool {
	return a.releaseBindingsFor(d.Calls[:], d.Phones[:], owner)
}

func (a *Accounts) releaseBindingsFor(legs []calls.Call, phones []ReleasePhone, owner string) bool {
	for _, c := range legs {
		if !a.releaseUser(c.UE) {
			return false
		}
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	now := time.Now()
	for i, c := range legs {
		p := phones[i]
		for _, b := range a.binds[c.UE] {
			if b.live(now) && (b.Contact == p.Contact || b.Received == p.Remote.String()) {
				return false
			}
		}
		found := false
		for node, rows := range a.remote[c.UE] {
			for _, b := range rows {
				if !b.live(now) || b.Contact != p.Contact && b.Received != p.Remote.String() {
					continue
				}
				if found || node != owner || b.User != c.UE || b.Contact != p.Contact || b.Received != p.Remote.String() ||
					b.Listener != p.Listener || !strings.EqualFold(b.Proto, "udp") || b.CallID != p.Registration ||
					b.CSeq < p.Sequence || b.CSeq >= 1<<31 {
					return false
				}
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// Rebuild the service chain with this node's own local listeners. Neither
// the inbound BYE's Request-URI nor its subsequent Route fields are used.
func (a *Accounts) releaseRoutes(d *ReleaseDialog, side int) ([]string, bool) {
	steps := slices.Clone(d.CoreSteps)
	if side == 1 {
		slices.Reverse(steps)
	}
	routes, ok := a.localReleaseRoutes(steps)
	if !ok {
		return nil, false
	}
	return append(routes, "<sip:"+d.Phones[1-side].Local.String()+";lr;acc="+[2]string{"t", "o"}[side]+">"), true
}

func (a *Accounts) localReleaseRoutes(steps []string) ([]string, bool) {
	var routes []string
	for _, step := range steps {
		role := "scscf"
		if strings.HasPrefix(step, "tas=") {
			role = "tas"
		}
		hop := ""
		for _, n := range a.Engine.Nodes() {
			if n.Fn.Name() != role {
				continue
			}
			for _, l := range n.Listeners() {
				if l.Proto() != "UDP" || l.LocalAddr().Addr().IsUnspecified() || n.E.TM.IsLocal("UDP", l.LocalAddr()) != l {
					continue
				}
				hop = "<sip:" + l.LocalAddr().String() + ";lr;" + step + ">"
				break
			}
		}
		if hop == "" {
			return nil, false
		}
		routes = append(routes, hop)
	}
	return routes, true
}

// Only the in-memory handoff of this BYE can take the final hop.
type returningRelease struct {
	phone    ReleasePhone
	listener *transport.Listener
	from, to string
	seq      uint32
	sent     atomic.Bool
}

func releaseHeaders(r *proxy.Request, p ReleasePhone) {
	for _, h := range phoneHeaders {
		r.Out.Del(h)
	}
	r.Out.Del(sip.HdrRoute)
	r.Out.Del(sip.HdrRecordRoute)
	r.Out.SetBody("", nil)
	r.Out.RequestURI = p.Target
	r.Out.Set(sip.HdrFrom, p.From)
	r.Out.Set(sip.HdrTo, p.To)
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		resp.Set(sip.HdrFrom, r.In.Get(sip.HdrFrom))
		resp.Set(sip.HdrTo, r.In.Get(sip.HdrTo))
		if prev != nil {
			return prev(b, resp)
		}
		return true
	}
}

func (d *ReleaseDialog) sender(m *sip.Message, leg string) (int, uint32, int) {
	c := d.Calls[0]
	side := 0
	switch {
	case leg == "o" && m.FromTag() == c.FromTag && m.ToTag() == c.ToTag:
	case leg == "t" && m.FromTag() == c.ToTag && m.ToTag() == c.FromTag:
		side = 1
	default:
		return 0, 0, 481
	}
	if !d.Phones[side].source(m.Recv) {
		return 0, 0, 403
	}
	seq, method, ok := m.CSeq()
	if !ok || m.Method != sip.MethodBye || method != sip.MethodBye || seq <= d.Highest[side] || seq >= 1<<31 {
		return 0, 0, 481
	}
	return side, seq, 0
}

func (a *Accounts) recoverRelease(r *proxy.Request, leg string) bool {
	h := a.releaseHooks.Load()
	m := r.In
	if h == nil || m.Method != sip.MethodBye || m.Recv == nil || !releaseText(m.CallID(), 512) {
		return false
	}
	key := calls.Key("accounts", m.CallID(), leg)
	if m.Recv.Loopback {
		transit, _ := a.Calls.Value(key, releaseKey).(*returningRelease)
		seq, method, ok := m.CSeq()
		if transit == nil || !ok || method != sip.MethodBye || seq != transit.seq || m.FromTag() != transit.from || m.ToTag() != transit.to || !transit.sent.CompareAndSwap(false, true) {
			return false
		}
		releaseHeaders(r, transit.phone)
		dst := transport.Target{Proto: "UDP", Addr: transit.phone.Remote}
		r.ForwardOrFail(proxy.Target{Dst: &dst, Listener: transit.listener})
		return true
	}
	if h.LookupCarrier != nil && leg == "o" && a.phoneHangup(r, h) {
		return true
	}
	if h.Lookup == nil {
		return false
	}
	d, owner, consume, ok := h.Lookup(m.CallID())
	if !ok || consume == nil || !d.Valid(m.CallID()) {
		return false
	}
	side, seq, code := d.sender(m, leg)
	if code != 0 {
		if code == 403 {
			a.refuse("request", refusedSender, m)
			r.Reply(403, "Forbidden", nil)
			return true
		}
		return false
	}
	if !a.releaseBindings(&d, owner) {
		return false
	}
	far := d.Phones[1-side]
	var sink *transport.Listener
	for _, l := range a.Node.Listeners() {
		if l.Proto() == "UDP" && l.Cfg.Name == far.Listener && l.LocalAddr() == far.Local {
			sink = l
			break
		}
	}
	if sink == nil || a.Engine.CoreAddr(far.Remote.Addr()) || a.Engine.TM.IsLocal("UDP", far.Remote) != nil {
		return false
	}
	routes, ok := a.releaseRoutes(&d, side)
	if !ok {
		return false
	}
	releaseHeaders(r, far)
	target, status, _, _ := a.hopTo(r.Ctx, party{core: true, routes: routes, target: far.Target}, r.Out)
	if status != 0 || target.Dst == nil || a.Engine.TM.IsLocal("UDP", target.Dst.Addr) == nil {
		return false
	}
	for _, c := range d.Calls {
		if _, ok := a.Calls.Get(c.Key); ok {
			return false
		}
	}
	stats, ok := consume()
	if !ok {
		return false
	}
	transit := &returningRelease{phone: far, listener: sink, from: m.FromTag(), to: m.ToTag(), seq: seq}
	pair := [2]*calls.Call{&d.Calls[0], &d.Calls[1]}
	for i, c := range pair {
		c.MediaStats = &stats[i]
	}
	pair[1-side].Data = map[string]any{releaseKey: transit}
	if !a.Calls.AdoptAnsweredPair(pair) {
		return false
	}
	// The transaction's actual downstream result is relayed to the releasing
	// phone. No success is synthesised if the other party is unreachable.
	a.finishRelease(r, pair[:]...)
	r.ForwardOrFail(target)
	return true
}

func (a *Accounts) finishRelease(r *proxy.Request, legs ...*calls.Call) {
	prev := r.OnDone
	r.OnDone = func(final *sip.Message) {
		status, reason := 408, "BYE timed out after takeover"
		if final != nil {
			status, reason = final.StatusCode, final.Reason
		}
		for _, c := range legs {
			a.Calls.EndOwned(c.Key, c, status, reason, "party")
		}
		if prev != nil {
			prev(final)
		}
	}
}
