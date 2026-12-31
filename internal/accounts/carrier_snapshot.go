package accounts

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// CarrierDialog describes one confirmed call from an account to a trunk.
// Far holds only the headers as seen by accounts. The serving function
// still owns the carrier peer, number translation and charging session.
type CarrierDialog struct {
	Account, Core calls.Call
	Phone, Far    ReleasePhone
	TAS           bool
	TrunkLocal    netip.AddrPort
	Highest       [2]uint32 // towards the trunk and phone, before trunk translation
}

// Trunk IDs become a parameter of the rebuilt local service route.
var carrierTrunkID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)

func (d *CarrierDialog) Valid(id string) bool {
	x, y := d.Account, d.Core
	if !releaseText(id, 512) || !releaseText(x.FromTag, 256) || !releaseText(x.ToTag, 256) || x.FromTag == x.ToTag ||
		d.Highest[0] == 0 || d.Highest[0] >= 1<<31 || d.Highest[1] >= 1<<31 {
		return false
	}
	for _, c := range []calls.Call{x, y} {
		if c.CallID != id || c.Leg != "orig" || c.FromTag != x.FromTag || c.ToTag != x.ToTag ||
			c.State != "answered" || c.Created.IsZero() || c.Answered.Before(c.Created) || !c.Ended.IsZero() ||
			c.Emergency || c.Rx || c.Within != "" || c.Guest != "" || c.Adopted || c.Bequeathed || c.MediaStats != nil ||
			!releaseText(c.Caller, 1024) || !releaseText(c.Callee, 1024) {
			return false
		}
	}
	if x.Function != "accounts" || x.Key != calls.Key("accounts", id, "o") || x.Charged || x.Trunk != "" ||
		x.Media != "" && x.Media != "builtin" || !userRe.MatchString(x.UE) ||
		y.Function != "scscf" || y.Key != calls.Key("scscf", id, "orig") || y.Media != "builtin" ||
		!carrierTrunkID.MatchString(y.Trunk) || y.Caller != "tel:"+x.Caller || !sameCarrierNumber(x.Callee, y.Callee) {
		return false
	}
	p, f := d.Phone, d.Far
	if !p.validPhone(x.ToTag, x.FromTag) || !f.validHeaders(x.FromTag, x.ToTag) || p.To != f.From ||
		f != (ReleasePhone{From: f.From, To: f.To, Target: f.Target}) ||
		d.TrunkLocal.Addr() != p.Local.Addr() || d.TrunkLocal.Port() == 0 || d.TrunkLocal == p.Local {
		return false
	}
	peer, ok := d.CarrierPeer()
	return ok && peer != p.Remote && peer.Addr() != p.Local.Addr()
}

var carrierDialString = regexp.MustCompile(`^\+?[0-9]{7,15}$`)

// A national number can arrive at the account domain and reach the
// serving core at the home domain. Keep the exact digits in both records.
// The owner also checks the configured domain mapping before publication.
func sameCarrierNumber(account, core string) bool {
	if account == core {
		return true
	}
	x, e := sip.ParseURI(account)
	y, f := sip.ParseURI(core)
	return e == nil && f == nil && x.Scheme == "sip" && y.Scheme == "sip" && x.User == y.User &&
		carrierDialString.MatchString(x.User) && x.Password == "" && y.Password == "" &&
		x.Headers == "" && y.Headers == "" && x.Params == "" && y.Params == ";user=phone"
}

func (a *Accounts) carrierUser(c calls.Call) bool {
	u, ok := a.Users.Get(c.UE)
	return ok && u.Username == c.UE && u.Enabled && u.PSTN && !u.Rated && !u.Record &&
		numberRe.MatchString(u.Number) && c.Caller == "+"+u.Number
}

// A tagged fork, a second service, or a carrier Record-Route would require
// a different route on the successor. Accept just the chain seen at both
// local functions, with an optional originating TAS between them.
func (a *Accounts) carrierSnapshotRoute(d *CarrierDialog, account, serving *proxy.DialogState) bool {
	out, back := account.Callee.Routes, serving.Caller.Routes
	if len(account.Caller.Routes) != 0 || len(serving.Callee.Routes) != 0 ||
		len(out) != 2 && len(out) != 4 || len(back) != len(out)-1 {
		return false
	}
	for _, entry := range out {
		if !releaseText(entry, 1024) || entry != "<"+sip.StripAngle(entry)+">" {
			return false
		}
	}
	if len(out) == 4 {
		if !a.releaseRole(out[0], "scscf", "lr;as") || !a.releaseRole(out[1], "tas", "lr;tas=o") ||
			back[0] != out[1] || back[1] != out[0] {
			return false
		}
		d.TAS = true
		out, back = out[2:], back[2:]
	}
	acc := "sip:" + d.Phone.Local.String() + ";lr;acc=o"
	role := "lr;trunk=" + d.Core.Trunk
	if back[0] != "<"+acc+">" || account.Caller.Local != acc || account.Callee.Local != acc || out[0] == out[1] ||
		!a.releaseRole(out[0], "scscf", role) || !a.releaseRole(out[1], "scscf", role) ||
		serving.Callee.Local != sip.StripAngle(out[1]) || !failover.IsFloating(d.Phone.Local.Addr()) {
		return false
	}
	trunk := a.Cfg().Trunk(d.Core.Trunk)
	if trunk == nil || !trunk.Enabled || !trunk.AnchorMedia || !strings.EqualFold(trunk.Transport, "udp") || trunk.Listener == "" {
		return false
	}
	for _, n := range a.Engine.Nodes() {
		if n.Fn.Name() != "scscf" {
			continue
		}
		for _, l := range n.Listeners() {
			if l.Cfg.Name == trunk.Listener && l.Proto() == "UDP" && l.LocalAddr().Addr() == d.Phone.Local.Addr() &&
				serving.Callee.Local == "sip:"+l.LocalAddr().String()+";"+role && n.E.TM.IsLocal("UDP", l.LocalAddr()) == l {
				d.TrunkLocal = l.LocalAddr()
				return true
			}
		}
	}
	return false
}

// Require the sole live answer on the ordinary, unsuffixed leg. Export
// takes the dialog lock while copying targets, routes and sequence numbers.
func (a *Accounts) carrierAnswer(c calls.Call, ack *sip.Message) *proxy.DialogState {
	pd, _ := a.Calls.Value(c.Key, "dialog").(*proxy.Dialog)
	answers, _ := a.Calls.Value(c.Key, core.DataAnswers).(core.Answers)
	if pd == nil || pd.CallID != c.CallID || len(answers) != 1 || !a.InAnswer(c.Key, ack) {
		return nil
	}
	return pd.Export()
}

func (a *Accounts) carrierSnapshot(ack *proxy.Ack) (CarrierDialog, bool) {
	var d CarrierDialog
	m := ack.In
	id := m.CallID()
	seq, method, ok := m.CSeq()
	if !ok || method != sip.MethodAck || m.Method != sip.MethodAck || !releaseText(id, 512) ||
		len(ack.PoppedRoutes) != 1 || m.Count(sip.HdrCSeq) != 1 || m.Count(sip.HdrCallID) != 1 ||
		m.Count(sip.HdrFrom) != 1 || m.Count(sip.HdrTo) != 1 {
		return d, false
	}
	x, ok := a.Calls.Snapshot(calls.Key("accounts", id, "o"))
	if !ok || m.FromTag() != x.FromTag || m.ToTag() != x.ToTag || a.ReleaseDisabled(x.Key) || !a.carrierUser(x) {
		return d, false
	}
	y, ok := a.Calls.Snapshot(calls.Key("scscf", id, "orig"))
	if !ok || y.Trunk == "" || y.Callee != sip.UKNumber(sip.PlusIdentity(a.coreURI(x.Callee))) {
		return d, false
	}
	for _, key := range []string{calls.Key("accounts", id, "t"), calls.Key("scscf", id, "term"), calls.Key("scscf", id, "as"),
		calls.Key("scscf", id, "vm"), calls.Key("scscf", id, "trunk"), calls.Key("scscf", id, "ingress")} {
		if _, live := a.Calls.Get(key); live {
			return d, false
		}
	}
	ds, _ := a.Calls.Value(x.Key, dataDialogs).(*dialogSet)
	if ds == nil || !ds.call || ds.leg != "o" || ds.callID != id || ds.callerTag != x.FromTag || ds.user != x.UE {
		return d, false
	}
	ds.mu.Lock()
	from, to, count := ds.caller, ds.callees[x.ToTag], len(ds.callees)
	ds.mu.Unlock()
	if count != 1 || !to.confirmed || !to.core || to.phone {
		return d, false
	}
	pd, serving := a.carrierAnswer(x, m), a.carrierAnswer(y, m)
	if pd == nil || serving == nil || pd.CallerTag != x.FromTag || serving.CallerTag != x.FromTag ||
		from.target != pd.Caller.Target || to.target != pd.Callee.Target || !slices.Equal(to.routes, pd.Callee.Routes) ||
		serving.Caller.Target != from.target || serving.Callee.Target != to.target || seq != pd.Callee.CSeq {
		return d, false
	}
	d.Account, d.Core = x, y
	d.Highest = [2]uint32{pd.Callee.CSeq, pd.Caller.CSeq}
	d.Phone, ok = a.releasePhone(x.UE, from, pd.Caller.From, pd.Caller.To, pd.Caller.Target)
	d.Far = ReleasePhone{From: pd.Callee.From, To: pd.Callee.To, Target: pd.Callee.Target}
	if !ok || !d.Phone.source(m.Recv) || m.Recv.Socket != from.sock || m.RequestURI != d.Far.Target ||
		!a.carrierSnapshotRoute(&d, pd, serving) || !d.Valid(id) {
		return d, false
	}
	routes := m.Values(sip.HdrRoute)
	if len(routes) != len(to.routes)+1 || routes[0] != "<"+pd.Caller.Local+">" || !slices.Equal(routes[1:], to.routes) {
		return d, false
	}
	relay, _ := a.Anchor("builtin").(*media.Relay)
	if relay == nil {
		return d, false
	}
	for _, c := range []calls.Call{x, y} {
		if c.Media == "builtin" {
			if on, known := relay.Recorded(c.Key); on || !known {
				return d, false
			}
		}
	}
	return d, true
}
