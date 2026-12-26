// Package icscf is the Interrogating-CSCF (TS 24.229 §5.3): it asks the
// HSS which S-CSCF serves a user (Cx UAR for registrations, LIR for
// terminating requests), selects an S-CSCF by capabilities when none is
// assigned, and re-selects when the assigned one does not answer.
package icscf

import (
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/cx"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// ICSCF is the interrogating CSCF.
type ICSCF struct {
	*core.Env
	Node *proxy.Node
	Dia  *d.Node
	Cx   *cx.Client
}

// New creates the I-CSCF.
func New(env *core.Env, dia *d.Node) *ICSCF {
	c := env.Cfg()
	dia.Advertise(cx.App)
	return &ICSCF{Env: env, Dia: dia, Cx: &cx.Client{Node: dia, Open5GS280Domain: env.Open5GS280Domain, DestRealm: c.ICSCF.HSSRealm, DestHost: c.ICSCF.HSSHost}}
}

// Name implements proxy.Function.
func (i *ICSCF) Name() string { return "icscf" }

// Reconfigure applies new settings.
func (i *ICSCF) Reconfigure(c *config.Config) {
	i.Cx.DestRealm, i.Cx.DestHost = c.ICSCF.HSSRealm, c.ICSCF.HSSHost
}

// NodeConfig derives proxy settings.
func NodeConfig(c *config.Config) proxy.NodeConfig {
	return proxy.NodeConfig{NoResponse: c.Timers.NoResponse.Duration, Ringing: c.Timers.Ringing.Duration, Aliases: c.ICSCF.Aliases}
}

// OnRequest implements proxy.Function.
func (i *ICSCF) OnRequest(r *proxy.Request) {
	i.M.Requests.With("icscf", r.In.Method).Inc()
	outside := !i.Node.E.FromCore(r.In)
	switch {
	case r.In.Method == sip.MethodRegister:
		if outside {
			stripOutside(r.Out)
		}
		i.register(r)
	case r.In.Method == sip.MethodOptions && i.forUs(r):
		// Asked of the I-CSCF itself (RFC 3261 §11), as monitoring does to
		// see that it answers: answered here, without asking the HSS
		// where a user is.
		r.Reply(200, "OK", []sip.Header{{Name: sip.HdrAllow, Value: "INVITE, ACK, CANCEL, BYE, OPTIONS, REGISTER, SUBSCRIBE, NOTIFY, PRACK, UPDATE, MESSAGE, INFO, REFER, PUBLISH"}})
	case r.IsInDialog():
		if outside {
			// The I-CSCF never record-routes (TS 24.229 §5.3.2.1), so no
			// dialog brings a request from outside the core back through
			// it: relaying one would hand the core a request nobody
			// checked (RFC 3261 §12.2.2).
			r.Reply(481, "Call/Transaction Does Not Exist", nil)
			return
		}
		if r.Out.First(sip.HdrRoute) == "" {
			// Nor does a dialog's route set end here: with no Route left
			// the request would go to its Request-URI, wherever whoever
			// wrote it chose, a handset or a phone whose request a core
			// node relayed.
			r.Reply(481, "Call/Transaction Does Not Exist", nil)
			return
		}
		r.ForwardOrFail(proxy.Target{})
	default:
		if outside {
			if smsRelay(r.In) {
				r.Reply(403, "Forbidden (SMS relay messages come from the service centre)", nil)
				return
			}
			stripOutside(r.Out)
		}
		i.terminating(r)
	}
}

// forUs: the request names this node itself (one of its addresses or
// aliases), with no route to follow.
func (i *ICSCF) forUs(r *proxy.Request) bool {
	if r.Out.Has(sip.HdrRoute) {
		return false
	}
	u, err := sip.ParseURI(r.Out.RequestURI)
	return err == nil && i.Node.IsLocal(&u)
}

// OnAck implements proxy.Function. An ACK from outside the core is for no
// dialog the I-CSCF is part of (it never record-routes) and is dropped,
// like the other requests of such a dialog, as is one from inside it with
// no Route left (OnRequest).
func (i *ICSCF) OnAck(a *proxy.Ack) {
	if !i.Node.E.FromCore(a.In) || a.Out.First(sip.HdrRoute) == "" {
		return
	}
	_ = a.Forward(proxy.Target{})
}

// select picks S-CSCFs for the given capabilities, best first.
func (i *ICSCF) selectSCSCF(caps *cx.Capabilities, exclude string) []string {
	var out []string
	seen := map[string]bool{exclude: true}
	add := func(n string) {
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if caps != nil {
		for _, n := range caps.ServerNames {
			add(n)
		}
	}
	type cand struct {
		name  string
		score int
	}
	var cands []cand
	for _, s := range i.Cfg().ICSCF.SCSCFs {
		have := map[uint32]bool{}
		for _, c := range s.Capabilities {
			have[c] = true
		}
		ok := true
		score := 0
		if caps != nil {
			for _, m := range caps.Mandatory {
				ok = ok && have[m]
			}
			for _, o := range caps.Optional {
				if have[o] {
					score++
				}
			}
		}
		if ok {
			cands = append(cands, cand{s.Name, score})
		}
	}
	for len(cands) > 0 {
		best := 0
		for j := range cands {
			if cands[j].score > cands[best].score {
				best = j
			}
		}
		add(cands[best].name)
		cands = append(cands[:best], cands[best+1:]...)
	}
	if sc := i.Cfg().SCSCF; sc.Enabled && sc.Name != "" {
		add(sc.Name) // co-located S-CSCF as the last resort
	}
	return out
}

func impiOf(m *sip.Message, impu string) string {
	if v := m.Get(sip.HdrAuthorization); v != "" {
		if a, err := sip.ParseAuth(v); err == nil && a.Get("username") != "" {
			return a.Get("username")
		}
	}
	return strings.TrimPrefix(strings.TrimPrefix(impu, "sip:"), "sips:")
}

func failureCode(res cx.Result) (int, string) {
	if res.Experimental {
		switch res.Code {
		case d.ExpErrorUserUnknown, d.ExpErrorIdentitiesDontMatch:
			return 403, "Forbidden (user unknown)"
		case d.ExpErrorRoamingNotAllowed:
			return 403, "Forbidden (roaming not allowed)"
		case d.ExpErrorIdentityNotRegistered:
			return 403, "Forbidden (not registered)"
		}
	}
	if res.Code == d.ResultAuthorizationRejected {
		return 403, "Forbidden (authorization rejected)"
	}
	return 480, "Temporarily Unavailable (HSS)"
}

// visitedNetwork is the Visited-Network-Identifier for a UAR: the network
// the P-CSCF named in P-Visited-Network-ID (TS 24.229 §5.2.2.1). The AVP
// is mandatory in a UAR (TS 29.229 §6.1.1), so a REGISTER whose P-CSCF
// named none (one that does not insert the header) is taken to come from
// the home network: the P-CSCF's configured name, else the IMS domain.
func visitedNetwork(m *sip.Message, c *config.Config) string {
	if v := sip.FirstVisitedNetwork(m.GetAll(sip.HdrPVisitedNetworkID)); v != "" {
		return v
	}
	if v := strings.TrimSpace(c.PCSCF.VisitedNetworkID); v != "" {
		return v
	}
	return c.IMS.Domain
}

// register implements TS 24.229 §5.3.1.
func (i *ICSCF) register(r *proxy.Request) {
	to, err := r.In.ToAddr()
	if err != nil {
		r.Reply(400, "Bad Request", nil)
		return
	}
	impu := to.URI.AOR()
	impi := impiOf(r.In, impu)
	authType := cx.UATRegistration
	if r.In.Expires() == 0 {
		dereg := true
		for _, c := range r.In.Values(sip.HdrContact) {
			if a, err := sip.ParseAddr(c); err == nil && !a.Wildcard {
				if v, ok := a.Param("expires"); !ok || v != "0" {
					dereg = false
				}
			}
		}
		if dereg {
			authType = cx.UATDeRegistration
		}
	}
	ctx, cancel := i.Ctx(r.Ctx)
	visited := visitedNetwork(r.In, i.Cfg())
	start := time.Now()
	uaa, err := i.Cx.UAR(ctx, impi, impu, visited, authType, false)
	cancel()
	if err != nil {
		i.DiameterDone("Cx", "UAR", start, "error")
		r.Reply(480, "Temporarily Unavailable (HSS unreachable)", []sip.Header{{Name: sip.HdrRetryAfter, Value: "30"}})
		return
	}
	i.DiameterDone("Cx", "UAR", start, uaa.Result.String())
	if !uaa.Result.Success() {
		code, reason := failureCode(uaa.Result)
		i.M.Registrations.With("icscf", "rejected").Inc()
		r.Reply(code, reason, nil)
		return
	}
	var targets []string
	if uaa.ServerName != "" {
		targets = append(targets, uaa.ServerName)
	}
	targets = append(targets, i.selectSCSCF(uaa.Capabilities, uaa.ServerName)...)
	if len(targets) == 0 {
		r.Reply(600, "Busy Everywhere (no S-CSCF available)", nil)
		return
	}
	i.forwardTo(r, targets, 0, true)
}

// forwardTo sends to the S-CSCF at targets[idx], moving on to the next when
// it does not answer (TS 24.229 §5.3.1.3 re-selection).
func (i *ICSCF) forwardTo(r *proxy.Request, targets []string, idx int, register bool) {
	timeout := 5 * time.Second
	if !register {
		timeout = 0
	}
	for ; idx < len(targets); idx++ {
		next := idx + 1
		// The S-CSCF the HSS or the configuration names: a server this
		// node is configured to use, wherever it listens.
		_, err := r.Forward(proxy.Target{NextHop: targets[idx], NoResponse: timeout, Vetted: true})
		if err != nil {
			i.Log.Debug("S-CSCF unreachable", "scscf", targets[idx], "err", err)
			continue
		}
		r.OnFailure = func(best *sip.Message) bool {
			if (best.StatusCode == 408 || best.StatusCode >= 500) && next < len(targets) && !r.Cancelled() {
				i.Emit("icscf.reselect", "icscf", targets[next-1], "S-CSCF did not answer; selecting another", nil)
				i.forwardTo(r, targets, next, register)
				return true
			}
			return false
		}
		return
	}
	r.Reply(504, "Server Time-out (no S-CSCF answered)", nil)
}

// terminating implements TS 24.229 §5.3.2.1 with LIR.
func (i *ICSCF) terminating(r *proxy.Request) {
	ru, err := sip.ParseURI(r.Out.RequestURI)
	if err != nil {
		r.Reply(400, "Bad Request-URI", nil)
		return
	}
	// A temporary GRUU is served by the S-CSCF that handed it out, without
	// the HSS (TS 24.229 §5.4.7A): this node's.
	if strings.HasPrefix(ru.User, "tgruu.") && ru.HasParam("gr") {
		if cfg := i.Cfg(); cfg.SCSCF.Enabled && cfg.SCSCF.Name != "" {
			i.forwardTo(r, []string{cfg.SCSCF.Name}, 0, false)
			return
		}
	}
	impu := ru.AOR()
	if n := ru.GlobalNumber(); n != "" {
		// A number is looked up as tel:+<E.164>, which the HSS resolves
		// whatever spelling it keeps (tel:44.., sip:44..@d).
		impu = "tel:" + n
	}
	ctx, cancel := i.Ctx(r.Ctx)
	start := time.Now()
	lia, err := i.Cx.LIR(ctx, impu, false)
	cancel()
	if err != nil {
		i.DiameterDone("Cx", "LIR", start, "error")
		r.Reply(480, "Temporarily Unavailable (HSS unreachable)", nil)
		return
	}
	i.DiameterDone("Cx", "LIR", start, lia.Result.String())
	if !lia.Result.Success() {
		if lia.Result.Experimental && lia.Result.Code == d.ExpErrorUserUnknown {
			if r.In.Method == sip.MethodInvite {
				i.M.Sessions.With("icscf", "term", "unknown").Inc()
			}
			r.Reply(404, "Not Found", nil)
			return
		}
		if lia.Result.Experimental && lia.Result.Code == d.ExpErrorIdentityNotRegistered {
			r.Reply(480, "Temporarily Unavailable", nil)
			return
		}
		code, reason := failureCode(lia.Result)
		r.Reply(code, reason, nil)
		return
	}
	var targets []string
	if lia.ServerName != "" {
		targets = append(targets, lia.ServerName)
	} else {
		targets = i.selectSCSCF(lia.Capabilities, "")
	}
	if len(targets) == 0 {
		r.Reply(480, "Temporarily Unavailable (no S-CSCF)", nil)
		return
	}
	i.forwardTo(r, targets, 0, false)
}
