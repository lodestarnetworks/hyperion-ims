package scscf

import (
	"context"
	"strings"
	"sync"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/enum"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/routing"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// ENUM and number portability in originating routing (TS 24.229 §5.4.3.2,
// RFC 6116, RFC 4694).

type enumState struct {
	mu  sync.Mutex
	sig string
	res *enum.Resolver
}

// enumLookup asks ENUM about a number that is not this network's; ok is
// false when ENUM is off or has nothing for it.
func (s *SCSCF) enumLookup(ctx context.Context, number string) (enum.Result, bool) {
	cfg := s.Cfg().Routing.ENUM
	if !cfg.Enabled || number == "" {
		return enum.Result{}, false
	}
	res, ok := s.enumResolver(cfg).Resolve(ctx, number)
	if ok {
		s.M.Sessions.With("scscf", "orig", "enum_"+res.Service).Inc()
	}
	return res, ok
}

// enumHop checks where a request goes when ENUM gives the number it calls
// a SIP URI of another network (uri, parsed as u): that URI, or the
// request's topmost Route should it have one, as forwarding takes them.
// A DNS answer names it, not this network, so it is checked as a URI
// routed by DNS is (offnetTargets): never an address no SIP server has, a
// carrier's, which is reached through the routing rules, nor loopback or
// this node's own addresses but at its SIP listeners. A URI as written
// must read the same to every parser (RFC 3261 §25.1). It returns the
// targets to pin the request to, or false, logged and counted, when the
// request may not go there.
func (s *SCSCF) enumHop(r *proxy.Request, number, uri string, u *sip.URI) ([]transport.Target, bool) {
	var dsts []transport.Target
	code, reason := 400, "Bad Request (Request-URI)"
	switch {
	case !sip.PlainRequestURI(uri):
	case r.Out.First(sip.HdrRoute) != "":
		dsts, code, reason = s.offnetHop(r.Ctx, r.Out)
	default:
		dsts, code, reason = s.offnetTargets(r.Ctx, r.Out, u, s.asEnds(r.Ctx, u, r.Out))
	}
	if code != 0 {
		s.M.Sessions.With("scscf", "orig", "enum_refused").Inc()
		s.Log.Info("the SIP URI ENUM gave for a number is not used: the routing rules route it",
			"number", number, "uri", uri, "code", code, "reason", reason)
		return nil, false
	}
	return dsts, true
}

// enumResolver keeps one resolver (and its cache) per configuration.
func (s *SCSCF) enumResolver(cfg config.ENUM) *enum.Resolver {
	sig := strings.Join(cfg.Suffixes, ",") + "|" + strings.Join(cfg.Servers, ",") + "|" + cfg.Timeout.Duration.String()
	s.enum.mu.Lock()
	defer s.enum.mu.Unlock()
	if s.enum.res == nil || s.enum.sig != sig {
		s.enum.sig = sig
		s.enum.res = &enum.Resolver{Servers: append([]string(nil), cfg.Servers...), Suffixes: cfg.Suffixes, Timeout: cfg.Timeout.Duration}
	}
	return s.enum.res
}

// portability reads a URI's number portability parameters (RFC 4694): the
// routing number in E.164 without '+' ("" when the number is not ported)
// and whether the database has been asked (npdi). They are parameters of a
// tel URI, or of the user part of a SIP URI that carries a number.
func portability(u *sip.URI, nums routing.Numbers) (rn string, npdi bool) {
	params := u.Params
	if u.IsSIP() {
		_, params, _ = strings.Cut(u.User, ";")
		params = ";" + params
	}
	for _, p := range strings.Split(params, ";") {
		k, v, _ := strings.Cut(p, "=")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "npdi":
			npdi = true
		case "rn":
			rn = nums.E164(strings.TrimSpace(v))
			if rn == "" {
				rn = strings.TrimPrefix(strings.TrimSpace(v), "+")
			}
		}
	}
	if rn != "" {
		npdi = true
	}
	return rn, npdi
}

// dropPortability removes number portability data (RFC 4694 rn and npdi)
// from the Request-URI of a request as its originating user sent it. That
// data decides the carrier and the number dialled there, while barring and
// charging see the dialled number, so only the network's own lookups (ENUM
// here, or an application server on the ODI return) may supply it
// (TS 24.229 §5.4.3.2).
func dropPortability(m *sip.Message) {
	u, err := sip.ParseURI(m.RequestURI)
	if err != nil {
		return
	}
	switch {
	case u.Scheme == "tel":
		p := sip.DelParam(sip.DelParam(u.Params, "rn"), "npdi")
		if p == u.Params {
			return
		}
		u.Params = p
	case u.IsSIP():
		user, params, ok := strings.Cut(u.User, ";")
		if !ok {
			return
		}
		p := sip.DelParam(sip.DelParam(";"+params, "rn"), "npdi")
		if p == ";"+params {
			return
		}
		u.User = user + p
	default:
		return
	}
	m.RequestURI = u.String()
}
