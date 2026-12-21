package scscf

import (
	"context"
	"strings"
	"sync"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/enum"
	"lodestarnetworks.co.uk/hyperion-ims/internal/routing"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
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
