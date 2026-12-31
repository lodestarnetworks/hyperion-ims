package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// ValidRecoveryPCF accepts a fixed origin only. The cleartext exception
// permits isolated loopback trials without turning DNS into a trust boundary.
func ValidRecoveryPCF(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 512 || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || strings.ContainsAny(raw, "?#%") {
		return false
	}
	addr, err := netip.ParseAddr(u.Hostname())
	return u.Scheme == "https" || u.Scheme == "http" && err == nil && addr.IsLoopback()
}

// AccessPools are operator-assigned, disjoint subscriber networks. They are
// meaningful only where the access gateway enforces source address binding.
type AccessPools struct{ LTE, NR []netip.Prefix }

func (r Rx) Mixed() bool { return strings.EqualFold(r.Interface, "mixed") }

func (r Rx) AccessPools() (AccessPools, error) {
	var out AccessPools
	if r.N5Recovery {
		if !r.Enabled || !r.Mixed() && !strings.EqualFold(r.Interface, "n5") || !ValidRecoveryPCF(r.PCF) || r.BSF != "" {
			return out, fmt.Errorf("pcscf.rx.n5_recovery requires enabled n5 or mixed with direct HTTPS PCF (HTTP on loopback only)")
		}
		if r.N5RecoveryLimit < 0 || r.N5RecoveryLimit > 4096 {
			return out, fmt.Errorf("pcscf.rx.n5_recovery_limit must be 1 to 4096, or zero for default")
		}
	}
	if !r.Mixed() {
		if r.Interface != "" && !strings.EqualFold(r.Interface, "rx") && !strings.EqualFold(r.Interface, "n5") {
			return out, fmt.Errorf("pcscf.rx.interface %q: use rx, n5 or mixed", r.Interface)
		}
		if len(r.LTEPools)+len(r.NRPools) > 0 {
			return out, fmt.Errorf("pcscf.rx: access pools require interface mixed")
		}
		return out, nil
	}
	if len(r.LTEPools) == 0 || len(r.NRPools) == 0 || len(r.LTEPools)+len(r.NRPools) > 256 {
		return out, fmt.Errorf("pcscf.rx: mixed requires lte_pools and nr_pools, at most 256 prefixes in total")
	}
	u, err := url.Parse(r.PCF)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || r.BSF != "" {
		return out, fmt.Errorf("pcscf.rx: mixed requires a direct HTTP(S) PCF without BSF discovery")
	}
	notify, e := url.Parse(r.NotifyURI)
	if e != nil || notify.Hostname() == "" || (notify.Scheme != "http" && notify.Scheme != "https") || notify.User != nil || notify.RawQuery != "" || notify.Fragment != "" || r.NotifyListen == "" {
		return out, fmt.Errorf("pcscf.rx: mixed requires an HTTP(S) notify_uri and notify_listen")
	}
	for i, group := range [][]string{r.LTEPools, r.NRPools} {
		for _, raw := range group {
			p, err := netip.ParsePrefix(raw)
			if err != nil || p.Bits() == 0 || p != p.Masked() || p.Addr().Is4In6() {
				return AccessPools{}, fmt.Errorf("pcscf.rx: invalid subscriber network %q", raw)
			}
			for _, allowed := range [][]netip.Prefix{out.LTE, out.NR} {
				for _, other := range allowed {
					if p.Overlaps(other) {
						return AccessPools{}, fmt.Errorf("pcscf.rx: overlapping subscriber networks %s and %s", p, other)
					}
				}
			}
			if i == 0 {
				out.LTE = append(out.LTE, p)
			} else {
				out.NR = append(out.NR, p)
			}
		}
	}
	return out, nil
}

// Backend returns no authorisation for an unclassified or ambiguous address.
func (p AccessPools) Backend(addr netip.Addr) string {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || addr.Zone() != "" {
		return ""
	}
	contains := func(prefix netip.Prefix) bool { return prefix.Contains(addr) }
	lte, nr := slices.ContainsFunc(p.LTE, contains), slices.ContainsFunc(p.NR, contains)
	if lte == nr {
		return ""
	}
	if lte {
		return "rx"
	}
	return "n5"
}

// PolicyRestartRequired prevents a live change silently retargeting existing
// reservations. Apply topology changes after draining the edge.
func (r Rx) PolicyRestartRequired(next Rx) bool {
	if r.N5Recovery || next.N5Recovery {
		if r.N5Recovery != next.N5Recovery || r.N5RecoveryLimit != next.N5RecoveryLimit || r.Enabled != next.Enabled {
			return true
		}
	} else if !(r.Mixed() || next.Mixed()) {
		return false
	}
	return !strings.EqualFold(r.Interface, next.Interface) || !slices.Equal(r.LTEPools, next.LTEPools) || !slices.Equal(r.NRPools, next.NRPools) ||
		r.PCF != next.PCF || r.NotifyURI != next.NotifyURI || r.NotifyListen != next.NotifyListen || r.PCRFHost != next.PCRFHost || r.PCRFRealm != next.PCRFRealm
}
