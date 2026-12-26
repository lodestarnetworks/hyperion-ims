package tas

import (
	"net/netip"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// legacy serves requests a FreeSWITCH would have received from an existing
// core during a migration (sent straight to the TAS, without ISC):
// vm-<number> leaves a message for <number>, vmcheck-<number> opens
// <number>'s mailbox, and service numbers (150, 1471, 123 ...) run their
// application for the caller. Only sources in tas.legacy_sources may send
// them. It reports whether it handled the request.
func (t *TAS) legacy(r *proxy.Request) bool {
	if r.In.Method != sip.MethodInvite || r.In.Get(sip.HdrPServedUser) != "" || !t.legacySource(r.In) {
		return false
	}
	u, err := sip.ParseURI(r.Out.RequestURI)
	if err != nil {
		return false
	}
	n := NumberingOf(t.Cfg())
	user := u.User
	switch {
	case strings.HasPrefix(user, "vm-"):
		box := n.E164(strings.TrimPrefix(user, "vm-"))
		if box == "" {
			return false
		}
		s := served{uri: "tel:+" + box, key: box, reg: true}
		t.startApp(r, s, "voicemail-deposit", func(c *Call) { t.depositApp(c, box, "no-answer") })
		return true
	case strings.HasPrefix(user, "vmcheck-"):
		box := n.E164(strings.TrimPrefix(user, "vmcheck-"))
		if box == "" {
			return false
		}
		t.startApp(r, served{uri: "tel:+" + box, key: box, orig: true, reg: true}, "voicemail", t.voicemailApp)
		return true
	}
	if num, ok := t.serviceNumber(user, t.Key(callerURI(r.In))); ok {
		caller := callerURI(r.In)
		t.serviceCall(r, served{uri: caller, key: t.Key(caller), orig: true, reg: true}, num, user)
		return true
	}
	return false
}

// legacySource reports whether a request came from one of
// tas.legacy_sources.
func (t *TAS) legacySource(m *sip.Message) bool {
	srcs := t.Cfg().TAS.LegacySources
	if len(srcs) == 0 || m.Recv == nil {
		return false
	}
	src := m.Recv.Src.Addr().Unmap()
	for _, c := range srcs {
		if p, err := netip.ParsePrefix(c); err == nil && p.Contains(src) {
			return true
		} else if a, err := netip.ParseAddr(c); err == nil && a == src {
			return true
		}
	}
	return false
}
