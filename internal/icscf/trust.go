package icscf

import (
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// outsideAssertions are the headers only the IMS core may assert: whose
// session this is (P-Served-User, TS 24.229 §5.4.3.2), who is calling
// (P-Asserted-Identity, RFC 3325 §5: never believed from outside the
// trust domain), the account a request was sent for and what another core
// has decided about it.
var outsideAssertions = []string{sip.HdrPServedUser, sip.HdrPAssertedIdentity, core.HdrAccount, core.HdrExit}

// stripOutside removes from a request that came from outside the IMS core
// (proxy.Engine.FromCore) everything that would make the S-CSCF treat it
// as the core's own:
//   - what is left of its route after this node's own entries: a request
//     from outside is routed by the HSS's answer alone, and a route naming
//     the S-CSCF's Service-Route (;orig) or an application server's return
//     (;odi) would make it an originating request there;
//   - the asserted identities (outsideAssertions);
//   - a REGISTER's integrity-protected claim, which only this network's
//     P-CSCF makes, for a handset it has authenticated (TS 24.229
//     §5.2.2.1, TS 33.203 §7.4): the S-CSCF skips authentication on it.
func stripOutside(m *sip.Message) {
	m.Del(sip.HdrRoute)
	for _, h := range outsideAssertions {
		m.Del(h)
	}
	if m.Method != sip.MethodRegister {
		return
	}
	creds := m.GetAll(sip.HdrAuthorization)
	changed := false
	for i, v := range creds {
		a, err := sip.ParseAuth(v)
		if err != nil || !a.Has("integrity-protected") {
			continue
		}
		a.Del("integrity-protected")
		creds[i], changed = a.String(), true
	}
	if !changed {
		return
	}
	m.Del(sip.HdrAuthorization)
	for _, v := range creds {
		m.Add(sip.HdrAuthorization, v)
	}
}

// smsRelay reports whether a request carries an SMS over IP relay message
// (TS 24.341 §7.3). Only the network's own SMS service sends those to
// handsets; from outside the core one would reach them with whatever
// sender its author wrote, past the service centre.
func smsRelay(m *sip.Message) bool {
	ct, _, _ := strings.Cut(m.Get(sip.HdrContentType), ";")
	return strings.EqualFold(strings.TrimSpace(ct), "application/vnd.3gpp.sms")
}
