package pcscf

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// vouchTransfer gives a handset's REFER inside a dialog (r, on the leg
// key its signed entry names) the P-CSCF's word that the subscriber's own
// handset sent it (core.Env.SignTransfer, in core.HdrAccount), naming the
// public identity the handset is in the dialog (transferIdentity). The
// TAS carries out a REFER as the transfer of the subscriber its call
// serves (TS 24.629) only with it: the From tag that says which party
// sent a REFER is the sender's to write, and nothing on the way ties a
// tag to a direction (RFC 3261 §12.2), so the other party of a call, or
// a carrier, could send one with the tags swapped. The P-CSCF knows which
// handset sent a request only when it came over the handset's security
// association, or on the flow the handset registered on where the P-CSCF
// takes a handset's requests outside one (transferUE); then the proof is
// given, and otherwise not. Whatever the handset wrote in the header is
// gone already (stripTrust), and the P-CSCF sends no handset the proof
// (toHandset).
func (p *PCSCF) vouchTransfer(r *proxy.Request, key string) {
	out := r.Out
	if out.Method != sip.MethodRefer || r.In.ToTag() == "" || p.Env == nil {
		return
	}
	u := p.transferUE(r.In)
	if u == nil {
		return
	}
	// The proof is "<identity>;transfer=<signature>" in one header value.
	if id := p.transferIdentity(u, key, out); id != "" && !strings.ContainsAny(id, " \t\r\n,;<>\"") {
		out.Set(core.HdrAccount, p.SignTransfer(id, out))
	}
}

// transferUE is the registration a request came from when the P-CSCF
// knows it for certain: over one of the registration's security
// associations (the ports both ends negotiated, TS 33.203 §7), or, where
// the P-CSCF takes a handset's requests outside one (a handset that
// registered without IPsec, or any with pcscf.unprotected: allow), on the
// flow the handset registered on: its connection, or over UDP its exact
// address and port. ueFrom also finds a registration by its address
// alone, which every device behind the same NAT shares.
func (p *PCSCF) transferUE(m *sip.Message) *UE {
	rv := m.Recv
	if rv == nil || rv.Loopback {
		return nil
	}
	conn, _ := rv.Conn.(*transport.Conn)
	src := netip.AddrPortFrom(rv.Src.Addr().Unmap(), rv.Src.Port())
	protected := p.isProtected(sockOf(m))
	outside := p.Cfg().PCSCF.Unprotected == "allow"
	now := time.Now()
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	for _, u := range p.ues.byIP[src.Addr()] {
		switch {
		case !u.Expires.After(now):
		case protected:
			for _, sa := range []*ipsec.SA{u.SA, u.NextSA, u.RetiringSA} {
				if matchesAssociation(sa, rv.Local, src) {
					return copyUE(u)
				}
			}
		case u.SA != nil && !outside:
		case u.conn != nil || conn != nil:
			if u.conn == conn {
				return copyUE(u)
			}
		case u.Src == src && strings.EqualFold(u.Proto, rv.Proto):
			return copyUE(u)
		}
	}
	return nil
}

// transferIdentity is the public identity the handset is in the dialog of
// its request m (on the leg key), the one the TAS serves it as there: on
// the leg of a call the handset made, the call's P-Asserted-Identity; on
// a leg it was called on, the identity the network called it at
// (calledIdentity), whatever the caller wrote in To, which a carrier
// writes with its own host (sip:+447700900123@carrier.example). Only when
// the leg's record has neither (a record of an older version, or one gone)
// is it the identity of the handset's own that the request is From, or
// else its default public identity (UE.assertedIdentity). It is never the
// handset's temporary identity (temporaryIdentity).
func (p *PCSCF) transferIdentity(u *UE, key string, m *sip.Message) string {
	var recorded string
	if p.Calls != nil {
		// Read under the table's lock: Get hands out the live record.
		p.Calls.Update(key, func(c *calls.Call) {
			if c.Leg == "orig" {
				recorded = c.Caller
			} else {
				recorded, _ = c.Data[dataCalled].(string)
			}
		})
	}
	if id := u.ownIdentity(recorded); id != "" {
		return id
	}
	if id := u.assertedIdentity(m.Get(sip.HdrFrom)); !u.temporaryIdentity(id) {
		return id
	}
	return ""
}

// dataCalled keeps, with the record of a leg the handset was called on,
// the public identity of its own the network called it at
// (calledIdentity).
const dataCalled = "transfer_called"

// calledIdentity is the public identity of the handset's own that an
// initial request from the network (m) is delivered to: the S-CSCF names
// it in P-Called-Party-ID, the Request-URI it delivers the request for
// (TS 24.229 §5.4.3.3, RFC 7315 §4.2), the identity it served the call
// as. "" when the header names none of the handset's identities.
func (u *UE) calledIdentity(m *sip.Message) string {
	v := m.First(sip.HdrPCalledPartyID)
	if v == "" {
		return ""
	}
	a, err := sip.ParseAddr(v)
	if err != nil {
		return ""
	}
	return u.ownIdentity(a.URI.String())
}

// ownIdentity is the public identity of the handset's own, as its
// registration spells it (u.IMPUs), that id names, matched as the TAS
// keys a served user: a global number whatever URI writes it
// (tel:+447700900123, sip:+447700900123@any.example;user=phone), any other
// identity by its address of record. "" when id names none of them, or
// the handset's temporary identity.
func (u *UE) ownIdentity(id string) string {
	if id == "" || u.temporaryIdentity(id) {
		return ""
	}
	key := sip.IdentityKey(id)
	if slices.Contains(u.IMPUs, key) {
		return key
	}
	num := globalNumber(key)
	for _, impu := range u.IMPUs {
		if num != "" && globalNumber(impu) == num || num == "" && strings.EqualFold(impu, key) {
			return impu
		}
	}
	return ""
}

// temporaryIdentity reports whether id is the handset's temporary public
// identity, sip:<IMSI>@<domain> for the private identity <IMSI>@<domain>
// it registered with (TS 23.003 §13.4B). It is barred (TS 23.228
// §4.3.3.4): no transfer is made in its name, also where an HSS leaves it
// out of the profile and the S-CSCF lists it with the handset's
// identities.
func (u *UE) temporaryIdentity(id string) bool {
	user, _, ok := strings.Cut(u.IMPI, "@")
	if !ok || len(user) < 6 || len(user) > 15 || strings.Trim(user, "0123456789") != "" {
		return false
	}
	return sip.IdentityKey(id) == sip.IdentityKey("sip:"+u.IMPI)
}

// globalNumber is an identity's global number ("+447700900123"), or "".
func globalNumber(id string) string {
	u, err := sip.ParseURI(id)
	if err != nil {
		return ""
	}
	return u.GlobalNumber()
}
