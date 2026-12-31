package pcscf

import (
	"slices"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cx"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Keep only the last single binding accepted through this edge. An edge
// restart, contact replacement or multi-contact response invalidates proof.
type servingProof struct {
	impu, contact, callID string
	cseq                  uint32
}

func (p *PCSCF) servingProof(m, resp *sip.Message) *servingProof {
	if !p.Cfg().SCSCF.ServingRestoration || len(m.Values(sip.HdrContact)) != 1 || len(resp.Values(sip.HdrContact)) != 1 {
		return nil
	}
	to, err := m.ToAddr()
	n, method, ok := m.CSeq()
	if err != nil || !ok || method != sip.MethodRegister {
		return nil
	}
	return &servingProof{to.URI.AOR(), m.First(sip.HdrContact), m.CallID(), n}
}

// ConfirmServingRegistration requires the actual in-memory access binding.
// A stored address or HSS-supplied route alone is never sufficient.
func (p *PCSCF) ConfirmServingRegistration(b *cx.ServingBinding, ids []string) (impu string, refreshed, expires time.Time) {
	if !b.Valid() || b.Path != "<"+p.pathURI()+">" || len(ids) == 0 {
		return
	}
	a, err := sip.ParseAddr(b.Contact)
	if err != nil || !a.URI.IsSIP() || a.Wildcard {
		return
	}
	uri := a.URI.String()
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	u := p.ues.byContact[contactKey(uri)]
	if !u.liveServingFlow(b.IMPI, uri) || u.Expires.Sub(b.Expires).Abs() > 2*time.Second ||
		u.serving.callID != b.CallID || u.serving.contact != b.Contact || u.serving.cseq != b.CSeq {
		return
	}
	known := make(map[string]bool, len(u.IMPUs))
	for _, id := range u.IMPUs {
		known[sip.IdentityKey(id)] = true
	}
	for _, id := range ids {
		if !known[sip.IdentityKey(id)] {
			return
		}
	}
	return u.serving.impu, u.Refreshed, u.Expires
}

func (u *UE) liveServingFlow(impi, uri string) bool {
	return u != nil && u.Contact == uri && u.IMPI == impi && u.serving != nil && u.Src.IsValid() &&
		u.Expires.After(time.Now()) && (u.Proto == "UDP" || u.conn != nil && !u.conn.Closed())
}

// HasServingFlow never falls back to another contact at the same address.
func (p *PCSCF) HasServingFlow(impi, served, uri, path string, proof time.Time) bool {
	if proof.IsZero() || path != "<"+p.pathURI()+">" {
		return false
	}
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	u := p.ues.byContact[contactKey(uri)]
	return u.liveServingFlow(impi, uri) && u.Refreshed.Equal(proof) && slices.Contains(u.IMPUs, sip.IdentityKey(served))
}
