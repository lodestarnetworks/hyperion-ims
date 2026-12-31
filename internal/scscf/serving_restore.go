package scscf

import (
	"context"
	"slices"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cx"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ifc"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

type servingEdge interface {
	HasServingFlow(impi, served, uri, path string, proof time.Time) bool
	ConfirmServingRegistration(*cx.ServingBinding, []string) (impu string, refreshed, expires time.Time)
}

// This first serving-recovery mode covers a single local access proxy. No
// shared registrations, repair across a cluster, or subscription restoration.
func (s *SCSCF) servingEdge() servingEdge {
	cfg := s.Cfg()
	if !cfg.SCSCF.ServingRestoration || cfg.Diameter.Open5GS280IMSIOnly || cfg.Cluster.Enabled || cfg.PCSCF.Subscribe ||
		cfg.SCSCF.HSSHost == "" || cfg.SCSCF.HSSHost != s.Cx.DestHost || s.Engine == nil {
		return nil
	}
	for _, n := range s.Engine.Nodes() {
		if p, ok := n.Fn.(servingEdge); ok {
			return p
		}
	}
	return nil
}

func (s *SCSCF) registrationAssignment(ctx context.Context, m *sip.Message, impi, impu string, sat uint32, existing bool, binds []*registrar.Contact, scheme string) (*cx.SAA, error) {
	if s.servingEdge() != nil && s.Node.E.FromCore(m) && len(binds) == 1 && len(binds[0].Path) == 1 && !strings.Contains(strings.ToLower(binds[0].URI), ";sos") {
		c := binds[0]
		b := &cx.ServingBinding{IMPI: impi, Scheme: scheme, Contact: m.First(sip.HdrContact), Path: c.Path[0], CallID: c.CallID, CSeq: c.CSeq, Expires: c.Expires}
		if b.Valid() {
			return s.Cx.ServingSAR(ctx, impu, s.serverName(), sat, b)
		}
	}
	return s.Cx.SAR(ctx, impi, impu, s.serverName(), sat, existing, false)
}

func (s *SCSCF) profileAssignment(ctx context.Context, impu string, terminatingInvite bool) (*cx.SAA, error) {
	if terminatingInvite && s.servingEdge() != nil {
		if u, err := sip.ParseURI(impu); err == nil && ((u.IsSIP() && s.Cfg().IsHomeDomain(u.Host)) || u.Scheme == "tel") {
			return s.Cx.ServingSAR(ctx, impu, s.serverName(), cx.SATUnregisteredUser, nil)
		}
	}
	return s.Cx.SAR(ctx, "", impu, s.serverName(), cx.SATUnregisteredUser, false, false)
}

func (s *SCSCF) restoreServing(served string, ans *cx.SAA) *registrar.Record {
	edge := s.servingEdge()
	b := ans.Serving
	sub, err := ifc.Parse(ans.UserData)
	if edge == nil || !b.Valid() || err != nil || sub.PrivateID != b.IMPI || len(sub.Profiles) != 1 {
		return nil
	}
	if id := sub.Identity(served); id == nil || id.Barred {
		return nil
	}
	ids := []string{served}
	for _, id := range sub.Profiles[0].Identities {
		if id.URI == "" || id.Wildcard != "" || id.IdentityType != 0 {
			return nil
		}
		if !id.Barred {
			ids = append(ids, id.URI)
		}
	}
	impu, proof, expiry := edge.ConfirmServingRegistration(b, ids)
	if impu == "" || sub.Identity(impu) == nil || !s.Cfg().SubscriberAllowed(b.IMPI, impu) {
		return nil
	}
	if b.Expires.Before(expiry) {
		expiry = b.Expires
	}
	a, err := sip.ParseAddr(b.Contact)
	if err != nil || a.Wildcard || !a.URI.IsSIP() {
		return nil
	}
	path, err := sip.ParseAddr(b.Path)
	if err != nil || !path.URI.IsSIP() {
		return nil
	}
	inst, _ := a.Param("+sip.instance")
	regID, _ := a.Param("reg-id")
	q, _ := a.Param("q")
	c := &registrar.Contact{URI: a.URI.String(), Expires: expiry, Q: q, CallID: b.CallID, CSeq: b.CSeq, Path: []string{b.Path},
		Params: sip.DelParam(sip.DelParam(a.Params, "expires"), "q"), Instance: inst, RegID: regID, PCSCF: path.URI.Host}
	reg := registrar.Registration{IMPI: b.IMPI, IMPU: impu, Sub: sub, UserData: ans.UserData, Contacts: []*registrar.Contact{c}}
	for _, v := range []string{ans.PrimaryCCF, ans.SecondaryCCF} {
		if v != "" {
			reg.CCF = append(reg.CCF, v)
		}
	}
	for _, v := range []string{ans.PrimaryECF, ans.SecondaryECF} {
		if v != "" {
			reg.ECF = append(reg.ECF, v)
		}
	}
	rec, ok := s.Reg.RestoreServing(reg, proof)
	if !ok {
		rec, _ = s.Reg.Get(served)
		return rec
	}
	s.M.Registrations.With("scscf", "restored").Inc()
	s.Emit("reg.serving_restored", "scscf", served, "Registration recovered from HSS and live P-CSCF", nil)
	s.notifyEvent(registrar.Event{Record: rec, Contact: rec.Contacts[0], Kind: "registered"})
	return rec
}

// Recheck on every delivery. A later REGISTER through a different serving
// function, a removed stream or an edge restart invalidates the old proof.
func (s *SCSCF) liveServingContacts(r *registrar.Record, served string, contacts []registrar.Contact) []registrar.Contact {
	return slices.DeleteFunc(contacts, func(c registrar.Contact) bool {
		if c.ServingProof.IsZero() {
			return false
		}
		p := s.servingEdge()
		return p == nil || len(r.Contacts) != 1 || len(c.Path) != 1 ||
			!p.HasServingFlow(r.IMPI, served, c.URI, c.Path[0], c.ServingProof)
	})
}
