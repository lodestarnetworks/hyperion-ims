package pcscf

import (
	"net/netip"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

type handsetRegistration struct {
	contact string
	impi    string
	address netip.Addr
}

type handsetDialog struct {
	fromTag      string
	registration handsetRegistration
}

// dataPhone, with the callee's tag behind it, keeps the handsetDialog of a leg.
const dataPhone = "ue_dialog/"

func (p *PCSCF) dialogRegistration(u *UE) handsetRegistration {
	if u == nil {
		return handsetRegistration{}
	}
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	return handsetRegistration{u.ContactKey, u.IMPI, u.Src.Addr()}
}

// An established dialog keeps the UE that originated or answered this leg.
// A target refresh may identify a newer registration of the same subscriber
// on that UE. A recycled address must never select a different subscriber.
func (p *PCSCF) resolveRegistration(reg handsetRegistration, uri string) *UE {
	p.ues.mu.RLock()
	defer p.ues.mu.RUnlock()
	pinned := p.ues.byContact[reg.contact]
	if pinned != nil && (pinned.IMPI != reg.impi || pinned.Src.Addr() != reg.address) {
		pinned = nil
	}
	candidate := p.ues.byDialogContact(uri, false)
	if candidate != nil && reg.impi != "" && candidate.IMPI == reg.impi && candidate.Src.Addr() == reg.address &&
		(pinned == nil || candidate.lastRegistered().After(pinned.lastRegistered())) {
		return copyUE(candidate)
	}
	if pinned != nil || reg.impi == "" {
		return copyUE(pinned)
	}
	// The registration the dialog began on is gone: the handset has
	// registered anew since, with other ports and security associations
	// (handsets do at every re-authentication), and the earlier one was
	// removed. Its latest registration from the same address carries the
	// dialog on.
	var latest *UE
	for _, u := range p.ues.byIP[reg.address] {
		if u.IMPI == reg.impi && (latest == nil || u.lastRegistered().After(latest.lastRegistered())) {
			latest = u
		}
	}
	return copyUE(latest)
}

// reachPhone has requests to the phone's side of a dialog go to its registered
// address or protected port, looked up when they are sent.
func (p *PCSCF) reachPhone(d *proxy.Dialog, caller bool, reg handsetRegistration) {
	side := &d.Callee
	if caller {
		side = &d.Caller
	}
	if len(side.Routes) != 0 {
		return
	}
	contact := side.Target
	side.Resolve = func() (transport.Target, *transport.Listener, bool) {
		cur := p.resolveRegistration(reg, contact)
		if cur == nil {
			return transport.Target{}, nil, false
		}
		dst, sock := p.ueTarget(cur)
		return dst, sock, true
	}
}

func (p *PCSCF) dialogUE(key string, m *sip.Message, uri string) *UE {
	caller, callee := m.FromTag(), m.ToTag()
	if legOf(key) == "orig" {
		caller, callee = callee, caller
	}
	if d, ok := p.Calls.Value(key, dataPhone+callee).(handsetDialog); ok {
		if caller != d.fromTag {
			return nil
		}
		return p.resolveRegistration(d.registration, uri)
	}
	if answered, live := p.Calls.AnsweredAt(key); live && !answered.IsZero() {
		return nil
	}
	// Requests on a preexisting or early leg may precede its first tagged response.
	return p.ueByContact(uri)
}
