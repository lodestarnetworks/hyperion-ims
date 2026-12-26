package tas

import (
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/scscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// transferUnprovenAllowed counts a subscriber's REFER carried out without
// a proof (subscriberTransfer): from the side of a subscriber registered
// only through an older cluster node's P-CSCF, or under
// tas.transfer_proof: accounts.
const transferUnprovenAllowed = "subscriber_unproven_allowed"

// unprovenAllowedLog paces the warning that a subscriber's REFER was
// carried out without a proof.
var unprovenAllowedLog skipLog

// transferProof says why a REFER the tags give as the served user's is
// not carried out as the served user's transfer, or returns "". Whoever
// can write SIP into a call can send a REFER with the served user's tag
// as its From tag; only the function that took the REFER from the served
// user's own device can say it came from there, with a proof bound to the
// identity, the REFER's Call-ID and its From tag (core.Env.SignTransfer):
// the accounts function for a Home Voice account's phone
// (accountTransfer), the P-CSCF for a subscriber's handset
// (subscriberTransfer). route is the REFER's Route past the TAS's entry
// (its own entries taken off).
func (t *TAS) transferProof(m *sip.Message, route []string, pc *proxiedCall) string {
	if pc.account != "" {
		return t.accountTransfer(m, pc.account)
	}
	return t.subscriberTransfer(m, route, pc)
}

// subscriberTransfer says why a REFER the tags give as an IMS
// subscriber's (the served user of pc) is not carried out as the
// subscriber's transfer, or returns "". It needs a P-CSCF's proof that
// the subscriber's own handset sent it, naming a public identity of the
// subscriber's (provesSubscriber). A valid proof for anyone else, another
// subscriber or an account (whose proof names a bare number), says that
// another device sent the REFER in the subscriber's name: it is refused
// whatever else holds, tas.transfer_proof: accounts too
// (proof_other_identity).
//
// A cluster's nodes built before the proof give none: a subscriber whose
// handsets are all registered through such a node's P-CSCF
// (olderPCSCFOnly) has a REFER without any proof carried out on its From
// tag, as before the proof, until that node runs a build that gives it,
// when the REFER comes from the subscriber's side of the call
// (fromServedSide); so has every subscriber under tas.transfer_proof:
// accounts, from either side. That lets the other party of the
// subscriber's call transfer it in the subscriber's name where it can
// write the subscriber's route (a carrier shown the call's route set, a
// handset behind an older node's P-CSCF, which checks none), and is
// counted and logged while it happens. A subscriber registered through
// this node, or another node that gives the proof, needs the proof.
func (t *TAS) subscriberTransfer(m *sip.Message, route []string, pc *proxiedCall) string {
	s := pc.s
	if id := t.VerifyTransfer(m); id != "" {
		if t.provesSubscriber(id, s) {
			return ""
		}
		return transferProofOther
	}
	msg := "TAS carried out a subscriber's transfer that no P-CSCF vouched for, on its From tag alone (tas.transfer_proof: accounts, insecure)"
	switch {
	case t.Cfg().TAS.TransferProof == config.TransferProofAccounts:
	case t.olderPCSCFOnly(s) && fromServedSide(route, pc):
		msg = "TAS carried out a subscriber's transfer that no P-CSCF vouched for, on its From tag alone (registered through an older cluster node's P-CSCF, which gives no proof)"
	default:
		return transferSubscriberUnproven
	}
	if t.M != nil {
		t.M.Sessions.With("tas", "transfer", transferUnprovenAllowed).Inc()
	}
	if n, ok := unprovenAllowedLog.skip(time.Now()); ok {
		t.Log.Warn(msg, "served", s.key, "call_id", m.CallID(), "carried_out", n)
	}
	return ""
}

// provesSubscriber reports whether id, the identity a valid transfer
// proof names, is a public identity of the subscriber s: a sip: or tel:
// URI whose key is s's.
func (t *TAS) provesSubscriber(id string, s served) bool {
	if s.key == "" {
		return false
	}
	u, err := sip.ParseURI(id)
	return err == nil && (u.IsSIP() || u.Scheme == "tel") && t.Key(id) == s.key
}

// servedProof reports whether a REFER carries a valid proof that the
// served user of pc sent it: the account's own phone's
// (accountTransfer), or a handset of the subscriber's (provesSubscriber).
func (t *TAS) servedProof(m *sip.Message, pc *proxiedCall) bool {
	id := t.VerifyTransfer(m)
	if id == "" {
		return false
	}
	if pc.account != "" {
		return id == pc.account
	}
	return t.provesSubscriber(id, pc.s)
}

// fromServedSide reports whether a request at the TAS's entry in a call,
// route being the Route it has left (its own entries taken off), comes
// from the served user's side of the call, as takeover.fromParty judges
// the requests of the party left in a call the TAS took over: the route
// leads on to the other party, as the served user's route set does past
// the entry. The other party's requests, whatever tags they carry, go on
// by the route set towards the served user. The entry's Record-Route
// entry serves both directions, and every node between keeps the Route a
// request carries past it (an S-CSCF takes off its own entries only, on
// any node of its pool); the two sides' route sets, each captured as the
// call was answered (proxy.Request.CaptureDialog), must differ, or
// nothing is from the served user's side.
func fromServedSide(route []string, pc *proxiedCall) bool {
	if pc == nil || pc.pd == nil {
		return false
	}
	onward, back := pc.pd.Callee.Routes, pc.pd.Caller.Routes
	if !pc.caller {
		onward, back = back, onward
	}
	want := routeKey(onward)
	return want != "" && want != routeKey(back) && routeKey(route) == want
}

// SetOlderPCSCF installs what tells, by the Path a P-CSCF puts in a
// handset's registration, a P-CSCF of another cluster node that gives no
// proof of its handsets' transfers: a node built before the proof
// (cluster.Member.TransferProof).
func (t *TAS) SetOlderPCSCF(f func(path string) bool) { t.olderPCSCF.Store(&f) }

// olderPCSCFOnly reports whether every handset the served user has
// registered reaches the network through a P-CSCF of another cluster
// node that gives no proof of its handsets' transfers (SetOlderPCSCF),
// by the first Path entry of each binding, which that P-CSCF wrote: a
// REFER their own handset sends comes without the proof. The
// registration is the one this node's S-CSCF holds, which the cluster
// shares. With none, or a binding without a Path or through another
// P-CSCF (this node's, one that gives the proof, or one no node
// advertises), it is false.
func (t *TAS) olderPCSCFOnly(s served) bool {
	f := t.olderPCSCF.Load()
	if f == nil || s.uri == "" || t.Env == nil || t.Engine == nil {
		return false
	}
	for _, node := range t.Engine.Nodes() {
		sc, ok := node.Fn.(*scscf.SCSCF)
		if !ok || sc.Reg == nil {
			continue
		}
		contacts, rec, found := sc.Reg.Contacts(s.uri)
		if !found || rec == nil || rec.State != "registered" || len(contacts) == 0 {
			return false
		}
		for _, c := range contacts {
			if len(c.Path) == 0 || !(*f)(c.Path[0]) {
				return false
			}
		}
		return true
	}
	return false
}

// blockedReferReason is the reason phrase of the 403 refusing a REFER in a
// call with a Home Voice account whose rated calls may not be forwarded
// (OnRequest): core.ForwardingUnavailable, which says why, only to that
// account's own phone, as the accounts function's proof for the account
// shows the REFER to come from (accountTransfer). Anyone else, the call's
// other party or whoever forged the REFER, gets a plain Forbidden, as for
// a REFER refused in any account's call, and learns nothing of the
// account's rating from it. The REFER is refused either way.
func (t *TAS) blockedReferReason(m *sip.Message) string {
	if id := t.VerifyTransfer(m); id != "" && t.RatedForwardingBlocked(id) {
		return core.ForwardingUnavailable
	}
	return "Forbidden"
}
