package core

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// A transfer proof is the word of the function that took a REFER from a
// served user's own device that it came from there: the accounts
// function's for a phone of the Home Voice account it names (a bare
// number), a P-CSCF's for a handset of the IMS subscriber whose public
// identity it names (a sip: or tel: URI). The TAS carries out a REFER as
// the transfer of the served user of its call only with one (the TAS's
// transfer). Nothing else on the way says which party sent a REFER: its
// From tag is the sender's to write, the S-CSCF takes a request of a
// dialog with the tags either way round (RFC 3261 §12.2), and the TAS's
// Record-Route entry serves both directions. Those functions know: the
// accounts function relays a subsequent request only from a party of the
// dialog, and gives the proof only for one on the phone's own flow; a
// P-CSCF knows a handset by its security association or the flow it
// registered on.
//
// The proof travels in HdrAccount. The entry points remove that header
// from what phones and handsets send, and from what carriers and other
// networks send, but the proof does not rest on that: it is an HMAC under
// a key of its own, derived from the node's (the cluster's) secret, over
// the identity, the method, the Call-ID and the From tag, so it holds only
// for a REFER of that served user, in that dialog, from that side of it,
// and only a node with the secret can make one. It says nothing of the
// REFER's target, so it goes no further than the TAS, which takes it off a
// REFER it relays. An account assertion (SignAccount) for the same
// Call-ID never passes as a proof, nor a proof as an account assertion.

// transferParam names the proof among the parameters of HdrAccount.
const transferParam = "transfer"

// SignTransfer returns the HdrAccount value with which a function vouches
// that a request comes from a device of the served user that number
// names (an account's number, or a subscriber's public identity): its
// method, Call-ID and From tag are signed with it.
func (e *Env) SignTransfer(number string, m *sip.Message) string {
	return number + ";" + transferParam + "=" + e.transferMAC(number, m)
}

// VerifyTransfer returns the served user a request's transfer proof
// names: "" when it has none, or has one made for another served user,
// method, Call-ID or From tag, or forged.
func (e *Env) VerifyTransfer(m *sip.Message) string {
	number, params, ok := strings.Cut(m.Get(HdrAccount), ";")
	if !ok || number == "" {
		return ""
	}
	sig, _ := sip.ParamValue(";"+params, transferParam)
	if sig == "" || !hmac.Equal([]byte(sig), []byte(e.transferMAC(number, m))) {
		return ""
	}
	return number
}

// transferMAC is the proof's signature: each field is written with its
// length first, so no two lists of fields sign alike.
func (e *Env) transferMAC(number string, m *sip.Message) string {
	k := e.secret.Load()
	sub := hmac.New(sha256.New, k[:])
	sub.Write([]byte("hyperion-transfer-proof"))
	mac := hmac.New(sha256.New, sub.Sum(nil))
	var n [4]byte
	for _, f := range []string{number, m.Method, m.CallID(), m.FromTag()} {
		binary.BigEndian.PutUint32(n[:], uint32(len(f)))
		mac.Write(n[:])
		mac.Write([]byte(f))
	}
	return hex.EncodeToString(mac.Sum(nil)[:16])
}
