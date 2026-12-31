package core

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// HdrExit carries what a core has decided about a call to a carrier to the core
// that holds the trunk's address, which places the call. It is taken off every
// request that leaves the network.
const HdrExit = "X-Hyperion-Exit"

// SignExit returns the HdrExit value for a decision about the call that m
// begins: signed with the cluster's secret, together with the Call-ID and the
// caller's tag, so that only a core can have made it, for this call alone.
func (e *Env) SignExit(decision []byte, m *sip.Message) string {
	return base64.RawURLEncoding.EncodeToString(decision) + "." + base64.RawURLEncoding.EncodeToString(e.exitMAC(decision, m))
}

// VerifyExit returns the decision a request's HdrExit carries, or nil when it
// has none, or one that is forged or was made for another call.
func (e *Env) VerifyExit(m *sip.Message) []byte {
	body, sig, ok := strings.Cut(m.Get(HdrExit), ".")
	if !ok {
		return nil
	}
	decision, err := base64.RawURLEncoding.DecodeString(body)
	mac, err2 := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || err2 != nil || !hmac.Equal(mac, e.exitMAC(decision, m)) {
		return nil
	}
	return decision
}

func (e *Env) exitMAC(decision []byte, m *sip.Message) []byte {
	k := e.secret.Load()
	sub := hmac.New(sha256.New, k[:])
	sub.Write([]byte("hyperion-exit"))
	mac := hmac.New(sha256.New, sub.Sum(nil))
	var n [4]byte
	for _, f := range [][]byte{decision, []byte(m.Method), []byte(m.CallID()), []byte(m.FromTag())} {
		binary.BigEndian.PutUint32(n[:], uint32(len(f)))
		mac.Write(n[:])
		mac.Write(f)
	}
	return mac.Sum(nil)[:16]
}
