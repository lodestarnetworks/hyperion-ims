// Package aka implements IMS authentication: HTTP Digest AKA (RFC 3310
// AKAv1-MD5, RFC 4169 AKAv2), SIP Digest with HSS supplied HA1, nonce
// encoding and AKA re-synchronisation, plus a UE-side responder used by the
// simulator and tests.
package aka

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Digest algorithm names.
const (
	AKAv1MD5    = "AKAv1-MD5"
	AKAv2MD5    = "AKAv2-MD5"
	AKAv2SHA256 = "AKAv2-SHA-256"
	MD5         = "MD5"
)

// Cx authentication scheme names (TS 29.229 §6.3.9).
const (
	SchemeAKAv1     = "Digest-AKAv1-MD5"
	SchemeAKAv2     = "Digest-AKAv2-SHA-256"
	SchemeSIPDigest = "SIP Digest"
	SchemeDigestMD5 = "Digest-MD5"
	SchemeUnknown   = "Unknown"
)

// AlgorithmForScheme maps a Cx scheme to the digest algorithm.
func AlgorithmForScheme(scheme string) string {
	switch scheme {
	case SchemeAKAv1:
		return AKAv1MD5
	case SchemeAKAv2:
		return AKAv2SHA256
	}
	return MD5
}

// SchemeForAlgorithm maps a digest algorithm from a UE to a Cx scheme.
func SchemeForAlgorithm(alg string) string {
	switch strings.ToUpper(alg) {
	case "AKAV1-MD5":
		return SchemeAKAv1
	case "AKAV2-MD5", "AKAV2-SHA-256":
		return SchemeAKAv2
	case "MD5", "":
		return SchemeSIPDigest
	}
	return SchemeUnknown
}

// IsAKA reports whether an algorithm is AKA based.
func IsAKA(alg string) bool { return strings.HasPrefix(strings.ToUpper(alg), "AKAV") }

// Nonce encodes RAND||AUTN as the AKA nonce (RFC 3310 §3.2).
func Nonce(randAutn []byte) string { return base64.StdEncoding.EncodeToString(randAutn) }

// ErrNonce reports an undecodable AKA nonce.
var ErrNonce = errors.New("aka: malformed nonce")

// SplitNonce returns RAND and AUTN from an AKA nonce.
func SplitNonce(nonce string) (rand, autn []byte, err error) {
	b, err := base64.StdEncoding.DecodeString(nonce)
	if err != nil || len(b) < 32 {
		return nil, nil, ErrNonce
	}
	return b[:16], b[16:32], nil
}

// Password returns the HTTP Digest password for an AKA algorithm.
func Password(alg string, res, ik, ck []byte) string {
	switch strings.ToUpper(alg) {
	case "AKAV2-MD5", "AKAV2-SHA-256":
		key := append(append(append([]byte(nil), res...), ik...), ck...)
		hf := md5.New
		if strings.Contains(strings.ToUpper(alg), "SHA-256") {
			hf = sha256.New
		}
		mac := hmac.New(hf, key)
		mac.Write([]byte("http-digest-akav2-password"))
		return base64.StdEncoding.EncodeToString(mac.Sum(nil))
	}
	return string(res)
}

// Challenge formats a WWW-Authenticate value. ck/ik are included (hex) for
// the P-CSCF when withKeys is set; it strips them before the UE sees them
// (TS 24.229 §5.2.2.1).
func Challenge(realm, nonce, alg string, ck, ik []byte, withKeys bool) string {
	a := sip.Auth{Scheme: "Digest"}
	a.Set("realm", realm, true)
	a.Set("nonce", nonce, true)
	a.Set("algorithm", alg, false)
	a.Set("qop", "auth", true)
	if withKeys && len(ck) > 0 && len(ik) > 0 {
		a.Set("ck", hex.EncodeToString(ck), true)
		a.Set("ik", hex.EncodeToString(ik), true)
	}
	return a.String()
}

// Verify checks the response in an Authorization header using the digest
// password (AKA: from RES; SIP Digest: unused when ha1 is given).
func Verify(cred *sip.Auth, method string, body []byte, alg string, password, ha1 string) bool {
	h := sip.DigestHash(alg)
	if ha1 == "" {
		ha1 = sip.DigestHA1(h, cred.Get("username"), cred.Get("realm"), password)
	}
	want := sip.DigestResponse(h, ha1, method, cred.Get("uri"), cred.Get("nonce"), cred.Get("nc"), cred.Get("cnonce"), cred.Get("qop"), body)
	got := strings.ToLower(cred.Get("response"))
	return len(got) == len(want) && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// ResyncData returns RAND||AUTS (30 bytes) for MAR re-synchronisation from
// the auts parameter and the nonce it answers.
func ResyncData(cred *sip.Auth) ([]byte, error) {
	auts, err := base64.StdEncoding.DecodeString(cred.Get("auts"))
	if err != nil || len(auts) != 14 {
		return nil, errors.New("aka: malformed auts")
	}
	rand, _, err := SplitNonce(cred.Get("nonce"))
	if err != nil {
		return nil, err
	}
	return append(append([]byte(nil), rand...), auts...), nil
}

// ---------------------------------------------------------------- UE side

// UE answers AKA challenges like a USIM/ISIM.
type UE struct {
	M     *Milenage
	SQNms uint64 // highest SQN accepted
	// Lenient accepts any SQN with a valid MAC (handy for load testing
	// against an HSS whose SQN slices advance independently).
	Lenient bool
}

// Errors from the UE side.
var (
	ErrMAC      = errors.New("aka: MAC failure (network not authentic)")
	ErrSyncFail = errors.New("aka: SQN out of range")
)

func sqn48(b []byte) uint64 {
	var x [8]byte
	copy(x[2:], b)
	return binary.BigEndian.Uint64(x[:])
}

// Answer verifies AUTN and returns RES, CK and IK. On a synchronisation
// failure it returns ErrSyncFail and the AUTS to send.
func (u *UE) Answer(rand, autn []byte) (res, ck, ik, auts []byte, err error) {
	if len(rand) != 16 || len(autn) != 16 {
		return nil, nil, nil, nil, ErrNonce
	}
	res, ck, ik, ak := u.M.F2345(rand)
	sqn := make([]byte, 6)
	for i := 0; i < 6; i++ {
		sqn[i] = autn[i] ^ ak[i]
	}
	amf := autn[6:8]
	if mac := u.M.F1(rand, sqn, amf); subtle.ConstantTimeCompare(mac, autn[8:16]) != 1 {
		return nil, nil, nil, nil, ErrMAC
	}
	s := sqn48(sqn)
	if !u.Lenient && s <= u.SQNms {
		// AUTS = (SQNms xor AK*) || MAC-S, with AMF* = 0 (TS 33.102 §6.3.3).
		var ms [8]byte
		binary.BigEndian.PutUint64(ms[:], u.SQNms)
		sqnms := ms[2:]
		akStar := u.M.F5Star(rand)
		auts = make([]byte, 14)
		for i := 0; i < 6; i++ {
			auts[i] = sqnms[i] ^ akStar[i]
		}
		copy(auts[6:], u.M.F1Star(rand, sqnms, []byte{0, 0}))
		return nil, nil, nil, auts, ErrSyncFail
	}
	if s > u.SQNms {
		u.SQNms = s
	}
	return res, ck, ik, nil, nil
}
