package tas

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"
)

// NAF nonces carry their issue time and are sealed, with the digest
// algorithm and security protocol they were issued for, by a key of this
// server's (RFC 7616 §3.3 leaves the nonce's form to the server). A
// challenge therefore keeps nothing: only a client that answers one with
// a good digest, which needs a bootstrapped key, gets its nonce count
// remembered.
const (
	nafNonceLife      = 5 * time.Minute
	nafMaxNonceStates = 65536 // nonce counts remembered at once
)

var (
	nafKeyOnce sync.Once
	nafKey     []byte
)

func nafNonceKey() []byte {
	nafKeyOnce.Do(func() {
		nafKey = make([]byte, 32)
		_, _ = rand.Read(nafKey)
	})
	return nafKey
}

// nafAlgorithm is a digest algorithm's name as nonces are sealed for it,
// "" for one the NAF does not offer.
func nafAlgorithm(alg string) string {
	switch {
	case alg == "" || strings.EqualFold(alg, "MD5"):
		return "MD5"
	case strings.EqualFold(alg, "SHA-256"):
		return "SHA-256"
	}
	return ""
}

func nafNonceMAC(b []byte, alg string, protocol [5]byte) []byte {
	m := hmac.New(sha256.New, nafNonceKey())
	m.Write(b)
	m.Write(protocol[:])
	m.Write([]byte(alg))
	return m.Sum(nil)[:16]
}

// newNAFNonce issues a nonce: issue time, 8 random bytes and the seal.
func newNAFNonce(now time.Time, alg string, protocol [5]byte) string {
	b := make([]byte, 16, 32)
	binary.BigEndian.PutUint64(b, uint64(now.Unix()))
	_, _ = rand.Read(b[8:])
	return hex.EncodeToString(append(b, nafNonceMAC(b, alg, protocol)...))
}

// openNAFNonce checks a nonce was issued here for alg and protocol, and
// is still fresh.
func openNAFNonce(nonce string, now time.Time, alg string, protocol [5]byte) (time.Time, bool) {
	b, err := hex.DecodeString(nonce)
	if err != nil || len(b) != 32 || alg == "" || !hmac.Equal(b[16:], nafNonceMAC(b[:16], alg, protocol)) {
		return time.Time{}, false
	}
	issued := time.Unix(int64(binary.BigEndian.Uint64(b[:8])), 0)
	return issued, now.Sub(issued) <= nafNonceLife && issued.Before(now.Add(time.Minute))
}

// nonceCount returns the nonce count state of an authenticated nonce,
// nil when too many are remembered. Call under utState.mu.
func (u *utState) nonceCount(nonce string, issued, now time.Time) *nafNonce {
	if n := u.nonces[nonce]; n != nil {
		return n
	}
	if len(u.nonces) >= nafMaxNonceStates {
		for k, v := range u.nonces {
			if now.Sub(v.issued) > nafNonceLife {
				delete(u.nonces, k)
			}
		}
		if len(u.nonces) >= nafMaxNonceStates {
			return nil
		}
	}
	n := &nafNonce{issued: issued}
	u.nonces[nonce] = n
	return n
}

// Ut connections: the servers' bounds on slow or idle clients, and on
// connections at once per listener (netutil.LimitListener: further
// clients wait in the kernel's backlog until one closes).
const (
	utReadTimeout  = 30 * time.Second
	utWriteTimeout = 30 * time.Second
	utIdleTimeout  = 60 * time.Second
	utMaxHeader    = 16 << 10
	utMaxConns     = 512
)

// utServer is an HTTP server for the Ut interface, with the bounds above.
func utServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: utReadTimeout,
		WriteTimeout: utWriteTimeout, IdleTimeout: utIdleTimeout, MaxHeaderBytes: utMaxHeader}
}
