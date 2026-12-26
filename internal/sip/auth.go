package sip

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"strings"
)

// AuthParam is one auth-param of a challenge or credentials header.
type AuthParam struct {
	Key    string
	Value  string
	Quoted bool
}

// Auth is a parsed WWW-Authenticate / Authorization style header.
type Auth struct {
	Scheme string // "Digest"
	Params []AuthParam
}

// ParseAuth parses `Digest k="v", k2=v2` header values.
func ParseAuth(v string) (Auth, error) {
	var a Auth
	v = trimSpace(v)
	sp := strings.IndexAny(v, " \t\r\n")
	if sp <= 0 {
		if v == "" {
			return a, ErrHeader
		}
		a.Scheme = v
		return a, nil
	}
	a.Scheme = v[:sp]
	rest := v[sp+1:]
	for {
		// Every character trimSpace takes from a key separates parameters
		// here too: a key that kept a leading comma (after a carriage
		// return) would be read as another key once String wrote it out,
		// and the next hop would see a parameter that Set had not
		// replaced, such as the integrity-protected the P-CSCF writes.
		rest = strings.TrimLeft(rest, " \t\r\n,")
		if rest == "" {
			break
		}
		eq := strings.IndexByte(rest, '=')
		if eq <= 0 {
			return a, ErrHeader
		}
		key := trimSpace(rest[:eq])
		rest = trimSpace(rest[eq+1:])
		var p AuthParam
		p.Key = key
		if rest != "" && rest[0] == '"' {
			end := closingQuote(rest)
			if end < 0 {
				return a, ErrHeader
			}
			p.Value, p.Quoted = unescapeQuoted(rest[1:end]), true
			rest = rest[end+1:]
		} else {
			end := strings.IndexByte(rest, ',')
			if end < 0 {
				end = len(rest)
			}
			p.Value = trimSpace(rest[:end])
			rest = rest[end:]
		}
		a.Params = append(a.Params, p)
	}
	return a, nil
}

// Get returns a parameter value ("" when absent).
func (a *Auth) Get(key string) string {
	for _, p := range a.Params {
		if strings.EqualFold(p.Key, key) {
			return p.Value
		}
	}
	return ""
}

// Has reports whether a parameter is present.
func (a *Auth) Has(key string) bool {
	for _, p := range a.Params {
		if strings.EqualFold(p.Key, key) {
			return true
		}
	}
	return false
}

// Set sets or adds a parameter.
func (a *Auth) Set(key, value string, quoted bool) {
	for i := range a.Params {
		if strings.EqualFold(a.Params[i].Key, key) {
			a.Params[i].Value, a.Params[i].Quoted = value, quoted
			return
		}
	}
	a.Params = append(a.Params, AuthParam{key, value, quoted})
}

// Del removes a parameter.
func (a *Auth) Del(key string) {
	out := a.Params[:0]
	for _, p := range a.Params {
		if !strings.EqualFold(p.Key, key) {
			out = append(out, p)
		}
	}
	a.Params = out
}

// String formats the header value.
func (a *Auth) String() string {
	var b strings.Builder
	b.WriteString(a.Scheme)
	for i, p := range a.Params {
		if i == 0 {
			b.WriteByte(' ')
		} else {
			b.WriteString(", ")
		}
		b.WriteString(p.Key)
		b.WriteByte('=')
		if p.Quoted {
			b.WriteByte('"')
			b.WriteString(strings.ReplaceAll(strings.ReplaceAll(p.Value, `\`, `\\`), `"`, `\"`))
			b.WriteByte('"')
		} else {
			b.WriteString(p.Value)
		}
	}
	return b.String()
}

// DigestHash returns the hash used by a digest algorithm name.
func DigestHash(algorithm string) func() hash.Hash {
	a := strings.ToUpper(algorithm)
	if strings.Contains(a, "SHA-256") {
		return sha256.New
	}
	return md5.New
}

func hexHash(h func() hash.Hash, parts ...string) string {
	x := h()
	for i, p := range parts {
		if i > 0 {
			x.Write([]byte{':'})
		}
		x.Write([]byte(p))
	}
	return hex.EncodeToString(x.Sum(nil))
}

// DigestHA1 computes H(username:realm:password).
func DigestHA1(h func() hash.Hash, username, realm, password string) string {
	return hexHash(h, username, realm, password)
}

// DigestResponse computes the RFC 2617 / RFC 7616 request-digest from HA1.
// qop "" selects the RFC 2069 compatibility form.
func DigestResponse(h func() hash.Hash, ha1, method, uri, nonce, nc, cnonce, qop string, body []byte) string {
	var ha2 string
	if strings.EqualFold(qop, "auth-int") {
		bh := h()
		bh.Write(body)
		ha2 = hexHash(h, method, uri, hex.EncodeToString(bh.Sum(nil)))
	} else {
		ha2 = hexHash(h, method, uri)
	}
	if qop == "" {
		return hexHash(h, ha1, nonce, ha2)
	}
	return hexHash(h, ha1, nonce, nc, cnonce, qop, ha2)
}
