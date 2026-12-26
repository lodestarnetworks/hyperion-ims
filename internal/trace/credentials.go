package trace

import "bytes"

// Credentials never kept in a trace or sent to HEP: the IMS AKA keys the
// S-CSCF gives the P-CSCF in its 401 so it can set up IPsec (ck and ik in
// WWW-Authenticate, TS 24.229 §5.2.2.1 and TS 33.203 §7.1), and the Digest
// answers with which a captured request could be replayed or a password
// guessed offline (response and cnonce, RFC 2617 §3.2.2, and the server's
// rspauth, §3.2.3). Everything else in these headers stays, so a trace
// still shows who authenticated how.
var withheldParams = [][]byte{[]byte("ck"), []byte("ik"), []byte("response"), []byte("cnonce"), []byte("rspauth")}

var credentialHeaders = [][]byte{[]byte("authorization"), []byte("proxy-authorization"), []byte("www-authenticate"),
	[]byte("proxy-authenticate"), []byte("authentication-info"), []byte("proxy-authentication-info")}

const withheldValue = `"withheld"`

// withholdCredentials returns the message with those parameters' values
// replaced. The original wire bytes are not changed: a message that has
// some gets a new copy.
func withholdCredentials(data []byte) []byte {
	if !hasFold(data, "uthoriz") && !hasFold(data, "uthenticat") {
		return data
	}
	end, _, ok := headerEnd(data)
	if !ok {
		end = len(data)
	}
	var out []byte
	copied, cred := 0, false
	// Lines end in CRLF, or in LF alone, which the parser takes too.
	for pos := 0; pos < end; {
		lineEnd, next := end, end
		if i := bytes.IndexByte(data[pos:end], '\n'); i >= 0 {
			lineEnd, next = pos+i, pos+i+1
		}
		if lineEnd > pos && data[lineEnd-1] == '\r' {
			lineEnd--
		}
		line, from := data[pos:lineEnd], 0
		switch c := bytes.IndexByte(line, ':'); {
		case len(line) > 0 && (line[0] == ' ' || line[0] == '\t'):
			// A folded line continues the header above (RFC 3261 §7.3.1).
		case c > 0:
			cred, from = isCredentialHeader(bytes.TrimSpace(line[:c])), c+1
		default:
			cred = false
		}
		if cred {
			if v, changed := withholdParamValues(line[from:]); changed {
				if out == nil {
					out = make([]byte, 0, len(data))
				}
				out = append(out, data[copied:pos+from]...)
				out = append(out, v...)
				copied = lineEnd
			}
		}
		pos = next
	}
	if out == nil {
		return data
	}
	return append(out, data[copied:]...)
}

func isCredentialHeader(name []byte) bool {
	for _, h := range credentialHeaders {
		if bytes.EqualFold(name, h) {
			return true
		}
	}
	return false
}

func isWithheld(name []byte) bool {
	for _, p := range withheldParams {
		if bytes.EqualFold(name, p) {
			return true
		}
	}
	return false
}

// isToken reports whether c may appear in a token (RFC 3261 §25.1).
func isToken(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return true
	}
	return bytes.IndexByte([]byte("-.!%*_+`'~"), c) >= 0
}

// skipQuoted returns the index just past the quoted string starting at i.
func skipQuoted(v []byte, i int) int {
	for i++; i < len(v); i++ {
		switch v[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return len(v)
}

// withholdParamValues replaces the values of the withheld parameters in
// a header value (challenges and credentials: scheme, then name=value
// pairs, RFC 3261 §25.1).
func withholdParamValues(v []byte) ([]byte, bool) {
	var out []byte
	last := 0
	for i := 0; i < len(v); {
		switch c := v[i]; {
		case c == '"':
			i = skipQuoted(v, i)
		case isToken(c):
			j := i
			for j < len(v) && isToken(v[j]) {
				j++
			}
			k := j
			for k < len(v) && (v[k] == ' ' || v[k] == '\t') {
				k++
			}
			if k >= len(v) || v[k] != '=' || !isWithheld(v[i:j]) {
				i = j
				continue
			}
			k++
			for k < len(v) && (v[k] == ' ' || v[k] == '\t') {
				k++
			}
			e := k
			if e < len(v) && v[e] == '"' {
				e = skipQuoted(v, e)
			} else {
				for e < len(v) && isToken(v[e]) {
					e++
				}
			}
			out = append(out, v[last:k]...)
			out = append(out, withheldValue...)
			last, i = e, e
		default:
			i++
		}
	}
	if out == nil {
		return v, false
	}
	return append(out, v[last:]...), true
}
