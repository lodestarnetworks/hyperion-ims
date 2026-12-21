// Package pg is a small PostgreSQL client for reading tables a node takes
// its data from (Home Voice's voice_subscriber): the version 3 protocol's
// simple queries with text results, over TCP or a Unix socket, with TLS
// and trust, password, MD5 or SCRAM-SHA-256 authentication. Nothing to
// install beside the binary.
package pg

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config says where the database is and how to log in.
type Config struct {
	// Host is a host name, an address, or a Unix socket directory
	// (starting with /).
	Host     string
	Port     int
	User     string
	Password string
	Database string
	// SSLMode: disable, prefer (TLS when the server offers it), require,
	// verify-ca or verify-full (checked against RootCert, or the system's
	// roots).
	SSLMode  string
	RootCert string
	Timeout  time.Duration
}

// ParseDSN reads a postgres:// URL or a "key=value ..." string.
func ParseDSN(dsn string) (Config, error) {
	c := Config{Host: "localhost", Port: 5432, SSLMode: "prefer"}
	set := func(k, v string) error {
		switch k {
		case "host":
			c.Host = v
		case "port":
			p, err := strconv.Atoi(v)
			if err != nil || p < 1 || p > 65535 {
				return fmt.Errorf("pg: bad port %q", v)
			}
			c.Port = p
		case "user":
			c.User = v
		case "password":
			c.Password = v
		case "dbname":
			c.Database = v
		case "sslmode":
			c.SSLMode = v
		case "sslrootcert":
			c.RootCert = v
		case "connect_timeout":
			s, err := strconv.Atoi(v)
			if err != nil {
				return fmt.Errorf("pg: bad connect_timeout %q", v)
			}
			c.Timeout = time.Duration(s) * time.Second
		case "application_name", "options", "target_session_attrs":
		default:
			return fmt.Errorf("pg: unknown parameter %q", k)
		}
		return nil
	}
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return c, fmt.Errorf("pg: %w", err)
		}
		if u.User != nil {
			c.User = u.User.Username()
			c.Password, _ = u.User.Password()
		}
		if h := u.Hostname(); h != "" {
			c.Host = h
		}
		if p := u.Port(); p != "" {
			if err := set("port", p); err != nil {
				return c, err
			}
		}
		c.Database = strings.TrimPrefix(u.Path, "/")
		for k, vs := range u.Query() {
			if err := set(k, vs[len(vs)-1]); err != nil {
				return c, err
			}
		}
	} else {
		for _, f := range strings.Fields(dsn) {
			k, v, ok := strings.Cut(f, "=")
			if !ok {
				return c, fmt.Errorf("pg: %q is not key=value", f)
			}
			if err := set(k, strings.Trim(v, "'")); err != nil {
				return c, err
			}
		}
	}
	switch c.SSLMode {
	case "disable", "prefer", "require", "verify-ca", "verify-full":
	default:
		return c, fmt.Errorf("pg: sslmode %q (disable, prefer, require, verify-ca or verify-full)", c.SSLMode)
	}
	if c.User == "" {
		return c, errors.New("pg: no user")
	}
	if c.Database == "" {
		c.Database = c.User
	}
	return c, nil
}

// Error is an error the server reported.
type Error struct {
	Severity, Code, Message string
}

func (e *Error) Error() string { return "pg: " + e.Severity + " " + e.Code + ": " + e.Message }

// Conn is one connection.
type Conn struct {
	c net.Conn
	r *bufio.Reader
}

// Connect opens a connection and logs in.
func Connect(ctx context.Context, cfg Config) (*Conn, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	var d net.Dialer
	var nc net.Conn
	var err error
	if strings.HasPrefix(cfg.Host, "/") {
		nc, err = d.DialContext(ctx, "unix", cfg.Host+"/.s.PGSQL."+strconv.Itoa(cfg.Port))
	} else {
		nc, err = d.DialContext(ctx, "tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	}
	if err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = nc.SetDeadline(dl)
	}
	c := &Conn{c: nc, r: bufio.NewReader(nc)}
	if err := c.startTLS(cfg); err != nil {
		nc.Close()
		return nil, err
	}
	if err := c.startup(cfg); err != nil {
		c.c.Close()
		return nil, err
	}
	_ = c.c.SetDeadline(time.Time{})
	return c, nil
}

func (c *Conn) startTLS(cfg Config) error {
	if cfg.SSLMode == "disable" || strings.HasPrefix(cfg.Host, "/") {
		return nil
	}
	var req [8]byte
	binary.BigEndian.PutUint32(req[0:], 8)
	binary.BigEndian.PutUint32(req[4:], 80877103)
	if _, err := c.c.Write(req[:]); err != nil {
		return fmt.Errorf("pg: %w", err)
	}
	b, err := c.r.ReadByte()
	if err != nil {
		return fmt.Errorf("pg: %w", err)
	}
	if b != 'S' {
		if cfg.SSLMode == "prefer" {
			return nil
		}
		return errors.New("pg: the server does not offer TLS (sslmode " + cfg.SSLMode + ")")
	}
	tc := &tls.Config{ServerName: cfg.Host, MinVersion: tls.VersionTLS12}
	if cfg.RootCert != "" {
		pem, err := os.ReadFile(cfg.RootCert)
		if err != nil {
			return fmt.Errorf("pg: %w", err)
		}
		tc.RootCAs = x509.NewCertPool()
		if !tc.RootCAs.AppendCertsFromPEM(pem) {
			return errors.New("pg: no certificates in " + cfg.RootCert)
		}
	}
	switch cfg.SSLMode {
	case "prefer", "require":
		tc.InsecureSkipVerify = true // encryption only, as libpq does
	case "verify-ca":
		// The chain is checked; the name is not.
		roots := tc.RootCAs
		tc.InsecureSkipVerify = true
		tc.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("pg: no server certificate")
			}
			certs := make([]*x509.Certificate, len(raw))
			for i, r := range raw {
				var err error
				if certs[i], err = x509.ParseCertificate(r); err != nil {
					return err
				}
			}
			inter := x509.NewCertPool()
			for _, x := range certs[1:] {
				inter.AddCert(x)
			}
			_, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter})
			return err
		}
	}
	tlsConn := tls.Client(c.c, tc)
	if err := tlsConn.Handshake(); err != nil {
		return fmt.Errorf("pg: TLS: %w", err)
	}
	c.c, c.r = tlsConn, bufio.NewReader(tlsConn)
	return nil
}

// ---------------------------------------------------------------- messages

func (c *Conn) send(typ byte, parts ...[]byte) error {
	n := 4
	for _, p := range parts {
		n += len(p)
	}
	b := make([]byte, 0, n+1)
	if typ != 0 {
		b = append(b, typ)
	}
	b = binary.BigEndian.AppendUint32(b, uint32(n))
	for _, p := range parts {
		b = append(b, p...)
	}
	_, err := c.c.Write(b)
	return err
}

func cstr(s string) []byte { return append([]byte(s), 0) }

func (c *Conn) recv() (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(c.r, h[:]); err != nil {
		return 0, nil, fmt.Errorf("pg: %w", err)
	}
	n := int(binary.BigEndian.Uint32(h[1:])) - 4
	if n < 0 || n > 64<<20 {
		return 0, nil, errors.New("pg: bad message length")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(c.r, body); err != nil {
		return 0, nil, fmt.Errorf("pg: %w", err)
	}
	return h[0], body, nil
}

func parseError(b []byte) *Error {
	e := &Error{}
	for len(b) > 0 && b[0] != 0 {
		f := b[0]
		end := 1
		for end < len(b) && b[end] != 0 {
			end++
		}
		v := string(b[1:end])
		switch f {
		case 'S':
			e.Severity = v
		case 'C':
			e.Code = v
		case 'M':
			e.Message = v
		}
		if end >= len(b) {
			break
		}
		b = b[end+1:]
	}
	return e
}

// ---------------------------------------------------------------- login

func (c *Conn) startup(cfg Config) error {
	var p []byte
	p = binary.BigEndian.AppendUint32(p, 196608) // protocol 3.0
	for _, kv := range [][2]string{{"user", cfg.User}, {"database", cfg.Database}, {"application_name", "hyperion-ims"},
		{"client_encoding", "UTF8"}} {
		p = append(p, cstr(kv[0])...)
		p = append(p, cstr(kv[1])...)
	}
	p = append(p, 0)
	if err := c.send(0, p); err != nil {
		return fmt.Errorf("pg: %w", err)
	}
	var scram *scramState
	for {
		typ, body, err := c.recv()
		if err != nil {
			return err
		}
		switch typ {
		case 'E':
			return parseError(body)
		case 'R':
			if len(body) < 4 {
				return errors.New("pg: bad authentication message")
			}
			code := binary.BigEndian.Uint32(body)
			switch code {
			case 0: // ok
			case 3: // cleartext
				if err := c.send('p', cstr(cfg.Password)); err != nil {
					return err
				}
			case 5: // MD5
				if len(body) < 8 {
					return errors.New("pg: bad MD5 request")
				}
				inner := md5.Sum([]byte(cfg.Password + cfg.User))
				outer := md5.Sum(append([]byte(hex.EncodeToString(inner[:])), body[4:8]...))
				if err := c.send('p', cstr("md5"+hex.EncodeToString(outer[:]))); err != nil {
					return err
				}
			case 10: // SASL
				if !hasMechanism(body[4:], "SCRAM-SHA-256") {
					return errors.New("pg: the server wants a SASL mechanism other than SCRAM-SHA-256")
				}
				scram = newSCRAM(cfg.Password)
				first := scram.clientFirst()
				msg := append(cstr("SCRAM-SHA-256"), binary.BigEndian.AppendUint32(nil, uint32(len(first)))...)
				if err := c.send('p', msg, first); err != nil {
					return err
				}
			case 11: // SASL continue
				if scram == nil {
					return errors.New("pg: unexpected SASL message")
				}
				final, err := scram.clientFinal(body[4:])
				if err != nil {
					return err
				}
				if err := c.send('p', final); err != nil {
					return err
				}
			case 12: // SASL final
				if scram == nil || !scram.verify(body[4:]) {
					return errors.New("pg: the server's SCRAM signature does not match (not the real server?)")
				}
			default:
				return fmt.Errorf("pg: authentication method %d not supported", code)
			}
		case 'Z':
			return nil
		case 'S', 'K', 'N': // parameters, cancel key, notices
		default:
			return fmt.Errorf("pg: unexpected message %q during login", typ)
		}
	}
}

func hasMechanism(b []byte, want string) bool {
	for _, m := range strings.Split(string(b), "\x00") {
		if m == want {
			return true
		}
	}
	return false
}

// scramState is one SCRAM-SHA-256 exchange (RFC 5802, RFC 7677) without
// channel binding.
type scramState struct {
	password, nonce, firstBare string
	salted, authMessage        []byte
}

func newSCRAM(password string) *scramState {
	raw := make([]byte, 18)
	_, _ = rand.Read(raw)
	return &scramState{password: password, nonce: base64.RawStdEncoding.EncodeToString(raw)}
}

func (s *scramState) clientFirst() []byte {
	s.firstBare = "n=,r=" + s.nonce // PostgreSQL takes the user from the startup message
	return []byte("n,," + s.firstBare)
}

func (s *scramState) clientFinal(serverFirst []byte) ([]byte, error) {
	attrs := map[string]string{}
	for _, kv := range strings.Split(string(serverFirst), ",") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			attrs[k] = v
		}
	}
	nonce, saltB64, iterS := attrs["r"], attrs["s"], attrs["i"]
	if !strings.HasPrefix(nonce, s.nonce) || len(nonce) == len(s.nonce) {
		return nil, errors.New("pg: bad SCRAM nonce from the server")
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return nil, errors.New("pg: bad SCRAM salt")
	}
	iter, err := strconv.Atoi(iterS)
	if err != nil || iter < 1 || iter > 1<<22 {
		return nil, errors.New("pg: bad SCRAM iteration count")
	}
	if s.salted, err = pbkdf2.Key(sha256.New, s.password, salt, iter, 32); err != nil {
		return nil, err
	}
	withoutProof := "c=biws,r=" + nonce
	s.authMessage = []byte(s.firstBare + "," + string(serverFirst) + "," + withoutProof)
	clientKey := hmacSHA256(s.salted, []byte("Client Key"))
	stored := sha256.Sum256(clientKey)
	sig := hmacSHA256(stored[:], s.authMessage)
	proof := make([]byte, len(clientKey))
	for i := range proof {
		proof[i] = clientKey[i] ^ sig[i]
	}
	return []byte(withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof)), nil
}

func (s *scramState) verify(serverFinal []byte) bool {
	v, ok := strings.CutPrefix(string(serverFinal), "v=")
	if !ok || s.salted == nil {
		return false
	}
	got, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
	if err != nil {
		return false
	}
	want := hmacSHA256(hmacSHA256(s.salted, []byte("Server Key")), s.authMessage)
	return hmac.Equal(got, want)
}

func hmacSHA256(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

// ---------------------------------------------------------------- queries

// Result is what a query returned: column names and rows of text values
// (nil for NULL).
type Result struct {
	Columns []string
	Rows    [][]*string
}

// Query runs SQL (one or more statements) and returns the rows of the
// last statement that returned any.
func (c *Conn) Query(ctx context.Context, sql string) (*Result, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = c.c.SetDeadline(dl)
		defer c.c.SetDeadline(time.Time{})
	}
	if err := c.send('Q', cstr(sql)); err != nil {
		return nil, fmt.Errorf("pg: %w", err)
	}
	var res, cur *Result
	var qerr error
	for {
		typ, body, err := c.recv()
		if err != nil {
			return nil, err
		}
		switch typ {
		case 'T':
			cur = &Result{}
			if len(body) < 2 {
				return nil, errors.New("pg: bad row description")
			}
			n := int(binary.BigEndian.Uint16(body))
			b := body[2:]
			for i := 0; i < n; i++ {
				end := 0
				for end < len(b) && b[end] != 0 {
					end++
				}
				if end+19 > len(b) {
					return nil, errors.New("pg: bad row description")
				}
				cur.Columns = append(cur.Columns, string(b[:end]))
				b = b[end+19:] // name\0, table oid, column, type oid, size, modifier, format
			}
		case 'D':
			if cur == nil || len(body) < 2 {
				return nil, errors.New("pg: data without a row description")
			}
			n := int(binary.BigEndian.Uint16(body))
			b := body[2:]
			row := make([]*string, n)
			for i := 0; i < n; i++ {
				if len(b) < 4 {
					return nil, errors.New("pg: bad data row")
				}
				l := int32(binary.BigEndian.Uint32(b))
				b = b[4:]
				if l < 0 {
					continue // NULL
				}
				if int(l) > len(b) {
					return nil, errors.New("pg: bad data row")
				}
				v := string(b[:l])
				row[i] = &v
				b = b[l:]
			}
			cur.Rows = append(cur.Rows, row)
		case 'C':
			if cur != nil {
				res = cur
			}
			cur = nil
		case 'E':
			qerr = parseError(body)
		case 'Z':
			if qerr != nil {
				return nil, qerr
			}
			if res == nil {
				res = &Result{}
			}
			return res, nil
		case 'I', 'N', 'S':
		default:
			return nil, fmt.Errorf("pg: unexpected message %q", typ)
		}
	}
}

// Close ends the session.
func (c *Conn) Close() error {
	_ = c.send('X')
	return c.c.Close()
}

// ReadOnlyQuery uses a fresh read-only session and the service's configured
// password or password file. The supplied context bounds all socket work.
func ReadOnlyQuery(ctx context.Context, dsn, password, passwordFile, query string) (*Result, error) {
	pc, err := ParseDSN(dsn)
	if err != nil {
		return nil, err
	}
	switch {
	case password != "":
		pc.Password = password
	case passwordFile != "":
		b, err := os.ReadFile(passwordFile)
		if err != nil {
			return nil, err
		}
		pc.Password = strings.TrimSpace(string(b))
	}
	conn, err := Connect(ctx, pc)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// The node only ever reads.
	if _, err := conn.Query(ctx, "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY"); err != nil {
		return nil, err
	}
	return conn.Query(ctx, query)
}
