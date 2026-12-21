// Package enum resolves telephone numbers through ENUM (RFC 6116): the
// NAPTR records of the number's domain under e164.arpa, or under a private
// tree operators share, say how the number is reached: a SIP address at
// its own network, or (the "pstn" enumservice, RFC 4769) the number again
// with its number portability data.
package enum

import (
	"context"
	"errors"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const typeNAPTR = dnsmessage.Type(35)

// Record is one NAPTR record.
type Record struct {
	Order, Preference uint16
	Flags, Service    string
	Regexp            string
	Replacement       string
	TTL               time.Duration
}

// Result is what a number resolves to.
type Result struct {
	// URI: a sip: or sips: address, or a tel: URI (with rn and npdi when
	// the number has been ported).
	URI string
	// Service: "sip" or "pstn".
	Service string
}

// Resolver asks DNS servers for ENUM records.
type Resolver struct {
	// Servers are DNS servers as host:port (port 53 when left out); none
	// means the system's (/etc/resolv.conf).
	Servers []string
	// Suffixes are the trees to look in, in order (default e164.arpa).
	Suffixes []string
	// Timeout for one number, all servers and suffixes together (default
	// two seconds).
	Timeout time.Duration

	mu    sync.Mutex
	cache map[string]cached
}

type cached struct {
	res   Result
	ok    bool
	until time.Time
}

// Domain is a number's ENUM domain: its digits reversed and separated by
// dots, under the suffix ("+442079460000", "e164.arpa" gives
// "0.0.0.0.6.4.9.7.0.2.4.4.e164.arpa.").
func Domain(number, suffix string) string {
	var b strings.Builder
	for i := len(number) - 1; i >= 0; i-- {
		if c := number[i]; c >= '0' && c <= '9' {
			b.WriteByte(c)
			b.WriteByte('.')
		}
	}
	b.WriteString(strings.Trim(suffix, "."))
	b.WriteByte('.')
	return b.String()
}

func (r *Resolver) servers() []string {
	out := r.Servers
	if len(out) == 0 {
		if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if f := strings.Fields(line); len(f) >= 2 && f[0] == "nameserver" {
					out = append(out, f[1])
				}
			}
		}
	}
	for i, s := range out {
		if _, _, err := net.SplitHostPort(s); err != nil {
			out[i] = net.JoinHostPort(s, "53")
		}
	}
	return out
}

// Resolve looks a number (E.164 digits, with or without '+') up. ok is
// false when it has no usable record.
func (r *Resolver) Resolve(ctx context.Context, number string) (Result, bool) {
	number = strings.TrimPrefix(number, "+")
	if number == "" {
		return Result{}, false
	}
	now := time.Now()
	r.mu.Lock()
	if c, hit := r.cache[number]; hit && now.Before(c.until) {
		r.mu.Unlock()
		return c.res, c.ok
	}
	r.mu.Unlock()
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	suffixes := r.Suffixes
	if len(suffixes) == 0 {
		suffixes = []string{"e164.arpa"}
	}
	var res Result
	ok := false
	ttl := time.Minute // how long "nothing there" is remembered
	for _, sfx := range suffixes {
		recs, err := r.Lookup(ctx, Domain(number, sfx))
		if err != nil {
			ttl = 5 * time.Second // a server that did not answer is asked again soon
			continue
		}
		if res, ok = Select("+"+number, recs); ok {
			ttl = time.Hour
			for _, rec := range recs {
				if rec.TTL < ttl {
					ttl = rec.TTL
				}
			}
			break
		}
	}
	r.mu.Lock()
	if r.cache == nil || len(r.cache) > 50000 {
		r.cache = map[string]cached{}
	}
	r.cache[number] = cached{res, ok, now.Add(ttl)}
	r.mu.Unlock()
	return res, ok
}

// Lookup returns the NAPTR records of a domain; none (and no error) when
// the domain does not exist.
func (r *Resolver) Lookup(ctx context.Context, domain string) ([]Record, error) {
	name, err := dnsmessage.NewName(domain)
	if err != nil {
		return nil, err
	}
	id := uint16(time.Now().UnixNano())
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: name, Type: typeNAPTR, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	query, err := b.Finish()
	if err != nil {
		return nil, err
	}
	var last error = errors.New("enum: no DNS server")
	for _, srv := range r.servers() {
		ans, err := exchange(ctx, "udp", srv, query, id)
		if err == nil && ans.truncated {
			ans, err = exchange(ctx, "tcp", srv, query, id)
		}
		if err != nil {
			last = err
			continue
		}
		return ans.records, nil
	}
	return nil, last
}

type answer struct {
	records   []Record
	truncated bool
}

func exchange(ctx context.Context, network, server string, query []byte, id uint16) (answer, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, server)
	if err != nil {
		return answer{}, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	out := query
	if network == "tcp" {
		out = append([]byte{byte(len(query) >> 8), byte(len(query))}, query...)
	}
	if _, err := conn.Write(out); err != nil {
		return answer{}, err
	}
	buf := make([]byte, 65535)
	n := 0
	if network == "tcp" {
		var l [2]byte
		if _, err := readFull(conn, l[:]); err != nil {
			return answer{}, err
		}
		n = int(l[0])<<8 | int(l[1])
		if _, err := readFull(conn, buf[:n]); err != nil {
			return answer{}, err
		}
	} else if n, err = conn.Read(buf); err != nil {
		return answer{}, err
	}
	return parse(buf[:n], id)
}

func readFull(c net.Conn, b []byte) (int, error) {
	got := 0
	for got < len(b) {
		n, err := c.Read(b[got:])
		got += n
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

func parse(msg []byte, id uint16) (answer, error) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return answer{}, err
	}
	if h.ID != id || !h.Response {
		return answer{}, errors.New("enum: not the answer to this question")
	}
	if h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError {
		return answer{}, errors.New("enum: DNS server answered " + h.RCode.String())
	}
	if err := p.SkipAllQuestions(); err != nil {
		return answer{}, err
	}
	a := answer{truncated: h.Truncated}
	for {
		rh, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return a, err
		}
		if rh.Type != typeNAPTR {
			if err := p.SkipAnswer(); err != nil {
				return a, err
			}
			continue
		}
		u, err := p.UnknownResource()
		if err != nil {
			return a, err
		}
		if rec, ok := naptr(u.Data); ok {
			rec.TTL = time.Duration(rh.TTL) * time.Second
			a.records = append(a.records, rec)
		}
	}
	return a, nil
}

// naptr reads a NAPTR record's data (RFC 3403 §4.1).
func naptr(d []byte) (Record, bool) {
	if len(d) < 7 {
		return Record{}, false
	}
	r := Record{Order: uint16(d[0])<<8 | uint16(d[1]), Preference: uint16(d[2])<<8 | uint16(d[3])}
	d = d[4:]
	str := func() (string, bool) {
		if len(d) == 0 || int(d[0]) > len(d)-1 {
			return "", false
		}
		s := string(d[1 : 1+int(d[0])])
		d = d[1+int(d[0]):]
		return s, true
	}
	var ok bool
	if r.Flags, ok = str(); !ok {
		return r, false
	}
	if r.Service, ok = str(); !ok {
		return r, false
	}
	if r.Regexp, ok = str(); !ok {
		return r, false
	}
	var labels []string
	for len(d) > 0 && d[0] != 0 {
		if d[0]&0xC0 != 0 || int(d[0]) > len(d)-1 {
			return r, false // the replacement is never compressed
		}
		labels = append(labels, string(d[1:1+int(d[0])]))
		d = d[1+int(d[0]):]
	}
	r.Replacement = strings.Join(labels, ".")
	return r, true
}

// Select picks the record to use for a number (the application unique
// string, "+" and its digits) and applies it: the lowest order, then the
// lowest preference, among terminal records ("u" flag) of the sip and
// pstn enumservices.
func Select(aus string, recs []Record) (Result, bool) {
	sort.SliceStable(recs, func(i, j int) bool {
		if recs[i].Order != recs[j].Order {
			return recs[i].Order < recs[j].Order
		}
		return recs[i].Preference < recs[j].Preference
	})
	for _, rec := range recs {
		if !strings.Contains(strings.ToLower(rec.Flags), "u") {
			continue
		}
		svc := ""
		for _, s := range strings.Split(strings.ToLower(rec.Service), "+")[1:] {
			switch {
			case s == "sip":
				svc = "sip"
			case strings.HasPrefix(s, "pstn") && svc == "":
				svc = "pstn"
			}
		}
		if svc == "" || !strings.HasPrefix(strings.ToLower(rec.Service), "e2u") {
			continue
		}
		uri, ok := Apply(aus, rec.Regexp)
		if !ok {
			continue
		}
		low := strings.ToLower(uri)
		switch {
		case svc == "sip" && (strings.HasPrefix(low, "sip:") || strings.HasPrefix(low, "sips:")):
		case svc == "pstn" && (strings.HasPrefix(low, "tel:") || strings.HasPrefix(low, "sip:")):
		default:
			continue
		}
		return Result{URI: uri, Service: svc}, true
	}
	return Result{}, false
}

var backref = regexp.MustCompile(`\\([0-9])`)

// Apply runs a NAPTR regexp field ("!^.*$!sip:info@example.com!", with
// any delimiter and an optional i flag) on a string.
func Apply(s, field string) (string, bool) {
	if len(field) < 3 {
		return "", false
	}
	parts := strings.Split(field[1:], field[:1])
	if len(parts) < 2 {
		return "", false
	}
	expr, repl := parts[0], parts[1]
	if len(parts) > 2 && strings.Contains(parts[2], "i") {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return "", false
	}
	m := re.FindStringSubmatchIndex(s)
	if m == nil {
		return "", false
	}
	// Go writes a reference as ${1}; a literal dollar must stay one.
	tmpl := backref.ReplaceAllString(strings.ReplaceAll(repl, "$", "$$"), "$${$1}")
	return string(re.ExpandString(nil, tmpl, s, m)), true
}
