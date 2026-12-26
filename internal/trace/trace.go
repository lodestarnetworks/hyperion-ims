// Package trace captures SIP traffic for the console's live trace and ladder
// view, and optionally mirrors it to a Homer collector over HEPv3.
package trace

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Entry is one captured message.
type Entry struct {
	Seq     uint64    `json:"seq"`
	Time    time.Time `json:"time"`
	Out     bool      `json:"out"`
	Proto   string    `json:"proto"`
	Local   string    `json:"local"`
	Remote  string    `json:"remote"`
	CallID  string    `json:"call_id"`
	Summary string    `json:"summary"`
	Text    string    `json:"text"`
}

// Buffer is a ring of recent messages.
type Buffer struct {
	mu   sync.Mutex
	ring []Entry
	next int
	full bool
	seq  atomic.Uint64
	subs map[chan Entry]struct{}
	hep  atomic.Pointer[hepSink]
	// smsBodies keeps SMS over IP bodies (trace.sms_bodies).
	smsBodies      atomic.Bool
	lockSMSPrivacy bool
	// hepWarned is the HEP target the clear-text warning was given for.
	hepWarned atomic.Pointer[string]
}

// SetSMSBodies decides whether SMS over IP bodies are kept in the trace
// and its HEP copies (otherwise each is replaced by a note of its size).
func (b *Buffer) SetSMSBodies(keep bool) { b.smsBodies.Store(keep && !b.lockSMSPrivacy) }

// SMSPrivacyLocked reports enforced redaction on the actual ring and HEP path.
func (b *Buffer) SMSPrivacyLocked() bool { return b.lockSMSPrivacy && !b.smsBodies.Load() }

// NewBuffer keeps n messages.
func NewBuffer(n int, lockSMSPrivacy bool) *Buffer {
	if n <= 0 {
		n = 2000
	}
	return &Buffer{lockSMSPrivacy: lockSMSPrivacy, ring: make([]Entry, n), subs: map[chan Entry]struct{}{}}
}

const maxText = 16 << 10

// Capture records a message (the transport trace hook).
func (b *Buffer) Capture(out bool, proto string, local, remote netip.AddrPort, data []byte) {
	if isProbeTraffic(local, remote, data) {
		return
	}
	if !b.smsBodies.Load() {
		data = WithholdSMS(data)
	}
	data = withholdUSSI(data)
	data = withholdCredentials(data)
	if h := b.hep.Load(); h != nil {
		h.send(out, proto, local, remote, data)
	}
	text := data
	if len(text) > maxText {
		text = text[:maxText]
	}
	e := Entry{Seq: b.seq.Add(1), Time: time.Now().UTC(), Out: out, Proto: proto, Local: local.String(), Remote: remote.String(),
		CallID: headerValue(data, "call-id", "i"), Summary: firstLine(data), Text: string(text)}
	b.mu.Lock()
	b.ring[b.next] = e
	b.next = (b.next + 1) % len(b.ring)
	if b.next == 0 {
		b.full = true
	}
	for ch := range b.subs {
		select {
		case ch <- e:
		default:
		}
	}
	b.mu.Unlock()
}

func firstLine(b []byte) string {
	b = b[leadingBlank(b):]
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		b = b[:i]
	}
	s := strings.TrimRight(string(b), "\r")
	if strings.HasPrefix(s, "SIP/2.0 ") {
		if cs := headerValue(b, "cseq", ""); cs != "" {
			return s[8:] + " (" + cs + ")"
		}
		return s[8:]
	}
	if i := strings.LastIndexByte(s, ' '); i > 0 {
		return s[:i]
	}
	return s
}

// WithholdSMS replaces the body of an SMS over IP message (a person's
// message text and the numbers in it) with a note of its size, keeping the
// SIP headers and correcting Content-Length. Other messages come back as
// they are.
func WithholdSMS(data []byte) []byte {
	ct := strings.ToLower(headerValue(data, "content-type", "c"))
	if !strings.HasPrefix(ct, "application/vnd.3gpp.sms") {
		return data
	}
	end, body, ok := headerEnd(data)
	if !ok || body == len(data) {
		return data
	}
	note := "[SMS withheld: " + strconv.Itoa(len(data)-body) + " octets]"
	var out bytes.Buffer
	out.Grow(end + 2 + len(note))
	head := data[leadingBlank(data):end]
	for len(head) > 0 {
		i := bytes.IndexByte(head, '\n')
		line := head
		if i >= 0 {
			line, head = head[:i], head[i+1:]
		} else {
			head = nil
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		if c := bytes.IndexByte(line, ':'); c > 0 {
			k := strings.TrimSpace(string(line[:c]))
			if strings.EqualFold(k, "content-length") || strings.EqualFold(k, "l") {
				line = []byte(k + ": " + strconv.Itoa(len(note)))
			}
		}
		out.Write(line)
		out.WriteString("\r\n")
	}
	out.WriteString("\r\n")
	out.WriteString(note)
	return out.Bytes()
}

// headerEnd finds the empty line that ends a message's headers (RFC 3261
// §7): end is where it begins, body where the body does. Lines end in
// CRLF, or in LF alone, which the parser takes too. ok is false when the
// message has no such line.
func headerEnd(data []byte) (end, body int, ok bool) {
	for pos := leadingBlank(data); pos < len(data); {
		i := bytes.IndexByte(data[pos:], '\n')
		if i < 0 {
			break
		}
		if i == 0 || (i == 1 && data[pos] == '\r') {
			return pos, pos + i + 1, true
		}
		pos += i + 1
	}
	return 0, 0, false
}

// leadingBlank is the length of the empty lines before a message's start
// line. The SIP parser skips them (RFC 3261 §7.5 lets a stream carry CRLF
// before the start line), so they must not end the headers here either.
func leadingBlank(data []byte) int {
	n := 0
	for n < len(data) && (data[n] == '\r' || data[n] == '\n') {
		n++
	}
	return n
}

// headerValue finds a header in raw message bytes (case-insensitive).
func headerValue(b []byte, name, compact string) string {
	lines := b[leadingBlank(b):]
	for len(lines) > 0 {
		i := bytes.IndexByte(lines, '\n')
		var line []byte
		if i < 0 {
			line, lines = lines, nil
		} else {
			line, lines = lines[:i], lines[i+1:]
		}
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			break
		}
		c := bytes.IndexByte(line, ':')
		if c <= 0 {
			continue
		}
		k := string(bytes.TrimSpace(line[:c]))
		if strings.EqualFold(k, name) || (compact != "" && strings.EqualFold(k, compact)) {
			return string(bytes.TrimSpace(line[c+1:]))
		}
	}
	return ""
}

// Filter selects entries.
type Filter struct {
	CallID string
	Text   string // substring of the message
	After  uint64
	Limit  int
}

// Recent returns entries, newest first.
func (b *Buffer) Recent(f Filter) []Entry {
	if f.Limit <= 0 {
		f.Limit = 200
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	n := b.next
	if b.full {
		n = len(b.ring)
	}
	var out []Entry
	for i := 0; i < n && len(out) < f.Limit; i++ {
		e := b.ring[(b.next-1-i+len(b.ring))%len(b.ring)]
		if e.Seq <= f.After {
			break
		}
		if f.CallID != "" && e.CallID != f.CallID {
			continue
		}
		if f.Text != "" && !strings.Contains(strings.ToLower(e.Text), strings.ToLower(f.Text)) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// Subscribe streams new entries.
func (b *Buffer) Subscribe() (<-chan Entry, func()) {
	ch := make(chan Entry, 512)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		delete(b.subs, ch)
		b.mu.Unlock()
	}
}

// ---------------------------------------------------------------- HEPv3

type hepSink struct {
	conn *net.UDPConn
	id   uint32
}

// SetHEP enables (addr non-empty) or disables HEPv3 mirroring.
func (b *Buffer) SetHEP(addr string, agentID uint32) error {
	if old := b.hep.Swap(nil); old != nil {
		old.conn.Close()
	}
	if addr == "" {
		return nil
	}
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	c, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		return err
	}
	b.hep.Store(&hepSink{conn: c, id: agentID})
	// HEP is plain UDP: whoever is on the path reads every message,
	// numbers included. Said once for each target off this host.
	if ip, ok := netip.AddrFromSlice(ua.IP); !ok || !ip.Unmap().IsLoopback() {
		if prev := b.hepWarned.Swap(&addr); prev == nil || *prev != addr {
			slog.Default().Warn("trace.hep sends SIP messages unencrypted to a collector on another host; keep that path on a private network or a tunnel", "hep", addr)
		}
	}
	return nil
}

func chunk(buf []byte, typ uint16, payload []byte) []byte {
	buf = binary.BigEndian.AppendUint16(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, typ)
	buf = binary.BigEndian.AppendUint16(buf, uint16(6+len(payload)))
	return append(buf, payload...)
}

func (h *hepSink) send(out bool, proto string, local, remote netip.AddrPort, data []byte) {
	src, dst := remote, local
	if out {
		src, dst = local, remote
	}
	b := make([]byte, 6, 64+len(data))
	copy(b, "HEP3")
	if src.Addr().Is4() || src.Addr().Is4In6() {
		b = chunk(b, 1, []byte{2})
		s, d := src.Addr().Unmap().As4(), dst.Addr().Unmap().As4()
		b = chunk(b, 3, s[:])
		b = chunk(b, 4, d[:])
	} else {
		b = chunk(b, 1, []byte{10})
		s, d := src.Addr().As16(), dst.Addr().As16()
		b = chunk(b, 5, s[:])
		b = chunk(b, 6, d[:])
	}
	ipProto := byte(17)
	if proto != "UDP" {
		ipProto = 6
	}
	b = chunk(b, 2, []byte{ipProto})
	b = chunk(b, 7, binary.BigEndian.AppendUint16(nil, src.Port()))
	b = chunk(b, 8, binary.BigEndian.AppendUint16(nil, dst.Port()))
	now := time.Now()
	b = chunk(b, 9, binary.BigEndian.AppendUint32(nil, uint32(now.Unix())))
	b = chunk(b, 10, binary.BigEndian.AppendUint32(nil, uint32(now.Nanosecond()/1000)))
	b = chunk(b, 11, []byte{1})
	b = chunk(b, 12, binary.BigEndian.AppendUint32(nil, h.id))
	if cid := headerValue(data, "call-id", "i"); cid != "" {
		b = chunk(b, 17, []byte(cid))
	}
	b = chunk(b, 15, data)
	binary.BigEndian.PutUint16(b[4:6], uint16(len(b)))
	_, _ = h.conn.Write(b)
}
