package media

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// RTPEngine drives an external rtpengine over the ng control protocol
// (bencoded dictionaries over UDP, "cookie dict").
type RTPEngine struct {
	addr    string
	timeout time.Duration
	flags   []string
	conn    *net.UDPConn
	mu      sync.Mutex
	pending map[string]chan map[string]any
	cookie  atomic.Uint64
	calls   sync.Map // callID -> time.Time
}

// NewRTPEngine connects to rtpengine's ng port.
func NewRTPEngine(addr string, timeout time.Duration, flags []string) (*RTPEngine, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = time.Second
	}
	e := &RTPEngine{addr: addr, timeout: timeout, flags: flags, conn: c, pending: map[string]chan map[string]any{}}
	e.cookie.Store(uint64(time.Now().UnixNano()))
	go e.read()
	return e, nil
}

// Name implements Anchor.
func (e *RTPEngine) Name() string { return "rtpengine" }

func (e *RTPEngine) read() {
	buf := make([]byte, 65536)
	for {
		n, err := e.conn.Read(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		sp := bytes.IndexByte(buf[:n], ' ')
		if sp <= 0 {
			continue
		}
		cookie := string(buf[:sp])
		v, _, err := bdecode(buf[sp+1 : n])
		if err != nil {
			continue
		}
		d, _ := v.(map[string]any)
		e.mu.Lock()
		ch := e.pending[cookie]
		delete(e.pending, cookie)
		e.mu.Unlock()
		if ch != nil {
			ch <- d
		}
	}
}

func (e *RTPEngine) call(ctx context.Context, cmd map[string]any) (map[string]any, error) {
	cookie := strconv.FormatUint(e.cookie.Add(1), 36)
	ch := make(chan map[string]any, 1)
	e.mu.Lock()
	e.pending[cookie] = ch
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.pending, cookie)
		e.mu.Unlock()
	}()
	msg := append([]byte(cookie+" "), bencode(cmd)...)
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := e.conn.Write(msg); err != nil {
			return nil, err
		}
		t := time.NewTimer(e.timeout / 2)
		select {
		case d := <-ch:
			t.Stop()
			if r, _ := d["result"].(string); r != "ok" {
				reason, _ := d["error-reason"].(string)
				return d, fmt.Errorf("rtpengine %v: %s %s", cmd["command"], r, reason)
			}
			return d, nil
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
	return nil, fmt.Errorf("rtpengine %s: no answer", e.addr)
}

func (e *RTPEngine) base(command, callID, fromTag string) map[string]any {
	m := map[string]any{"command": command, "call-id": callID, "from-tag": fromTag}
	if len(e.flags) > 0 {
		fl := make([]any, len(e.flags))
		for i, f := range e.flags {
			fl[i] = f
		}
		m["flags"] = fl
	}
	return m
}

// sdpCommand sends an offer or answer. The anchoring key is used as
// rtpengine's call-id, so the two legs of an on-net call anchored by one
// P-CSCF stay separate calls in rtpengine. rtpengine names the parties by
// tag: an offer is "from" its sender, an answer "to" its sender.
func (e *RTPEngine) sdpCommand(ctx context.Context, command string, d SDP) ([]byte, error) {
	sender, other := d.CallerTag, d.CalleeTag
	if !d.FromCaller {
		sender, other = other, sender
	}
	from, to := sender, other
	if command == "answer" {
		from, to = other, sender
	}
	m := e.base(command, d.Key, from)
	if to != "" {
		m["to-tag"] = to
	}
	m["sdp"] = string(d.Body)
	m["replace"] = []any{"origin", "session-connection"}
	m["ICE"] = "remove"
	r, err := e.call(ctx, m)
	if err != nil {
		return nil, err
	}
	e.calls.LoadOrStore(d.Key, time.Now())
	s, _ := r["sdp"].(string)
	return []byte(s), nil
}

// Offer implements Anchor.
func (e *RTPEngine) Offer(ctx context.Context, d SDP) ([]byte, error) {
	return e.sdpCommand(ctx, "offer", d)
}

// Answer implements Anchor.
func (e *RTPEngine) Answer(ctx context.Context, d SDP) ([]byte, error) {
	return e.sdpCommand(ctx, "answer", d)
}

// Delete implements Anchor. Deleting a session rtpengine no longer knows
// is harmless, so it is always attempted. rtpengine keeps its own media
// statistics; none are returned here.
func (e *RTPEngine) Delete(ctx context.Context, key string) (Stats, error) {
	e.calls.Delete(key)
	_, err := e.call(ctx, map[string]any{"command": "delete", "call-id": key})
	return Stats{}, err
}

// Ping checks that rtpengine answers.
func (e *RTPEngine) Ping(ctx context.Context) error {
	_, err := e.call(ctx, map[string]any{"command": "ping"})
	return err
}

// Sessions implements Anchor.
func (e *RTPEngine) Sessions() []SessionInfo {
	var out []SessionInfo
	e.calls.Range(func(k, v any) bool {
		key := k.(string)
		callID := key
		if parts := strings.Split(key, "|"); len(parts) == 3 {
			callID = parts[1]
		}
		out = append(out, SessionInfo{Key: key, CallID: callID, Created: v.(time.Time), Engine: "rtpengine"})
		return true
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// ---------------------------------------------------------------- bencode

func bencode(v any) []byte {
	var b bytes.Buffer
	benc(&b, v)
	return b.Bytes()
}

func benc(b *bytes.Buffer, v any) {
	switch x := v.(type) {
	case string:
		b.WriteString(strconv.Itoa(len(x)))
		b.WriteByte(':')
		b.WriteString(x)
	case []byte:
		b.WriteString(strconv.Itoa(len(x)))
		b.WriteByte(':')
		b.Write(x)
	case int:
		b.WriteString("i" + strconv.Itoa(x) + "e")
	case int64:
		b.WriteString("i" + strconv.FormatInt(x, 10) + "e")
	case []any:
		b.WriteByte('l')
		for _, e := range x {
			benc(b, e)
		}
		b.WriteByte('e')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('d')
		for _, k := range keys {
			benc(b, k)
			benc(b, x[k])
		}
		b.WriteByte('e')
	}
}

var errBencode = errors.New("bencode: malformed")

func bdecode(b []byte) (any, []byte, error) {
	if len(b) == 0 {
		return nil, nil, errBencode
	}
	switch c := b[0]; {
	case c == 'i':
		end := bytes.IndexByte(b, 'e')
		if end < 0 {
			return nil, nil, errBencode
		}
		n, err := strconv.ParseInt(string(b[1:end]), 10, 64)
		return n, b[end+1:], err
	case c == 'l':
		var out []any
		rest := b[1:]
		for len(rest) > 0 && rest[0] != 'e' {
			v, r, err := bdecode(rest)
			if err != nil {
				return nil, nil, err
			}
			out = append(out, v)
			rest = r
		}
		if len(rest) == 0 {
			return nil, nil, errBencode
		}
		return out, rest[1:], nil
	case c == 'd':
		out := map[string]any{}
		rest := b[1:]
		for len(rest) > 0 && rest[0] != 'e' {
			k, r, err := bdecode(rest)
			if err != nil {
				return nil, nil, err
			}
			v, r2, err := bdecode(r)
			if err != nil {
				return nil, nil, err
			}
			ks, _ := k.(string)
			out[ks] = v
			rest = r2
		}
		if len(rest) == 0 {
			return nil, nil, errBencode
		}
		return out, rest[1:], nil
	case c >= '0' && c <= '9':
		colon := bytes.IndexByte(b, ':')
		if colon < 0 {
			return nil, nil, errBencode
		}
		n, err := strconv.Atoi(string(b[:colon]))
		if err != nil || colon+1+n > len(b) {
			return nil, nil, errBencode
		}
		return string(b[colon+1 : colon+1+n]), b[colon+1+n:], nil
	}
	return nil, nil, errBencode
}
