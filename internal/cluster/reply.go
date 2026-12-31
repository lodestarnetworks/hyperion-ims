package cluster

import (
	"bytes"
	"encoding/json"
	"errors"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// A single console reply can take longer than the peer's heartbeat
// deadline just to encode or decode as one JSON frame. Version 1 sends
// fixed-size pieces of the same JSON body. Only the last may be shorter.
// Leave room for the legacy frame envelope within the existing limit.
const (
	replyPiece   = 128 << 10
	maxReplyBody = maxFrame - 64
)

type replyPart struct {
	binary bool // set by the peer reader or writer only, never from a JSON field
	Offset int  `json:"offset"`
	Total  int  `json:"total"`
	// A recording in an RPC body is already base64. Send JSON text
	// directly unless the boundary falls inside a multibyte character.
	Text string `json:"text,omitempty"`
	Data []byte `json:"data,omitempty"`
}

// replyWriter occupies one queue entry regardless of reply size. Only
// urgent heartbeats can interrupt it. In particular a Flush queued behind
// a reply still covers the entire reply.
type replyWriter struct {
	due    time.Time
	timer  *time.Timer
	reply  *Frame
	offset int
}

// Once in TCP, even a low priority piece is ahead of the next heartbeat.
// Space the starts of consecutive pieces so the receiver can keep up.
// The binary form avoids the receiver scanning a second layer of JSON.
// A slow write uses up the interval. Do not accumulate credit in a stall.
const (
	binaryPieceInterval = time.Millisecond
	jsonPieceInterval   = 3 * time.Millisecond
)

// between waits only for ordinary data. During the interval a new
// heartbeat must still pass, and the link can always be stopped.
func (w *replyWriter) between(l *link) *Frame {
	if d := time.Until(w.due); d > 0 {
		if w.timer == nil {
			w.timer = time.NewTimer(d)
		} else {
			w.timer.Reset(d)
		}
		select {
		case <-w.timer.C:
		case <-l.quit:
			w.timer.Stop()
			return nil
		case urgent := <-l.urgent:
			w.timer.Stop()
			return urgent
		}
	}
	return nil
}

func (w *replyWriter) next(l *link) (*Frame, bool) {
	if w.reply == nil {
		f, soon := l.next()
		if f == nil || !f.splitReply {
			return f, soon
		}
		w.reply = f
	} else {
		if urgent := w.between(l); urgent != nil {
			return urgent, true
		}
		select {
		case <-l.quit:
			return nil, false
		case urgent := <-l.urgent:
			return urgent, true
		default:
		}
	}
	f := w.reply
	end := min(w.offset+replyPiece, len(f.Body))
	part := &replyPart{Offset: w.offset, Total: len(f.Body), binary: f.ReplyBinary}
	interval := jsonPieceInterval
	if part.binary {
		interval = binaryPieceInterval
	}
	w.due = time.Now().Add(interval)
	b := f.Body[w.offset:end]
	if !part.binary && utf8.Valid(b) {
		part.Text = string(b)
	} else {
		part.Data = b
	}
	w.offset = end
	if end == len(f.Body) {
		*w = replyWriter{}
	}
	return &Frame{T: "rpcr1", ID: f.ID, Part: part}, false
}

// finishReply releases any assembly budget, including on cancellation
// or link loss. The caller holds c.pmu and has checked the call identity.
func (c *Cluster) finishReply(id uint64, p *pendingCall) {
	p.l.replyBytes -= p.received
	delete(c.pending, id)
}

// receiveReply accepts a reply only from the exact link used for its
// request. An expired or unrelated ID cannot reserve any space.
func (c *Cluster) receiveReply(l *link, f *Frame) {
	c.pmu.Lock()
	p := c.pending[f.ID]
	if p == nil || p.l != l {
		c.pmu.Unlock()
		return
	}
	switch {
	case f.T == "rpcr1":
		p.segmented = true
		if !p.accept(f) {
			f = &Frame{T: "rpcr", ID: f.ID, Err: "cluster: invalid reply fragment"}
		} else if p.received < p.total {
			c.pmu.Unlock()
			return
		}
	case p.received != 0 || f.Part != nil:
		f = &Frame{T: "rpcr", ID: f.ID, Err: "cluster: interrupted reply"}
	}
	c.finishReply(f.ID, p)
	c.pmu.Unlock()
	p.ch <- f
}

// Keep only the bytes actually received. Neither a reported length nor
// the number of simultaneous callers can multiply the per-link budget.
func (p *pendingCall) accept(f *Frame) bool {
	part := f.Part
	if part == nil || f.Err != "" || len(f.Body) != 0 ||
		part.Total <= replyPiece || part.Total > maxReplyBody ||
		part.Offset != p.received || (p.received > 0 && (part.Total != p.total || p.binary != part.binary)) ||
		(part.binary && len(part.Text) != 0) ||
		(len(part.Text) != 0 && len(part.Data) != 0) {
		return false
	}
	n := len(part.Data) + len(part.Text)
	if n != min(replyPiece, part.Total-p.received) || n > maxReplyBody-p.l.replyBytes {
		return false
	}
	b := part.Data
	if len(part.Text) != 0 {
		b = []byte(part.Text)
	}
	p.binary = part.binary
	p.total = part.Total
	p.received += n
	p.l.replyBytes += n
	p.pieces = append(p.pieces, b)
	return true
}

func (p *pendingCall) decode(out any) error {
	body := bytes.Join(p.pieces, nil)
	p.pieces = nil
	if out == nil {
		if !json.Valid(body) {
			return errors.New("cluster: invalid reply body")
		}
		return nil
	}
	return json.Unmarshal(body, out)
}

// ReplyStatus describes this process since startup. A lost connection
// can also discard a partial reply, so the counts may overlap.
type ReplyStatus struct {
	Decoded     int64 `json:"decoded"`
	Binary      int64 `json:"binary"` // subset of Decoded
	Discarded   int64 `json:"discarded"`
	Priority    int64 `json:"priority"`
	Unavailable int64 `json:"unavailable"`
	Lost        int64 `json:"lost"`
}

type replyCounters struct {
	decoded, binary, discarded, priority, unavailable, lost atomic.Int64
}

func (r *replyCounters) snapshot() ReplyStatus {
	return ReplyStatus{
		Binary: r.binary.Load(), Decoded: r.decoded.Load(), Discarded: r.discarded.Load(), Priority: r.priority.Load(),
		Unavailable: r.unavailable.Load(), Lost: r.lost.Load(),
	}
}
