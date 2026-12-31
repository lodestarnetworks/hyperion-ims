package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"
)

func testReplyLink() (*Cluster, *link) {
	l := &link{name: "other", out: make(chan *Frame, 8), urgent: make(chan *Frame, 8), quit: make(chan struct{})}
	c := &Cluster{log: slog.New(slog.DiscardHandler), links: map[string]*link{l.name: l}, rpcs: map[string]RPCHandler{}}
	l.c = c
	return c, l
}

func testReplyRequest(t *testing.T, ctx context.Context, c *Cluster, l *link, out any) (*Frame, <-chan error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- c.Call(ctx, l.name, "echo", "request", out) }()
	select {
	case req := <-l.out:
		if req.T != "rpc" || !req.ReplyParts || req.ID == 0 {
			t.Fatal("invalid RPC request")
		}
		return req, done
	case <-time.After(2 * time.Second):
		t.Fatal("request not queued")
		return nil, nil
	}
}

func checkReplyDone(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("reply did not complete")
		return nil
	}
}

func checkReplyDrained(t *testing.T, c *Cluster, l *link) {
	t.Helper()
	c.pmu.Lock()
	defer c.pmu.Unlock()
	if len(c.pending) != 0 || l.replyBytes != 0 {
		t.Fatalf("left %d calls and %d reply bytes", len(c.pending), l.replyBytes)
	}
}

// Stop the actual writer on the first header. The ping queued then has
// to pass the later pieces, while a flush must stay behind the whole reply.
func TestRPCPartsHeartbeatAndFlush(t *testing.T) {
	t.Run("JSON", func(t *testing.T) { checkPartsFlush(t, false) })
	t.Run("binary", func(t *testing.T) { checkPartsFlush(t, true) })
}

func checkPartsFlush(t *testing.T, binary bool) {
	c, l := testReplyLink()
	var got string
	req, done := testReplyRequest(t, t.Context(), c, l, &got)
	// Simulate both a previous caller and a current caller.
	req.ReplyBinary = binary
	// The leading JSON quote puts the first boundary inside this rune.
	want := strings.Repeat("a", replyPiece-2) + "£" + strings.Repeat("b", replyPiece+15)
	c.HandleRPC("echo", func(context.Context, string, json.RawMessage) (any, error) { return want, nil })
	c.onRPC(l, req)
	if len(l.out) != 1 {
		t.Fatal("one reply must occupy one ordinary queue entry")
	}
	flushed := make(chan struct{})
	l.send(&Frame{written: flushed})
	here, there := net.Pipe()
	l.nc = here
	exited := make(chan struct{})
	go func() { defer close(exited); l.writer() }()
	defer func() {
		l.close("test done")
		there.Close()
		select {
		case <-exited:
		case <-time.After(time.Second):
			t.Error("writer did not stop")
		}
	}()
	there.SetReadDeadline(time.Now().Add(5 * time.Second))
	var hdr [4]byte
	if _, err := io.ReadFull(there, hdr[:]); err != nil {
		t.Fatal(err)
	}
	l.send(&Frame{T: "ping", Sent: 42})
	wire := io.MultiReader(bytes.NewReader(hdr[:]), there)
	for i, kind := range []string{"rpcr1", "ping", "rpcr1", "rpcr1"} {
		if i < 3 {
			select {
			case <-flushed:
				t.Fatal("flush passed the reply")
			default:
			}
		}
		f, _, err := readMessage(wire, maxFrame, true)
		if err != nil {
			t.Fatal(err)
		}
		if f.T != kind {
			t.Fatalf("frame %d was %q, want %q", i, f.T, kind)
		}
		if f.T == "ping" {
			if f.Sent != 42 {
				t.Fatal("wrong heartbeat")
			}
			continue
		}
		if f.Part == nil || f.ID != req.ID || f.Part.binary != binary || (i == 0 && len(f.Part.Data) == 0) || (!binary && i == 3 && len(f.Part.Text) == 0) || (binary && len(f.Part.Data) == 0) {
			t.Fatal("lost reply metadata or a character boundary")
		}
		c.receiveReply(l, f)
	}
	select {
	case <-flushed:
	case <-time.After(time.Second):
		t.Fatal("writer did not flush")
	}
	if err := checkReplyDone(t, done); err != nil || got != want {
		t.Fatalf("wrong reply, %d bytes, %v", len(got), err)
	}
	checkReplyDrained(t, c, l)
	expected := ReplyStatus{Priority: 1, Decoded: 1}
	if binary {
		expected.Binary = 1
	}
	if stats := c.replies.snapshot(); stats != expected {
		t.Fatalf("transfer counts %+v", stats)
	}
}

// These interactions cover both rolling upgrade directions. An older
// caller omits reply_parts. An older server replies in a single frame.
func TestRPCPartsVersioning(t *testing.T) {
	c, l := testReplyLink()
	want := strings.Repeat("v", replyPiece+3)
	c.HandleRPC("echo", func(context.Context, string, json.RawMessage) (any, error) { return want, nil })
	var got string
	req, done := testReplyRequest(t, t.Context(), c, l, &got)
	b, err := json.Marshal(req)
	if err != nil || !bytes.Contains(b, []byte(`"reply_parts":true`)) {
		t.Fatal("capability missing")
	}
	c.onRPC(l, &Frame{T: "rpc", Method: req.Method, ID: req.ID, Body: req.Body})
	var w replyWriter
	legacy, _ := w.next(l)
	if legacy.T != "rpcr" || legacy.Part != nil || legacy.splitReply {
		t.Fatal("segmented reply sent without opt-in")
	}
	c.receiveReply(l, legacy)
	if err := checkReplyDone(t, done); err != nil || got != want {
		t.Fatalf("legacy reply, %d bytes, %v", len(got), err)
	}
	checkReplyDrained(t, c, l)
	for _, n := range []int{replyPiece - 2, replyPiece - 1} {
		want = strings.Repeat("z", n)
		c.onRPC(l, &Frame{T: "rpc", Method: "echo", ID: 7, ReplyParts: true})
		f, _ := w.next(l)
		if (f.T == "rpcr1") != (n+2 > replyPiece) {
			t.Fatalf("wrong framing for %d bytes", n+2)
		}
	}
}

func TestRPCPartsLifecycle(t *testing.T) {
	for _, tc := range []string{"success", "gap", "duplicate", "wrong total", "too big", "too short", "mixed", "two payloads", "invalid JSON", "invalid ignored", "valid ignored", "cancel", "lost"} {
		t.Run(tc, func(t *testing.T) {
			c, l := testReplyLink()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var got string
			var out any = &got
			if strings.HasSuffix(tc, "ignored") {
				out = nil
			}
			req, done := testReplyRequest(t, ctx, c, l, out)
			first := &Frame{T: "rpcr1", ID: req.ID, Part: &replyPart{Text: "\"" + strings.Repeat("a", replyPiece-1), Total: replyPiece + 1}}
			last := &Frame{T: "rpcr1", ID: req.ID, Part: &replyPart{Text: "\"", Offset: replyPiece, Total: replyPiece + 1}}
			_, different := testReplyLink()
			c.receiveReply(different, first)
			if l.replyBytes != 0 || different.replyBytes != 0 {
				t.Fatal("reserved on another link")
			}
			c.receiveReply(l, first)
			if l.replyBytes != replyPiece {
				t.Fatal("wrong byte count")
			}
			c.receiveReply(different, last)
			select {
			case <-done:
				t.Fatal("unrelated link completed reply")
			default:
			}
			switch tc {
			case "gap":
				last.Part.Offset++
			case "duplicate":
				last = first
			case "wrong total":
				last.Part.Total++
				last.Part.Text = "a\""
			case "too big":
				last.Part.Total = maxReplyBody + 1
			case "too short":
				last.Part.Text = ""
			case "mixed":
				last = &Frame{T: "rpcr", ID: req.ID, Body: json.RawMessage(`"plain"`)}
			case "two payloads":
				last.Part.Data = []byte{1}
			case "invalid JSON", "invalid ignored":
				last.Part.Text = "!"
			case "cancel":
				cancel()
			case "lost":
				close(l.quit)
			}
			if tc != "cancel" && tc != "lost" {
				c.receiveReply(l, last)
			}
			err := checkReplyDone(t, done)
			stats := ReplyStatus{Discarded: 1}
			if tc == "lost" {
				stats.Lost = 1
			}
			if tc == "success" || tc == "valid ignored" {
				stats = ReplyStatus{Decoded: 1}
			}
			if got := c.replies.snapshot(); got != stats {
				t.Fatalf("counts %+v, want %+v", got, stats)
			}
			switch tc {
			case "valid ignored":
				if err != nil {
					t.Fatal(err)
				}
			case "success":
				if err != nil || got != strings.Repeat("a", replyPiece-1) {
					t.Fatal("wrong completed reply")
				}
			case "cancel":
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("cancel: %v", err)
				}
			case "lost":
				if !errors.Is(err, ErrUnreachable) {
					t.Fatalf("link loss: %v", err)
				}
			default:
				if err == nil || got != "" {
					t.Fatal("partial reply accepted")
				}
			}
			c.receiveReply(l, first)
			c.receiveReply(l, last)
			checkReplyDrained(t, c, l)
		})
	}
}

func TestRPCPartsInterleaved(t *testing.T) {
	c, l := testReplyLink()
	var a, b string
	req1, done1 := testReplyRequest(t, t.Context(), c, l, &a)
	req2, done2 := testReplyRequest(t, t.Context(), c, l, &b)
	for _, req := range []*Frame{req1, req2} {
		c.receiveReply(l, &Frame{T: "rpcr1", ID: req.ID, Part: &replyPart{Text: "\"" + strings.Repeat("v", replyPiece-1), Total: replyPiece + 2}})
	}
	if l.replyBytes != 2*replyPiece {
		t.Fatal("wrong reservation for two calls")
	}
	for i, req := range []*Frame{req2, req1} {
		c.receiveReply(l, &Frame{T: "rpcr1", ID: req.ID, Part: &replyPart{Offset: replyPiece, Text: []string{"b\"", "a\""}[i], Total: replyPiece + 2}})
	}
	if checkReplyDone(t, done1) != nil || checkReplyDone(t, done2) != nil || !strings.HasSuffix(a, "a") || !strings.HasSuffix(b, "b") {
		t.Fatal("replies crossed")
	}
	checkReplyDrained(t, c, l)
}

func TestRPCPartsBudget(t *testing.T) {
	c, l := testReplyLink()
	// Model space already in use by other pending calls on this link.
	l.replyBytes = maxReplyBody - replyPiece + 1
	var out string
	req, done := testReplyRequest(t, t.Context(), c, l, &out)
	c.receiveReply(l, &Frame{T: "rpcr1", ID: req.ID, Part: &replyPart{Total: maxReplyBody, Text: strings.Repeat("a", replyPiece)}})
	if checkReplyDone(t, done) == nil || l.replyBytes != maxReplyBody-replyPiece+1 {
		t.Fatal("exceeded or lost the link budget")
	}
}

func TestRPCPartsUnavailable(t *testing.T) {
	c, l := testReplyLink()
	close(l.quit)
	for _, name := range []string{"missing", l.name} {
		if err := c.Call(t.Context(), name, "echo", nil, nil); !errors.Is(err, ErrUnreachable) {
			t.Fatalf("node %s: %v", name, err)
		}
	}
	if got := c.replies.snapshot(); got != (ReplyStatus{Unavailable: 2}) {
		t.Fatalf("counts %+v", got)
	}
	checkReplyDrained(t, c, l)
}
