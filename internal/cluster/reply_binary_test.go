package cluster

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestRPCPartsBinary(t *testing.T) {
	c, l := testReplyLink()
	var got string
	req, done := testReplyRequest(t, t.Context(), c, l, &got)
	if !req.ReplyBinary || !req.ReplyParts {
		t.Fatal("missing binary or JSON capability")
	}
	// Split a multibyte character, include escaped JSON and a short tail.
	want := strings.Repeat("x", replyPiece-2) + "£" + strings.Repeat("z", replyPiece) + "\r\n\""
	c.HandleRPC("echo", func(_ context.Context, _ string, _ json.RawMessage) (any, error) { return want, nil })
	c.onRPC(l, req)
	var w replyWriter
	for i := 0; i < 3; i++ {
		f, urgent := w.next(l)
		if urgent || f.Part == nil || !f.Part.binary || len(f.Part.Text) != 0 {
			t.Fatal("missing binary piece")
		}
		var buf bytes.Buffer
		if err := writeFrame(&buf, f); err != nil {
			t.Fatal(err)
		}
		wire := buf.Bytes()
		if len(wire) != 20+len(f.Part.Data) || binary.BigEndian.Uint32(wire[:4]) != binaryReplyFlag|uint32(len(wire)-4) ||
			binary.BigEndian.Uint64(wire[4:12]) != req.ID || int(binary.BigEndian.Uint32(wire[12:16])) != i*replyPiece ||
			int(binary.BigEndian.Uint32(wire[16:20])) != f.Part.Total || !bytes.Equal(wire[20:], f.Part.Data) {
			t.Fatalf("piece %d changed in transit", i)
		}
		// A greeting and a join cannot opt in to binary frames.
		for _, limit := range []uint32{maxFrame, maxJoinFrame} {
			br := bytes.NewReader(wire)
			if _, _, err := readFrameLimit(br, limit); !errors.Is(err, errFrameTooBig) || br.Len() != len(wire)-4 {
				t.Fatal("binary accepted before greeting")
			}
		}
		rep, n, err := readMessage(&buf, maxFrame, true)
		if err != nil || n != len(wire)-4 || buf.Len() != 0 || rep.ID != req.ID || rep.Part == nil || !rep.Part.binary {
			t.Fatalf("piece %d, %d bytes, %v", i, n, err)
		}
		c.receiveReply(l, rep)
	}
	if err := checkReplyDone(t, done); err != nil || got != want {
		t.Fatalf("returned %d bytes: %v", len(got), err)
	}
	if v := c.replies.snapshot(); v != (ReplyStatus{Decoded: 1, Binary: 1}) {
		t.Fatal(v)
	}
	checkReplyDrained(t, c, l)
}

func TestRPCPartsBinaryLimits(t *testing.T) {
	for _, tc := range []struct {
		n, limit uint32
		want     error
	}{
		{0, maxFrame, errBinaryReply}, {16, maxFrame, errBinaryReply}, {replyPiece + 17, maxFrame, errFrameTooBig},
		{17, 16, errFrameTooBig}, {1<<31 - 1, maxFrame, errFrameTooBig}, {replyPiece + 16, maxFrame, io.ErrUnexpectedEOF},
	} {
		var b [5]byte
		binary.BigEndian.PutUint32(b[:], binaryReplyFlag|tc.n)
		r := bytes.NewReader(b[:])
		if _, _, err := readMessage(r, tc.limit, true); !errors.Is(err, tc.want) {
			t.Fatalf("length %d: %v", tc.n, err)
		}
		if tc.want != io.ErrUnexpectedEOF && r.Len() != 1 {
			t.Fatal("invalid length reached the payload")
		}
	}
	for _, v := range []replyPart{
		{Offset: 0, Total: maxReplyBody + 1, Data: []byte("x")},
		{Offset: replyPiece, Total: replyPiece + 2, Data: []byte("x")},
		{Offset: replyPiece + 1, Total: replyPiece + 2, Data: []byte("x")},
		{Offset: replyPiece, Total: replyPiece + 1, Data: []byte("x"), Text: "x"},
	} {
		v.binary = true
		if err := writeFrame(io.Discard, &Frame{T: "rpcr1", ID: 1, Part: &v}); !errors.Is(err, errBinaryReply) {
			t.Fatal("wrote invalid binary part")
		}
	}
}

func TestRPCPartsBinaryInterrupted(t *testing.T) {
	for _, tc := range []string{"binary to JSON", "JSON to binary", "lost", "total changed", "wrong connection", "offset changed", "invalid JSON"} {
		t.Run(tc, func(t *testing.T) {
			c, l := testReplyLink()
			var got string
			req, done := testReplyRequest(t, t.Context(), c, l, &got)
			first := &Frame{T: "rpcr1", ID: req.ID, Part: &replyPart{binary: tc != "JSON to binary", Data: []byte("\"" + strings.Repeat("x", replyPiece-1)), Total: replyPiece + 1}}
			last := &Frame{T: "rpcr1", ID: req.ID, Part: &replyPart{binary: tc != "binary to JSON", Offset: replyPiece, Data: []byte("\""), Total: replyPiece + 1}}
			c.receiveReply(l, first)
			switch tc {
			case "lost":
				close(l.quit)
			case "wrong connection":
				_, other := testReplyLink()
				c.receiveReply(other, last)
				if l.replyBytes != replyPiece || other.replyBytes != 0 {
					t.Fatal("wrong connection accepted")
				}
			case "total changed":
				last.Part.Total++
			case "offset changed":
				last.Part.Offset--
			case "invalid JSON":
				last.Part.Data[0] = '!'
			}
			if tc != "lost" {
				c.receiveReply(l, last)
			}
			err := checkReplyDone(t, done)
			if tc == "wrong connection" {
				if err != nil || len(got) != replyPiece-1 {
					t.Fatal("right connection could not complete")
				}
			} else if err == nil || got != "" || c.replies.snapshot().Discarded != 1 {
				t.Fatalf("interrupted reply: %v", err)
			}
			checkReplyDrained(t, c, l)
		})
	}
}
