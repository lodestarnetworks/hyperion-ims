package cluster

import (
	"encoding/binary"
	"errors"
	"io"
)

// A binary piece carries the same JSON body bytes as a v1 piece. The
// high bit, unused by lengths up to maxFrame, distinguishes it from a
// JSON frame. The low bits count the 16-byte metadata and payload.
// There is no separate channel, request or grant of authority.
const (
	binaryReplyFlag   uint32 = 1 << 31
	binaryReplyHeader        = 16 // request ID (8), offset (4), total (4), big endian
)

var errBinaryReply = errors.New("cluster: invalid binary reply piece")

func writeBinaryReply(w io.Writer, f *Frame) error {
	p := f.Part
	if f.T != "rpcr1" || f.ID == 0 || len(p.Data) == 0 || len(p.Data) > replyPiece || len(p.Text) != 0 ||
		p.Total <= replyPiece || p.Total > maxReplyBody || p.Offset < 0 || p.Offset >= p.Total ||
		p.Offset%replyPiece != 0 || len(p.Data) != min(replyPiece, p.Total-p.Offset) {
		return errBinaryReply
	}
	var header [4 + binaryReplyHeader]byte
	binary.BigEndian.PutUint32(header[:], binaryReplyFlag|uint32(binaryReplyHeader+len(p.Data)))
	binary.BigEndian.PutUint64(header[4:], f.ID)
	binary.BigEndian.PutUint32(header[12:], uint32(p.Offset))
	binary.BigEndian.PutUint32(header[16:], uint32(p.Total))
	if err := writeReplyBytes(w, header[:]); err != nil {
		return err
	}
	return writeReplyBytes(w, p.Data)
}

func writeReplyBytes(w io.Writer, b []byte) error {
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

func readBinaryReply(r io.Reader, n, limit uint32) (*Frame, int, error) {
	// Do not read or reserve the advertised total. Only a single bounded
	// piece is needed. receiveReply checks its metadata against the exact
	// outstanding call, connection, expected offset and assembly budget.
	if n > limit || n > binaryReplyHeader+replyPiece {
		return nil, 0, errFrameTooBig
	}
	if n <= binaryReplyHeader {
		return nil, 0, errBinaryReply
	}
	b, err := readBody(r, int(n))
	if err != nil {
		return nil, 0, err
	}
	p := &replyPart{
		binary: true, Offset: int(binary.BigEndian.Uint32(b[8:])),
		Total: int(binary.BigEndian.Uint32(b[12:])), Data: b[binaryReplyHeader:],
	}
	return &Frame{T: "rpcr1", ID: binary.BigEndian.Uint64(b), Part: p}, int(n), nil
}
