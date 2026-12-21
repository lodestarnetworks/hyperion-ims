// Package video translates video between codecs for the media relay:
// H.264 (Constrained Baseline, through OpenH264), VP8 (through libvpx) and
// H.265 (Main profile: libde265 decodes, x265 encodes), each loaded when
// first needed like the audio codec libraries. A Transcoder takes one
// direction's RTP (RFC 6184, RFC 7741 or RFC 7798 payloads),
// decodes whole frames, re-encodes them at the same size and sends RTP of
// the other codec, asking the sender for keyframes (RTCP PLI) when it
// needs them and making one when the receiver asks.
package video

import (
	"errors"
	"strings"
)

// Codec names, as in SDP.
const (
	H264 = "H264"
	VP8  = "VP8"
	H265 = "H265"
)

// names are the codecs translated, in the order the relay offers them.
var names = []string{H264, VP8, H265}

// ErrUnsupported is returned for a codec this package does not translate.
var ErrUnsupported = errors.New("video: codec not supported")

var (
	errClosed = errors.New("video: codec closed")
	errSize   = errors.New("video: picture size changed")
)

// Picture is a decoded I420 picture with tightly packed planes.
type Picture struct {
	W, H    int
	Y, U, V []byte
}

// Decoder turns frames (H.264 and H.265 access units in Annex B form, or
// VP8 frames) into pictures; nil without error while it waits for more.
type Decoder interface {
	Decode(frame []byte) (*Picture, error)
	Close()
}

// Encoder turns pictures into frames; ts is the 90 kHz RTP time.
type Encoder interface {
	Encode(p *Picture, ts uint32, key bool) (frame []byte, isKey bool, err error)
	Close()
}

// Name normalises an SDP encoding name ("h264", "VP8").
func Name(s string) string { return strings.ToUpper(strings.TrimSpace(s)) }

// Supported reports whether the codec is one this package translates and
// its library loads here (with the reason when not).
func Supported(name string) (bool, string) {
	switch Name(name) {
	case H264, VP8, H265:
	default:
		return false, "not a codec Hyperion translates"
	}
	if err := probe(Name(name)); err != nil {
		return false, err.Error()
	}
	return true, ""
}

// Available lists the codecs that can be translated here.
func Available() []string {
	var out []string
	for _, n := range names {
		if ok, _ := Supported(n); ok {
			out = append(out, n)
		}
	}
	return out
}

// NewDecoder makes a decoder.
func NewDecoder(name string) (Decoder, error) {
	switch Name(name) {
	case H264:
		return newH264Decoder()
	case VP8:
		return newVP8Decoder()
	case H265:
		return newH265Decoder()
	}
	return nil, ErrUnsupported
}

// NewEncoder makes an encoder for pictures of w x h at about kbps.
func NewEncoder(name string, w, h, kbps int) (Encoder, error) {
	switch Name(name) {
	case H264:
		return newH264Encoder(w, h, kbps)
	case VP8:
		return newVP8Encoder(w, h, kbps)
	case H265:
		return newH265Encoder(w, h, kbps)
	}
	return nil, ErrUnsupported
}

// DefaultFmtp is what the relay writes when it offers a codec.
func DefaultFmtp(name string) string {
	switch Name(name) {
	case H264:
		return "profile-level-id=42e01f;packetization-mode=1;level-asymmetry-allowed=1"
	case H265:
		return "profile-id=1;level-id=93" // Main profile, level 3.1 (GSMA IR.94)
	}
	return ""
}
