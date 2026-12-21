//go:build !(cgo && linux)

package video

import "errors"

var errNoNative = errors.New("video transcoding needs cgo (OpenH264, libvpx, libde265 and x265)")

func probe(name string) error                        { return errNoNative }
func newH264Decoder() (Decoder, error)               { return nil, errNoNative }
func newVP8Decoder() (Decoder, error)                { return nil, errNoNative }
func newH264Encoder(w, h, kbps int) (Encoder, error) { return nil, errNoNative }
func newVP8Encoder(w, h, kbps int) (Encoder, error)  { return nil, errNoNative }
func newH265Decoder() (Decoder, error)               { return nil, errNoNative }
func newH265Encoder(w, h, kbps int) (Encoder, error) { return nil, errNoNative }
