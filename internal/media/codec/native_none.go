//go:build !(cgo && linux)

package codec

import "errors"

// Without cgo (or off Linux) only the codecs written in Go are available.

var errNoNative = errors.New("this build cannot load codec libraries (built without cgo)")

func openAMR(wb, encoder bool) (amrNative, error) { return nil, errNoNative }
func newG729() (Codec, error)                     { return nil, errNoNative }
func newOpus() (Codec, error)                     { return nil, errNoNative }
func probe(name string) (string, error)           { return "", errNoNative }
