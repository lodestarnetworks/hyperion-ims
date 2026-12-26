//go:build !(cgo && linux)

package fax

import "errors"

// Without cgo (or off Linux) the binary cannot load spandsp.

var errNoNative = errors.New("fax needs spandsp, which this build cannot load (built without cgo)")

// Available reports whether fax can run here.
func Available() error { return errNoNative }

type engine struct {
	onDone func(int)
	onIFP  func([]byte, int)
}

type stats struct {
	BitRate, ECM, PagesTx, PagesRx, PagesInFile, XRes, YRes, Width, Length, ImageSize, Encoding, BadRows, LongestBadRun, ECMRetries, Status int
}

func newEngine(t38 bool, calling bool, o Options, onDone func(int), onIFP func([]byte, int)) (*engine, error) {
	return nil, errNoNative
}
func (e *engine) rx(pcm []int16)           {}
func (e *engine) tx(pcm []int16) int       { return 0 }
func (e *engine) ifp(p []byte, seq uint16) {}
func (e *engine) tick(samples int) bool    { return true }
func (e *engine) stats() stats             { return stats{} }
func (e *engine) remoteIdent() string      { return "" }
func (e *engine) close()                   {}
func completionText(code int) string       { return "" }

// rasterEach reads a bilevel TIFF's pages.
func rasterEach(path string, lim rasterLimits, fn func(Page) error) error { return errNoNative }
