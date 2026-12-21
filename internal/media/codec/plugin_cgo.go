//go:build cgo && linux

package codec

/*
#cgo LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdlib.h>
#include "hyperion_codec.h"

typedef const struct hyperion_codec_v1 *(*hxp_entry_fn)(void);

static void *hxp_open(const char *path) { return dlopen(path, RTLD_NOW | RTLD_LOCAL); }
static void *hxp_sym(void *h, const char *name) { dlerror(); return dlsym(h, name); }
static const char *hxp_err(void) { const char *e = dlerror(); return e ? e : "unknown error"; }
static void hxp_close(void *h) { dlclose(h); }
static const struct hyperion_codec_v1 *hxp_entry(void *f) { return ((hxp_entry_fn)f)(); }
static int hxp_complete(const struct hyperion_codec_v1 *c) {
	return c->name && c->encoder_new && c->decoder_new && c->encode && c->decode && c->encoder_free && c->decoder_free;
}
static void *hxp_encoder_new(const struct hyperion_codec_v1 *c, uint32_t rate) { return c->encoder_new(rate); }
static void *hxp_decoder_new(const struct hyperion_codec_v1 *c, uint32_t rate) { return c->decoder_new(rate); }
static int32_t hxp_encode(const struct hyperion_codec_v1 *c, void *st, const int16_t *pcm,
                          const struct hyperion_encode_params *p, uint8_t *out, uint32_t cap, uint32_t *flags) {
	return c->encode(st, pcm, p, out, cap, flags);
}
static int32_t hxp_decode(const struct hyperion_codec_v1 *c, void *st, const uint8_t *frame, uint32_t bits,
                          uint32_t flags, int16_t *pcm) {
	return c->decode(st, frame, bits, flags, pcm);
}
static void hxp_encoder_free(const struct hyperion_codec_v1 *c, void *st) { c->encoder_free(st); }
static void hxp_decoder_free(const struct hyperion_codec_v1 *c, void *st) { c->decoder_free(st); }
*/
import "C"

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"unsafe"
)

// cPlugin is a plug-in library's description (never unloaded: codecs
// made from it may be in use).
type cPlugin struct {
	c *C.struct_hyperion_codec_v1
}

func loadPluginFile(path string) (*Plugin, error) {
	cs := C.CString(path)
	h := C.hxp_open(cs)
	C.free(unsafe.Pointer(cs))
	if h == nil {
		return nil, errors.New(C.GoString(C.hxp_err()))
	}
	sym := C.CString("hyperion_codec_v1")
	f := C.hxp_sym(h, sym)
	C.free(unsafe.Pointer(sym))
	if f == nil {
		C.hxp_close(h)
		return nil, errors.New("it has no hyperion_codec_v1 (see hyperion_codec.h)")
	}
	c := C.hxp_entry(f)
	switch {
	case c == nil:
		C.hxp_close(h)
		return nil, errors.New("hyperion_codec_v1 returned nothing")
	case c.abi != C.HYPERION_CODEC_ABI:
		C.hxp_close(h)
		return nil, fmt.Errorf("it implements interface version %d; Hyperion speaks %d", uint32(c.abi), C.HYPERION_CODEC_ABI)
	case C.hxp_complete(c) == 0:
		C.hxp_close(h)
		return nil, errors.New("its description lacks a name or a function")
	}
	p := &Plugin{Name: strings.ToUpper(C.GoString(c.name)), Path: path, impl: &cPlugin{c: c}}
	if c.version != nil {
		p.Version = C.GoString(c.version)
	}
	return p, nil
}

func (p *cPlugin) newEncoder(rate int) (frameEncoder, error) {
	st := C.hxp_encoder_new(p.c, C.uint32_t(rate))
	if st == nil {
		return nil, fmt.Errorf("the plug-in has no encoder for %d Hz", rate)
	}
	return &cEncoder{c: p.c, st: st}, nil
}

func (p *cPlugin) newDecoder(rate int) (frameDecoder, error) {
	st := C.hxp_decoder_new(p.c, C.uint32_t(rate))
	if st == nil {
		return nil, fmt.Errorf("the plug-in has no decoder for %d Hz", rate)
	}
	return &cDecoder{c: p.c, st: st}, nil
}

type cEncoder struct {
	mu sync.Mutex
	c  *C.struct_hyperion_codec_v1
	st unsafe.Pointer
}

func (e *cEncoder) encode(pcm []int16, p encodeParams, out []byte) (int, bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.st == nil || len(pcm) == 0 || len(out) < 320 {
		return 0, false, errors.New("evs plug-in: encoder closed")
	}
	var cp C.struct_hyperion_encode_params
	cp.bitrate = C.uint32_t(p.bitrate)
	cp.bandwidth = C.uint32_t(p.bandwidth)
	cp.ca_offset = C.uint32_t(p.caOffset)
	if p.io {
		cp.io = 1
	}
	if p.caHigh {
		cp.ca_high = 1
	}
	if p.dtx {
		cp.dtx = 1
	}
	var flags C.uint32_t
	n := C.hxp_encode(e.c, e.st, (*C.int16_t)(unsafe.Pointer(&pcm[0])), &cp,
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.uint32_t(len(out)), &flags)
	if n < 0 || int(n) > len(out)*8 {
		return 0, false, fmt.Errorf("evs plug-in: encoding failed (%d)", int32(n))
	}
	return int(n), uint32(flags)&frameIO != 0, nil
}

func (e *cEncoder) close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.st != nil {
		C.hxp_encoder_free(e.c, e.st)
		e.st = nil
	}
}

type cDecoder struct {
	mu sync.Mutex
	c  *C.struct_hyperion_codec_v1
	st unsafe.Pointer
}

func (d *cDecoder) decode(frame []byte, bits int, flags uint32, pcm []int16) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.st == nil || len(pcm) == 0 {
		return errors.New("evs plug-in: decoder closed")
	}
	var fp *C.uint8_t
	if len(frame) > 0 {
		fp = (*C.uint8_t)(unsafe.Pointer(&frame[0]))
	}
	if C.hxp_decode(d.c, d.st, fp, C.uint32_t(bits), C.uint32_t(flags), (*C.int16_t)(unsafe.Pointer(&pcm[0]))) != 0 {
		return errors.New("evs plug-in: decoding failed")
	}
	return nil
}

func (d *cDecoder) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.st != nil {
		C.hxp_decoder_free(d.c, d.st)
		d.st = nil
	}
}
