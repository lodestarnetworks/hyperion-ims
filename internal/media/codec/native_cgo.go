//go:build cgo && linux

package codec

/*
#cgo LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>

static void *hx_open(const char *name) { return dlopen(name, RTLD_NOW | RTLD_LOCAL); }
static void *hx_sym(void *h, const char *name) { return dlsym(h, name); }
static const char *hx_err(void) { const char *e = dlerror(); return e ? e : "unknown error"; }

// opencore-amrnb, opencore-amrwb and vo-amrwbenc (storage-format frames).
static void *hx_init0(void *f) { return ((void *(*)(void))f)(); }
static void *hx_init1(void *f, int a) { return ((void *(*)(int))f)(a); }
static void hx_exit(void *f, void *st) { ((void (*)(void *))f)(st); }
static void hx_amr_decode(void *f, void *st, const unsigned char *in, short *out, int bfi) {
	((void (*)(void *, const unsigned char *, short *, int))f)(st, in, out, bfi);
}
static int hx_amr_encode(void *f, void *st, int mode, const short *speech, unsigned char *out, int flag) {
	return ((int (*)(void *, int, const short *, unsigned char *, int))f)(st, mode, speech, out, flag);
}

// bcg729 1.1
static void *hx_g729_enc_init(void *f, uint8_t vad) { return ((void *(*)(uint8_t))f)(vad); }
static void hx_g729_encode(void *f, void *st, const int16_t *in, uint8_t *out, uint8_t *len) {
	((void (*)(void *, const int16_t *, uint8_t *, uint8_t *))f)(st, in, out, len);
}
static void hx_g729_decode(void *f, void *st, const uint8_t *in, uint8_t len, uint8_t erasure, uint8_t sid, uint8_t rfc3389, int16_t *out) {
	((void (*)(void *, const uint8_t *, uint8_t, uint8_t, uint8_t, uint8_t, int16_t *))f)(st, in, len, erasure, sid, rfc3389, out);
}

// libopus
static void *hx_opus_dec_create(void *f, int32_t fs, int ch, int *err) { return ((void *(*)(int32_t, int, int *))f)(fs, ch, err); }
static int hx_opus_decode(void *f, void *st, const unsigned char *data, int32_t len, int16_t *pcm, int frame, int fec) {
	return ((int (*)(void *, const unsigned char *, int32_t, int16_t *, int, int))f)(st, data, len, pcm, frame, fec);
}
static void *hx_opus_enc_create(void *f, int32_t fs, int ch, int app, int *err) { return ((void *(*)(int32_t, int, int, int *))f)(fs, ch, app, err); }
static int32_t hx_opus_encode(void *f, void *st, const int16_t *pcm, int frame, unsigned char *data, int32_t max) {
	return ((int32_t (*)(void *, const int16_t *, int, unsigned char *, int32_t))f)(st, pcm, frame, data, max);
}
*/
import "C"

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"unsafe"
)

// lib is a loaded shared library and its resolved symbols.
type lib struct {
	name string
	h    unsafe.Pointer
	syms map[string]unsafe.Pointer
}

var (
	libsMu sync.Mutex
	libs   = map[string]*lib{}
)

// loadLib opens a library by soname, looking in the configured directories
// first, and resolves the given symbols.
func loadLib(soname string, symbols ...string) (*lib, error) {
	libsMu.Lock()
	defer libsMu.Unlock()
	if l, ok := libs[soname]; ok {
		if l == nil {
			return nil, fmt.Errorf("%s is not installed", soname)
		}
		return l, nil
	}
	var h unsafe.Pointer
	var lastErr string
	for _, cand := range append(dirCandidates(soname), soname) {
		cs := C.CString(cand)
		h = C.hx_open(cs)
		C.free(unsafe.Pointer(cs))
		if h != nil {
			break
		}
		lastErr = C.GoString(C.hx_err())
	}
	if h == nil {
		libs[soname] = nil
		return nil, fmt.Errorf("%s is not installed (%s)", soname, lastErr)
	}
	l := &lib{name: soname, h: h, syms: map[string]unsafe.Pointer{}}
	for _, s := range symbols {
		cs := C.CString(s)
		p := C.hx_sym(h, cs)
		C.free(unsafe.Pointer(cs))
		if p == nil {
			libs[soname] = nil
			return nil, fmt.Errorf("%s has no %s", soname, s)
		}
		l.syms[s] = p
	}
	libs[soname] = l
	return l, nil
}

func dirCandidates(soname string) []string {
	var out []string
	for _, d := range searchDirs() {
		out = append(out, filepath.Join(d, soname))
	}
	return out
}

const (
	libAMRNB  = "libopencore-amrnb.so.0"
	libAMRWB  = "libopencore-amrwb.so.0"
	libAMRWBE = "libvo-amrwbenc.so.0"
	libG729   = "libbcg729.so.0"
	libOpus   = "libopus.so.0"
)

func amrLib(wb, encoder bool) (*lib, error) {
	switch {
	case !wb:
		return loadLib(libAMRNB, "Decoder_Interface_init", "Decoder_Interface_Decode", "Decoder_Interface_exit",
			"Encoder_Interface_init", "Encoder_Interface_Encode", "Encoder_Interface_exit")
	case encoder:
		return loadLib(libAMRWBE, "E_IF_init", "E_IF_encode", "E_IF_exit")
	default:
		return loadLib(libAMRWB, "D_IF_init", "D_IF_decode", "D_IF_exit")
	}
}

// amrInst is one decoder or encoder of a codec library.
type amrInst struct {
	l           *lib
	st          unsafe.Pointer
	wb, encoder bool
	fn, exit    unsafe.Pointer
	mu          sync.Mutex
}

func openAMR(wb, encoder bool) (amrNative, error) {
	l, err := amrLib(wb, encoder)
	if err != nil {
		return nil, err
	}
	a := &amrInst{l: l, wb: wb, encoder: encoder}
	switch {
	case !wb && !encoder:
		a.st, a.fn, a.exit = C.hx_init0(l.syms["Decoder_Interface_init"]), l.syms["Decoder_Interface_Decode"], l.syms["Decoder_Interface_exit"]
	case !wb && encoder:
		a.st, a.fn, a.exit = C.hx_init1(l.syms["Encoder_Interface_init"], 0), l.syms["Encoder_Interface_Encode"], l.syms["Encoder_Interface_exit"]
	case wb && !encoder:
		a.st, a.fn, a.exit = C.hx_init0(l.syms["D_IF_init"]), l.syms["D_IF_decode"], l.syms["D_IF_exit"]
	default:
		a.st, a.fn, a.exit = C.hx_init0(l.syms["E_IF_init"]), l.syms["E_IF_encode"], l.syms["E_IF_exit"]
	}
	if a.st == nil {
		return nil, fmt.Errorf("%s: could not create a codec instance", l.name)
	}
	return a, nil
}

func (a *amrInst) decode(frame []byte, out []int16) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.st == nil || len(frame) == 0 || len(out) < amrFrameSamples(a.wb) {
		return
	}
	// The library reads as many bytes as the frame type in the header
	// says and writes a whole frame of PCM: a crash in C cannot be
	// recovered, so nothing else reaches it.
	if bits, ok := frameBits(a.wb, int(frame[0]>>3)&0x0F); !ok || len(frame) < 1+(bits+7)/8 {
		return
	}
	C.hx_amr_decode(a.fn, a.st, (*C.uchar)(unsafe.Pointer(&frame[0])), (*C.short)(unsafe.Pointer(&out[0])), 0)
}

func (a *amrInst) encode(mode int, pcm []int16) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.st == nil {
		return nil, errors.New("amr: encoder closed")
	}
	// The mode indexes the library's tables (opencore-amrnb crashes on 9).
	if n := amrSpeechModes(a.wb); mode < 0 || mode >= n {
		return nil, fmt.Errorf("%s: mode %d is not one of the codec's (0 to %d)", a.l.name, mode, n-1)
	}
	if len(pcm) < amrFrameSamples(a.wb) {
		return nil, fmt.Errorf("%s: %d samples is less than a frame", a.l.name, len(pcm))
	}
	out := make([]byte, 128)
	n := C.hx_amr_encode(a.fn, a.st, C.int(mode), (*C.short)(unsafe.Pointer(&pcm[0])), (*C.uchar)(unsafe.Pointer(&out[0])), 0)
	if n <= 0 || int(n) > len(out) {
		return nil, fmt.Errorf("%s: encoder returned %d", a.l.name, int(n))
	}
	return out[:n], nil
}

func (a *amrInst) close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.st != nil {
		C.hx_exit(a.exit, a.st)
		a.st = nil
	}
}

// ---------------------------------------------------------------- G.729

// g729 is G.729 Annex A through bcg729: 10 ms frames of 10 bytes.
type g729 struct {
	l        *lib
	enc, dec unsafe.Pointer
	mu       sync.Mutex
}

func newG729() (Codec, error) {
	l, err := loadLib(libG729, "initBcg729EncoderChannel", "bcg729Encoder", "closeBcg729EncoderChannel",
		"initBcg729DecoderChannel", "bcg729Decoder", "closeBcg729DecoderChannel")
	if err != nil {
		return nil, err
	}
	g := &g729{l: l, enc: C.hx_g729_enc_init(l.syms["initBcg729EncoderChannel"], 0), dec: C.hx_init0(l.syms["initBcg729DecoderChannel"])}
	if g.enc == nil || g.dec == nil {
		g.Close()
		return nil, errors.New("g729: could not create a codec instance")
	}
	return g, nil
}

func (g *g729) SampleRate() int   { return 8000 }
func (g *g729) FrameSamples() int { return 80 }

// Decode takes a payload of 10-byte frames and at most one 2-byte Annex B
// comfort noise frame at its end (RFC 3551 section 4.5.6); the library
// reads two bytes for the latter, so other lengths are refused.
func (g *g729) Decode(p []byte, out []int16) ([]int16, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.dec == nil {
		return out, errors.New("g729: closed")
	}
	if r := len(p) % 10; r != 0 && r != 2 {
		return out, fmt.Errorf("g729: a payload of %d bytes", len(p))
	}
	if len(p)/10 > 2*maxFrames { // 10 ms frames
		return out, errTooManyFrames
	}
	for len(p) > 0 {
		n, sid := 10, 0
		if len(p) < 10 {
			n, sid = len(p), 1 // Annex B comfort noise frame (2 bytes)
		}
		start := len(out)
		out = append(out, make([]int16, 80)...)
		C.hx_g729_decode(g.l.syms["bcg729Decoder"], g.dec, (*C.uint8_t)(unsafe.Pointer(&p[0])), C.uint8_t(n), 0, C.uint8_t(sid), 0,
			(*C.int16_t)(unsafe.Pointer(&out[start])))
		p = p[n:]
	}
	return out, nil
}

func (g *g729) Encode(pcm []int16) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.enc == nil {
		return nil, errors.New("g729: closed")
	}
	out := make([]byte, 0, len(pcm)/8)
	var frame [10]byte
	for i := 0; i+80 <= len(pcm); i += 80 {
		var n C.uint8_t
		C.hx_g729_encode(g.l.syms["bcg729Encoder"], g.enc, (*C.int16_t)(unsafe.Pointer(&pcm[i])), (*C.uint8_t)(unsafe.Pointer(&frame[0])), &n)
		if n > 10 {
			return nil, fmt.Errorf("g729: encoder returned %d bytes", n)
		}
		out = append(out, frame[:n]...)
	}
	return out, nil
}

func (g *g729) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.enc != nil {
		C.hx_exit(g.l.syms["closeBcg729EncoderChannel"], g.enc)
		g.enc = nil
	}
	if g.dec != nil {
		C.hx_exit(g.l.syms["closeBcg729DecoderChannel"], g.dec)
		g.dec = nil
	}
}

// ---------------------------------------------------------------- Opus

// opus decodes and encodes at 16 kHz mono (wideband speech); the RTP clock
// is 48 kHz whatever the coded bandwidth.
type opus struct {
	l        *lib
	enc, dec unsafe.Pointer
	mu       sync.Mutex
}

func newOpus() (Codec, error) {
	l, err := loadLib(libOpus, "opus_decoder_create", "opus_decode", "opus_decoder_destroy",
		"opus_encoder_create", "opus_encode", "opus_encoder_destroy")
	if err != nil {
		return nil, err
	}
	var e1, e2 C.int
	o := &opus{l: l}
	o.dec = C.hx_opus_dec_create(l.syms["opus_decoder_create"], 16000, 1, &e1)
	o.enc = C.hx_opus_enc_create(l.syms["opus_encoder_create"], 16000, 1, 2048 /* OPUS_APPLICATION_VOIP */, &e2)
	if o.dec == nil || o.enc == nil || e1 != 0 || e2 != 0 {
		o.Close()
		return nil, fmt.Errorf("opus: could not create a codec instance (%d, %d)", int(e1), int(e2))
	}
	return o, nil
}

func (o *opus) SampleRate() int   { return 16000 }
func (o *opus) FrameSamples() int { return 320 }

func (o *opus) Decode(p []byte, out []int16) ([]int16, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.dec == nil {
		return out, errors.New("opus: closed")
	}
	if len(p) == 0 {
		return out, nil
	}
	buf := make([]int16, 1920) // up to 120 ms at 16 kHz
	n := C.hx_opus_decode(o.l.syms["opus_decode"], o.dec, (*C.uchar)(unsafe.Pointer(&p[0])), C.int32_t(len(p)),
		(*C.int16_t)(unsafe.Pointer(&buf[0])), C.int(len(buf)), 0)
	if n < 0 {
		return out, fmt.Errorf("opus: decode error %d", int(n))
	}
	return append(out, buf[:n]...), nil
}

func (o *opus) Encode(pcm []int16) ([]byte, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.enc == nil {
		return nil, errors.New("opus: closed")
	}
	if len(pcm) == 0 {
		return nil, nil
	}
	data := make([]byte, 1500)
	n := C.hx_opus_encode(o.l.syms["opus_encode"], o.enc, (*C.int16_t)(unsafe.Pointer(&pcm[0])), C.int(len(pcm)),
		(*C.uchar)(unsafe.Pointer(&data[0])), C.int32_t(len(data)))
	if n < 0 {
		return nil, fmt.Errorf("opus: encode error %d", int(n))
	}
	return data[:n], nil
}

func (o *opus) Close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.dec != nil {
		C.hx_exit(o.l.syms["opus_decoder_destroy"], o.dec)
		o.dec = nil
	}
	if o.enc != nil {
		C.hx_exit(o.l.syms["opus_encoder_destroy"], o.enc)
		o.enc = nil
	}
}

// probe checks that a codec's libraries load and work: two frames of
// silence through the encoder and back through the decoder.
func probe(name string) (string, error) {
	var (
		c   Codec
		err error
		src string
	)
	switch name {
	case "AMR":
		c, err = newAMR(false, "", 0)
		src = libAMRNB
	case "AMR-WB":
		c, err = newAMR(true, "", 0)
		src = libAMRWB + " and " + libAMRWBE
	case "EVS":
		c, err = newEVS("")
		src = "AMR-WB IO mode, " + libAMRWB + " and " + libAMRWBE
	case "G729":
		c, err = newG729()
		src = libG729
	case "OPUS":
		c, err = newOpus()
		src = libOpus
	default:
		return "", ErrUnsupported
	}
	if err != nil {
		return "", err
	}
	defer c.Close()
	payload, err := c.Encode(make([]int16, c.FrameSamples()*2))
	if err != nil {
		return "", err
	}
	if _, err := c.Decode(payload, nil); err != nil {
		return "", err
	}
	return src, nil
}
