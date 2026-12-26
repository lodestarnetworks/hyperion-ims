//go:build cgo && linux

package fax

/*
#cgo LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>

// Exported from Go (spandsp_export.go).
extern void hxFaxPhaseE(void *s, void *user, int code);
extern int hxT38Tx(void *s, void *user, uint8_t *buf, int len, int count);

static void *hx_open(const char *name) { return dlopen(name, RTLD_NOW | RTLD_LOCAL); }
static void *hx_sym(void *h, const char *name) { return dlsym(h, name); }
static const char *hx_err(void) { const char *e = dlerror(); return e ? e : "unknown error"; }

// spandsp 0.0.6
static void *hx_fax_init(void *f, int calling) { return ((void *(*)(void *, int))f)(NULL, calling); }
static void *hx_t38_init(void *f, int calling, uintptr_t user) {
	return ((void *(*)(void *, int, void *, void *))f)(NULL, calling, (void *)hxT38Tx, (void *)user);
}
static void *hx_p_p(void *f, void *a) { return ((void *(*)(void *))f)(a); }
static int hx_i_p(void *f, void *a) { return ((int (*)(void *))f)(a); }
static int hx_i_pi(void *f, void *a, int b) { return ((int (*)(void *, int))f)(a, b); }
static void hx_v_pi(void *f, void *a, int b) { ((void (*)(void *, int))f)(a, b); }
static int hx_i_ps(void *f, void *a, const char *s) { return ((int (*)(void *, const char *))f)(a, s); }
static void hx_v_psi(void *f, void *a, const char *s, int b) { ((void (*)(void *, const char *, int))f)(a, s, b); }
static void hx_v_psii(void *f, void *a, const char *s, int b, int c) { ((void (*)(void *, const char *, int, int))f)(a, s, b, c); }
static void hx_phase_e(void *f, void *t30, uintptr_t user) { ((void (*)(void *, void *, void *))f)(t30, (void *)hxFaxPhaseE, (void *)user); }
static int hx_audio(void *f, void *s, int16_t *amp, int len) { return ((int (*)(void *, int16_t *, int))f)(s, amp, len); }
static int hx_ifp(void *f, void *core, const uint8_t *buf, int len, uint16_t seq) {
	return ((int (*)(void *, const uint8_t *, int, uint16_t))f)(core, buf, len, seq);
}
static void hx_stats(void *f, void *t30, int *out) { ((void (*)(void *, void *))f)(t30, out); }
static const char *hx_s_i(void *f, int code) { return ((const char *(*)(int))f)(code); }
static const char *hx_s_p(void *f, void *a) { return ((const char *(*)(void *))f)(a); }

// libtiff 4
static void *hx_tiff_open(void *f, const char *path, const char *mode) { return ((void *(*)(const char *, const char *))f)(path, mode); }
static int hx_tiff_get_u32(void *f, void *tif, uint32_t tag, uint32_t *v) { return ((int (*)(void *, uint32_t, ...))f)(tif, tag, v); }
static int hx_tiff_get_u16(void *f, void *tif, uint32_t tag, uint16_t *v) { return ((int (*)(void *, uint32_t, ...))f)(tif, tag, v); }
static int hx_tiff_get_float(void *f, void *tif, uint32_t tag, float *v) { return ((int (*)(void *, uint32_t, ...))f)(tif, tag, v); }
static int hx_tiff_scanline(void *f, void *tif, void *buf, uint32_t row) { return ((int (*)(void *, void *, uint32_t, uint16_t))f)(tif, buf, row, 0); }
static long hx_tiff_l_p(void *f, void *tif) { return (long)((int64_t (*)(void *))f)(tif); }
static void hx_tiff_quiet(void *f) { ((void *(*)(void *))f)(NULL); }
*/
import "C"

import (
	"errors"
	"fmt"
	"sync"
	"unsafe"
)

const (
	libSpanDSP = "libspandsp.so.2"
	libTIFF    = "libtiff.so.6"
)

var spandspSyms = []string{
	"fax_init", "fax_free", "fax_rx", "fax_tx", "fax_set_transmit_on_idle", "fax_set_tep_mode", "fax_get_t30_state",
	"t38_terminal_init", "t38_terminal_free", "t38_terminal_send_timeout", "t38_terminal_set_config", "t38_terminal_set_tep_mode",
	"t38_terminal_get_t30_state", "t38_terminal_get_t38_core_state", "t38_terminal_set_fill_bit_removal",
	"t38_core_rx_ifp_packet", "t38_set_t38_version", "t38_set_max_datagram_size", "t38_set_fastest_image_data_rate",
	"t38_set_data_rate_management_method",
	"t30_set_rx_file", "t30_set_tx_file", "t30_set_phase_e_handler", "t30_set_ecm_capability", "t30_set_supported_compressions",
	"t30_set_supported_modems", "t30_set_tx_ident", "t30_get_rx_ident", "t30_set_rx_encoding", "t30_get_transfer_statistics",
	"t30_completion_code_to_str", "t30_set_tx_page_header_info",
}

var tiffSyms = []string{"TIFFOpen", "TIFFClose", "TIFFGetField", "TIFFReadScanline", "TIFFScanlineSize", "TIFFReadDirectory",
	"TIFFSetWarningHandler", "TIFFSetErrorHandler"}

type dl struct {
	syms map[string]unsafe.Pointer
	err  error
}

var (
	dlMu   sync.Mutex
	loaded = map[string]*dl{}
)

func load(soname string, symbols []string) (*dl, error) {
	dlMu.Lock()
	defer dlMu.Unlock()
	if l, ok := loaded[soname]; ok {
		return l, l.err
	}
	l := &dl{syms: map[string]unsafe.Pointer{}}
	loaded[soname] = l
	cs := C.CString(soname)
	h := C.hx_open(cs)
	C.free(unsafe.Pointer(cs))
	if h == nil {
		l.err = fmt.Errorf("%s is not installed (%s)", soname, C.GoString(C.hx_err()))
		return l, l.err
	}
	for _, s := range symbols {
		cs := C.CString(s)
		p := C.hx_sym(h, cs)
		C.free(unsafe.Pointer(cs))
		if p == nil {
			l.err = fmt.Errorf("%s has no %s", soname, s)
			return l, l.err
		}
		l.syms[s] = p
	}
	return l, nil
}

func spandsp() (*dl, error) { return load(libSpanDSP, spandspSyms) }

func tiffLib() (*dl, error) {
	l, err := load(libTIFF, tiffSyms)
	if err == nil {
		quietTIFF.Do(func() {
			C.hx_tiff_quiet(l.syms["TIFFSetWarningHandler"])
			C.hx_tiff_quiet(l.syms["TIFFSetErrorHandler"])
		})
	}
	return l, err
}

var quietTIFF sync.Once

// Available reports whether fax can run here: spandsp and libtiff.
func Available() error {
	if _, err := spandsp(); err != nil {
		return err
	}
	_, err := tiffLib()
	return err
}

// ---------------------------------------------------------------- engine

// engine is one spandsp T.30 session, over audio or T.38. Every call into
// it is made with mu held; callbacks run inside those calls.
type engine struct {
	mu    sync.Mutex
	l     *dl
	id    uintptr
	audio unsafe.Pointer // fax_state_t
	t38   unsafe.Pointer // t38_terminal_state_t
	t30   unsafe.Pointer
	core  unsafe.Pointer // t38_core_state_t
	cstr  []*C.char      // strings spandsp keeps
	// set before use; called from inside spandsp
	onDone func(code int)
	onIFP  func(ifp []byte, count int)
}

var (
	engMu   sync.Mutex
	engines = map[uintptr]*engine{}
	nextEng uintptr
)

func register(e *engine) {
	engMu.Lock()
	nextEng++
	e.id = nextEng
	engines[e.id] = e
	engMu.Unlock()
}

func lookup(id uintptr) *engine {
	engMu.Lock()
	defer engMu.Unlock()
	return engines[id]
}

// spandsp's T.30 settings (t30.h).
const (
	supportV27ter = 0x01
	supportV29    = 0x02
	supportV17    = 0x04
	supportT4_1D  = 0x02
	supportT4_2D  = 0x04
	supportT6     = 0x08
	encodingT6    = 3 // T4_COMPRESSION_ITU_T6
	rateMgmtTCF   = 2 // T38_DATA_RATE_MANAGEMENT_TRANSFERRED_TCF
)

func newEngine(t38 bool, calling bool, o Options, onDone func(int), onIFP func([]byte, int)) (*engine, error) {
	l, err := spandsp()
	if err != nil {
		return nil, err
	}
	e := &engine{l: l, onDone: onDone, onIFP: onIFP}
	register(e)
	call := C.int(0)
	if calling {
		call = 1
	}
	if t38 {
		e.t38 = C.hx_t38_init(l.syms["t38_terminal_init"], call, C.uintptr_t(e.id))
		if e.t38 == nil {
			e.forget()
			return nil, errors.New("fax: spandsp could not start a T.38 terminal")
		}
		e.t30 = C.hx_p_p(l.syms["t38_terminal_get_t30_state"], e.t38)
		e.core = C.hx_p_p(l.syms["t38_terminal_get_t38_core_state"], e.t38)
		C.hx_v_pi(l.syms["t38_set_t38_version"], e.core, C.int(o.T38.Version))
		C.hx_v_pi(l.syms["t38_set_max_datagram_size"], e.core, C.int(o.T38.MaxDatagram))
		rate := o.T38.MaxBitRate
		if rate == 0 || rate > 14400 {
			rate = 14400
		}
		C.hx_v_pi(l.syms["t38_set_fastest_image_data_rate"], e.core, C.int(rate))
		C.hx_v_pi(l.syms["t38_set_data_rate_management_method"], e.core, rateMgmtTCF)
		C.hx_v_pi(l.syms["t38_terminal_set_tep_mode"], e.t38, 0)
		C.hx_v_pi(l.syms["t38_terminal_set_fill_bit_removal"], e.t38, 0)
		C.hx_v_pi(l.syms["t38_terminal_set_config"], e.t38, 0)
	} else {
		e.audio = C.hx_fax_init(l.syms["fax_init"], call)
		if e.audio == nil {
			e.forget()
			return nil, errors.New("fax: spandsp could not start a fax terminal")
		}
		e.t30 = C.hx_p_p(l.syms["fax_get_t30_state"], e.audio)
		C.hx_v_pi(l.syms["fax_set_transmit_on_idle"], e.audio, 1)
		C.hx_v_pi(l.syms["fax_set_tep_mode"], e.audio, 0)
	}
	ecm := C.int(0)
	if o.ECM {
		ecm = 1
	}
	C.hx_i_pi(l.syms["t30_set_ecm_capability"], e.t30, ecm)
	comp := supportT4_1D | supportT4_2D
	if o.ECM {
		comp |= supportT6
	}
	C.hx_i_pi(l.syms["t30_set_supported_compressions"], e.t30, C.int(comp))
	C.hx_i_pi(l.syms["t30_set_supported_modems"], e.t30, supportV27ter|supportV29|supportV17)
	if o.Ident != "" {
		C.hx_i_ps(l.syms["t30_set_tx_ident"], e.t30, e.str(o.Ident))
	}
	if o.Header != "" {
		C.hx_i_ps(l.syms["t30_set_tx_page_header_info"], e.t30, e.str(o.Header))
	}
	if o.RxFile != "" {
		C.hx_i_pi(l.syms["t30_set_rx_encoding"], e.t30, encodingT6)
		C.hx_v_psi(l.syms["t30_set_rx_file"], e.t30, e.str(o.RxFile), -1)
	}
	if o.TxFile != "" {
		C.hx_v_psii(l.syms["t30_set_tx_file"], e.t30, e.str(o.TxFile), -1, -1)
	}
	C.hx_phase_e(l.syms["t30_set_phase_e_handler"], e.t30, C.uintptr_t(e.id))
	return e, nil
}

// str keeps a C string alive for the engine's life (spandsp stores some).
func (e *engine) str(s string) *C.char {
	cs := C.CString(s)
	e.cstr = append(e.cstr, cs)
	return cs
}

func (e *engine) forget() {
	engMu.Lock()
	delete(engines, e.id)
	engMu.Unlock()
}

// rx feeds received audio (8 kHz).
func (e *engine) rx(pcm []int16) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.audio == nil || len(pcm) == 0 {
		return
	}
	C.hx_audio(e.l.syms["fax_rx"], e.audio, (*C.int16_t)(unsafe.Pointer(&pcm[0])), C.int(len(pcm)))
}

// tx fills pcm with audio to send.
func (e *engine) tx(pcm []int16) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.audio == nil || len(pcm) == 0 {
		return 0
	}
	return int(C.hx_audio(e.l.syms["fax_tx"], e.audio, (*C.int16_t)(unsafe.Pointer(&pcm[0])), C.int(len(pcm))))
}

// ifp feeds one received T.38 IFP packet.
func (e *engine) ifp(p []byte, seq uint16) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.core == nil || len(p) == 0 {
		return
	}
	C.hx_ifp(e.l.syms["t38_core_rx_ifp_packet"], e.core, (*C.uint8_t)(unsafe.Pointer(&p[0])), C.int(len(p)), C.uint16_t(seq))
}

// tick advances T.38 timing by samples (8 kHz); it reports whether the
// T.30 session has finished.
func (e *engine) tick(samples int) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.t38 == nil {
		return true
	}
	return C.hx_i_pi(e.l.syms["t38_terminal_send_timeout"], e.t38, C.int(samples)) != 0
}

// Stats are spandsp's transfer statistics (t30_stats_t).
type stats struct {
	BitRate, ECM, PagesTx, PagesRx, PagesInFile, XRes, YRes, Width, Length, ImageSize, Encoding, BadRows, LongestBadRun, ECMRetries, Status int
}

func (e *engine) stats() stats {
	e.mu.Lock()
	defer e.mu.Unlock()
	var v [24]C.int
	if e.t30 != nil {
		C.hx_stats(e.l.syms["t30_get_transfer_statistics"], e.t30, &v[0])
	}
	return stats{int(v[0]), int(v[1]), int(v[2]), int(v[3]), int(v[4]), int(v[5]), int(v[6]), int(v[7]), int(v[8]), int(v[9]), int(v[10]), int(v[11]), int(v[12]), int(v[13]), int(v[14])}
}

func (e *engine) remoteIdent() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.t30 == nil {
		return ""
	}
	if p := C.hx_s_p(e.l.syms["t30_get_rx_ident"], e.t30); p != nil {
		return C.GoString(p)
	}
	return ""
}

func completionText(code int) string {
	l, err := spandsp()
	if err != nil {
		return fmt.Sprintf("code %d", code)
	}
	if p := C.hx_s_i(l.syms["t30_completion_code_to_str"], C.int(code)); p != nil {
		return C.GoString(p)
	}
	return fmt.Sprintf("code %d", code)
}

func (e *engine) close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.audio != nil {
		C.hx_i_p(e.l.syms["fax_free"], e.audio)
		e.audio = nil
	}
	if e.t38 != nil {
		C.hx_i_p(e.l.syms["t38_terminal_free"], e.t38)
		e.t38 = nil
	}
	e.t30, e.core = nil, nil
	for _, s := range e.cstr {
		C.free(unsafe.Pointer(s))
	}
	e.cstr = nil
	e.forget()
}

// ---------------------------------------------------------------- libtiff

// TIFF tags read.
const (
	tagImageWidth   = 256
	tagImageLength  = 257
	tagPhotometric  = 262
	tagXResolution  = 282
	tagYResolution  = 283
	tagResolutionUn = 296
	tagBitsPerSamp  = 258
)

// rasterEach reads the pages of a bilevel TIFF (any compression libtiff
// knows, such as the T.4/T.6 of received faxes) into bitmaps with 1 for
// black, and gives each to fn in turn. A page's size is checked against
// the limits before its bitmap is made.
func rasterEach(path string, lim rasterLimits, fn func(Page) error) error {
	l, err := tiffLib()
	if err != nil {
		return err
	}
	cp, cm := C.CString(path), C.CString("r")
	defer C.free(unsafe.Pointer(cp))
	defer C.free(unsafe.Pointer(cm))
	tif := C.hx_tiff_open(l.syms["TIFFOpen"], cp, cm)
	if tif == nil {
		return fmt.Errorf("fax: cannot read %s as TIFF", path)
	}
	defer C.hx_i_p(l.syms["TIFFClose"], tif)
	var n int
	var total int64
	for {
		var w, h C.uint32_t
		var bps, photo, unit C.uint16_t
		var xr, yr C.float
		get := l.syms["TIFFGetField"]
		if C.hx_tiff_get_u32(get, tif, tagImageWidth, &w) == 0 || C.hx_tiff_get_u32(get, tif, tagImageLength, &h) == 0 {
			return errors.New("fax: TIFF page without a size")
		}
		bps = 1
		C.hx_tiff_get_u16(get, tif, tagBitsPerSamp, &bps)
		if bps != 1 {
			return fmt.Errorf("fax: TIFF page has %d bits per sample, not 1", bps)
		}
		C.hx_tiff_get_u16(get, tif, tagPhotometric, &photo)
		unit = 2
		C.hx_tiff_get_u16(get, tif, tagResolutionUn, &unit)
		xr, yr = 204, 196
		C.hx_tiff_get_float(get, tif, tagXResolution, &xr)
		C.hx_tiff_get_float(get, tif, tagYResolution, &yr)
		if unit == 3 { // per centimetre
			xr, yr = xr*2.54, yr*2.54
		}
		size := (int64(w) + 7) / 8 * int64(h)
		if w == 0 || h == 0 || w > 10000 || h > 40000 || size > maxPageBytes {
			return fmt.Errorf("fax: TIFF page of %dx%d", w, h)
		}
		if n++; n > lim.pages {
			return fmt.Errorf("fax: TIFF of more than %d pages", lim.pages)
		}
		if total += size; total > lim.bytes {
			return fmt.Errorf("fax: TIFF of more than %d MiB of pages", lim.bytes>>20)
		}
		stride := int(C.hx_tiff_l_p(l.syms["TIFFScanlineSize"], tif))
		if stride < (int(w)+7)/8 || stride > 1<<20 {
			return errors.New("fax: TIFF scanline size")
		}
		p := Page{Width: int(w), Height: int(h), XRes: float64(xr), YRes: float64(yr), Stride: (int(w) + 7) / 8}
		p.Bits = make([]byte, p.Stride*p.Height)
		line := make([]byte, stride)
		for y := 0; y < p.Height; y++ {
			if C.hx_tiff_scanline(l.syms["TIFFReadScanline"], tif, unsafe.Pointer(&line[0]), C.uint32_t(y)) < 0 {
				return fmt.Errorf("fax: TIFF row %d unreadable", y)
			}
			row := p.Bits[y*p.Stride : (y+1)*p.Stride]
			copy(row, line)
			if photo == 1 { // MinIsBlack: 1 is white
				for i := range row {
					row[i] = ^row[i]
				}
			}
		}
		if err := fn(p); err != nil {
			return err
		}
		if C.hx_i_p(l.syms["TIFFReadDirectory"], tif) == 0 {
			break
		}
	}
	return nil
}
