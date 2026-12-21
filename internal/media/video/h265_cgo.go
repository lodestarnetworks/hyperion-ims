//go:build cgo && linux

package video

// H.265: decoding through libde265 (LGPL-3.0), encoding through x265
// (GPL-2.0, or a commercial licence from its authors). Both are loaded
// when first needed and only if installed (apt install libde265-0
// libx265-199); neither is linked into or shipped with Hyperion. Only the
// functions and the leading fields of x265_picture that Hyperion uses are
// declared here, for x265's interface version 199 (x265 3.5, whose
// soname carries the version).

/*
#cgo LDFLAGS: -ldl
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

typedef struct { int w, h; const uint8_t *y, *u, *v; int ys, us, vs; } hv5_pic;

// ---------------------------------------------------------------- libde265

typedef struct {
	void *(*new_decoder)(void);
	int (*free_decoder)(void *);
	int (*push_nal)(void *, const void *, int, int64_t, void *);
	void (*push_end_of_frame)(void *);
	int (*decode)(void *, int *);
	const void *(*next_picture)(void *);
	void (*release_picture)(void *);
	int (*width)(const void *, int);
	int (*height)(const void *, int);
	int (*chroma)(const void *);
	int (*bits)(const void *, int);
	const uint8_t *(*plane)(const void *, int, int *);
} hv5_de265;

static hv5_de265 *hv5_de265_new(void **s) {
	hv5_de265 *f = calloc(1, sizeof *f);
	if (!f) return NULL;
	f->new_decoder = s[0]; f->free_decoder = s[1]; f->push_nal = s[2]; f->push_end_of_frame = s[3];
	f->decode = s[4]; f->next_picture = s[5]; f->release_picture = s[6]; f->width = s[7];
	f->height = s[8]; f->chroma = s[9]; f->bits = s[10]; f->plane = s[11];
	return f;
}

static void *hv5_dec_open(hv5_de265 *f) { return f->new_decoder(); }
static void hv5_dec_close(hv5_de265 *f, void *d) { f->free_decoder(d); }
static int hv5_dec_push(hv5_de265 *f, void *d, const uint8_t *nal, int len) { return f->push_nal(d, nal, len, 0, NULL); }

// Decodes what was pushed as one picture: 1 with a picture to copy (then
// hv5_dec_release), 0 without one, negative on an error.
static int hv5_dec_run(hv5_de265 *f, void *d, hv5_pic *pic) {
	f->push_end_of_frame(d);
	for (int i = 0; i < 10000; i++) {
		int more = 0, err = f->decode(d, &more);
		if (err == 13 || err == 9) break;                 // waiting for input, or a picture to take
		if (err != 0 && err < 1000 && !more) return -err; // an error (1000 and up are warnings)
		if (!more) break;
	}
	const void *img = f->next_picture(d);
	if (!img) return 0;
	if (f->chroma(img) != 1 || f->bits(img, 0) != 8) { f->release_picture(d); return -1000; }
	pic->w = f->width(img, 0); pic->h = f->height(img, 0);
	pic->y = f->plane(img, 0, &pic->ys);
	pic->u = f->plane(img, 1, &pic->us);
	pic->v = f->plane(img, 2, &pic->vs);
	return 1;
}

static void hv5_dec_release(hv5_de265 *f, void *d) { f->release_picture(d); }

// ---------------------------------------------------------------- x265

typedef struct { uint32_t type; uint32_t size; uint8_t *payload; } hv5_nal;

// The leading fields of x265_picture (interface 199); the structure itself
// is allocated and initialised by x265.
typedef struct {
	int64_t pts, dts;
	void *user;
	void *planes[3];
	int stride[3];
	int depth, slice_type, poc, csp, forceqp;
} hv5_x265_pic;

typedef struct {
	void *(*param_alloc)(void);
	void (*param_free)(void *);
	int (*preset)(void *, const char *, const char *);
	int (*parse)(void *, const char *, const char *);
	int (*profile)(void *, const char *);
	void *(*open)(void *);
	int (*encode)(void *, hv5_nal **, uint32_t *, void *, void *);
	void (*close)(void *);
	void *(*pic_alloc)(void);
	void (*pic_init)(void *, void *);
	void (*pic_free)(void *);
} hv5_x265;

static hv5_x265 *hv5_x265_new(void **s) {
	hv5_x265 *f = calloc(1, sizeof *f);
	if (!f) return NULL;
	f->param_alloc = s[0]; f->param_free = s[1]; f->preset = s[2]; f->parse = s[3]; f->profile = s[4];
	f->open = s[5]; f->encode = s[6]; f->close = s[7]; f->pic_alloc = s[8]; f->pic_init = s[9]; f->pic_free = s[10];
	return f;
}

typedef struct { hv5_x265 *f; void *param, *enc, *pic; int w, h; } hv5_enc;

static void hv5_enc_close(hv5_enc *s) {
	if (!s) return;
	if (s->enc) s->f->close(s->enc);
	if (s->pic) s->f->pic_free(s->pic);
	if (s->param) s->f->param_free(s->param);
	free(s);
}

static int hv5_enc_open(hv5_x265 *f, hv5_enc **out, int w, int h, int kbps) {
	hv5_enc *s = calloc(1, sizeof *s);
	char res[32], rate[16], buf[16];
	if (!s) return -1;
	s->f = f; s->w = w; s->h = h;
	if (!(s->param = f->param_alloc())) { hv5_enc_close(s); return -2; }
	if (f->preset(s->param, "ultrafast", "zerolatency") < 0) { hv5_enc_close(s); return -3; }
	snprintf(res, sizeof res, "%dx%d", w, h);
	snprintf(rate, sizeof rate, "%d", kbps);
	snprintf(buf, sizeof buf, "%d", kbps / 2 > 0 ? kbps / 2 : 1);
	const char *opts[][2] = {
		{"input-res", res}, {"fps", "30"}, {"input-csp", "i420"}, {"bitrate", rate}, {"vbv-maxrate", rate},
		{"vbv-bufsize", buf}, {"keyint", "300"}, {"scenecut", "0"}, {"bframes", "0"}, {"repeat-headers", "1"},
		{"annexb", "1"}, {"info", "0"}, {"aud", "0"}, {"log-level", "none"}, {"frame-threads", "1"},
		{"pools", "none"}, {"open-gop", "0"},
	};
	for (unsigned i = 0; i < sizeof opts / sizeof opts[0]; i++)
		if (f->parse(s->param, opts[i][0], opts[i][1]) != 0) { hv5_enc_close(s); return -10 - (int)i; }
	if (f->profile(s->param, "main") != 0) { hv5_enc_close(s); return -4; }
	if (!(s->enc = f->open(s->param))) { hv5_enc_close(s); return -5; }
	if (!(s->pic = f->pic_alloc())) { hv5_enc_close(s); return -6; }
	f->pic_init(s->param, s->pic);
	*out = s;
	return 0;
}

// One picture in, its NAL units out (Annex B, with start codes); iskey
// for an IRAP picture.
static int hv5_enc_encode(hv5_enc *s, uint8_t *y, uint8_t *u, uint8_t *v, int ys, int us, int vs, int64_t pts, int key,
                          uint8_t *out, int cap, int *len, int *iskey) {
	hv5_x265_pic *p = s->pic;
	hv5_nal *nals = NULL;
	uint32_t n = 0;
	p->planes[0] = y; p->planes[1] = u; p->planes[2] = v;
	p->stride[0] = ys; p->stride[1] = us; p->stride[2] = vs;
	p->pts = pts; p->depth = 8; p->csp = 1; p->slice_type = key ? 1 : 0; // X265_CSP_I420, X265_TYPE_IDR or AUTO
	int rc = s->f->encode(s->enc, &nals, &n, s->pic, NULL);
	p->planes[0] = p->planes[1] = p->planes[2] = NULL;
	if (rc < 0) return -1;
	*len = 0; *iskey = 0;
	for (uint32_t i = 0; i < n; i++) {
		if (*len + (int)nals[i].size > cap) return -2;
		memcpy(out + *len, nals[i].payload, nals[i].size);
		*len += nals[i].size;
		if (nals[i].type >= 16 && nals[i].type <= 23) *iskey = 1;
	}
	return 0;
}
*/
import "C"

import (
	"fmt"
	"sync"
	"unsafe"
)

const (
	libDe265 = "libde265.so.0"
	libX265  = "libx265.so.199"
)

var (
	de265    *C.hv5_de265
	de265Err error
	x265     *C.hv5_x265
	x265Err  error
)

// symTable copies resolved symbols into C memory for the constructors.
func symTable(s []unsafe.Pointer) (*unsafe.Pointer, func()) {
	arr := (*[16]unsafe.Pointer)(C.malloc(C.size_t(16 * unsafe.Sizeof(uintptr(0)))))
	copy(arr[:], s)
	return &arr[0], func() { C.free(unsafe.Pointer(arr)) }
}

func loadDe265() error {
	loadMu.Lock()
	defer loadMu.Unlock()
	if tried[libDe265] {
		return de265Err
	}
	tried[libDe265] = true
	h, err := open(libDe265)
	if err != nil {
		de265Err = err
		return err
	}
	s, err := syms(h, libDe265, "de265_new_decoder", "de265_free_decoder", "de265_push_NAL", "de265_push_end_of_frame",
		"de265_decode", "de265_get_next_picture", "de265_release_next_picture", "de265_get_image_width",
		"de265_get_image_height", "de265_get_chroma_format", "de265_get_bits_per_pixel", "de265_get_image_plane")
	if err != nil {
		de265Err = err
		return err
	}
	t, free := symTable(s)
	defer free()
	de265 = C.hv5_de265_new(t)
	return nil
}

func loadX265() error {
	loadMu.Lock()
	defer loadMu.Unlock()
	if tried[libX265] {
		return x265Err
	}
	tried[libX265] = true
	h, err := open(libX265)
	if err != nil {
		x265Err = err
		return err
	}
	s, err := syms(h, libX265, "x265_param_alloc", "x265_param_free", "x265_param_default_preset", "x265_param_parse",
		"x265_param_apply_profile", "x265_encoder_open_199", "x265_encoder_encode", "x265_encoder_close",
		"x265_picture_alloc", "x265_picture_init", "x265_picture_free")
	if err != nil {
		x265Err = err
		return err
	}
	t, free := symTable(s)
	defer free()
	x265 = C.hv5_x265_new(t)
	return nil
}

func probeH265() error {
	if err := loadDe265(); err != nil {
		return err
	}
	return loadX265()
}

// copyPlanes copies a decoder's picture into Go memory.
func copyPlanes(p *C.hv5_pic) *Picture {
	w, h := int(p.w), int(p.h)
	cw, ch := (w+1)/2, (h+1)/2
	out := &Picture{W: w, H: h, Y: make([]byte, w*h), U: make([]byte, cw*ch), V: make([]byte, cw*ch)}
	plane := func(dst []byte, src *C.uint8_t, stride, width, rows int) {
		s := unsafe.Slice((*byte)(unsafe.Pointer(src)), stride*(rows-1)+width)
		for r := 0; r < rows; r++ {
			copy(dst[r*width:(r+1)*width], s[r*stride:r*stride+width])
		}
	}
	plane(out.Y, p.y, int(p.ys), w, h)
	plane(out.U, p.u, int(p.us), cw, ch)
	plane(out.V, p.v, int(p.vs), cw, ch)
	return out
}

type h265Dec struct {
	mu sync.Mutex
	d  unsafe.Pointer
}

func newH265Decoder() (Decoder, error) {
	if err := loadDe265(); err != nil {
		return nil, err
	}
	d := C.hv5_dec_open(de265)
	if d == nil {
		return nil, fmt.Errorf("video: libde265 decoder")
	}
	return &h265Dec{d: d}, nil
}

func (d *h265Dec) Decode(frame []byte) (*Picture, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.d == nil || len(frame) == 0 {
		return nil, errClosed
	}
	for _, n := range nals(frame) {
		if len(n) < 2 {
			continue
		}
		if rc := C.hv5_dec_push(de265, d.d, (*C.uint8_t)(unsafe.Pointer(&n[0])), C.int(len(n))); rc != 0 {
			return nil, fmt.Errorf("video: H.265 NAL unit refused (%d)", int(rc))
		}
	}
	var pic C.hv5_pic
	switch rc := C.hv5_dec_run(de265, d.d, &pic); {
	case rc == 1:
		out := copyPlanes(&pic)
		C.hv5_dec_release(de265, d.d)
		return out, nil
	case rc < 0:
		return nil, fmt.Errorf("video: H.265 decoding error %d", -int(rc))
	}
	return nil, nil
}

func (d *h265Dec) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.d != nil {
		C.hv5_dec_close(de265, d.d)
		d.d = nil
	}
}

type h265Enc struct {
	mu  sync.Mutex
	s   *C.hv5_enc
	w   int
	h   int
	buf []byte
}

func newH265Encoder(w, h, kbps int) (Encoder, error) {
	if err := loadX265(); err != nil {
		return nil, err
	}
	e := &h265Enc{w: w, h: h, buf: make([]byte, 1<<20)}
	if rc := C.hv5_enc_open(x265, &e.s, C.int(w), C.int(h), C.int(kbps)); rc != 0 {
		return nil, fmt.Errorf("video: x265 encoder (%d) for %dx%d", int(rc), w, h)
	}
	return e, nil
}

func (e *h265Enc) Encode(p *Picture, ts uint32, key bool) ([]byte, bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.s == nil {
		return nil, false, errClosed
	}
	if p.W != e.w || p.H != e.h {
		return nil, false, errSize
	}
	var n, isKey C.int
	k := C.int(0)
	if key {
		k = 1
	}
	cw := (p.W + 1) / 2
	rc := C.hv5_enc_encode(e.s, (*C.uint8_t)(unsafe.Pointer(&p.Y[0])), (*C.uint8_t)(unsafe.Pointer(&p.U[0])), (*C.uint8_t)(unsafe.Pointer(&p.V[0])),
		C.int(p.W), C.int(cw), C.int(cw), C.int64_t(ts), k, (*C.uint8_t)(unsafe.Pointer(&e.buf[0])), C.int(len(e.buf)), &n, &isKey)
	if rc != 0 {
		return nil, false, fmt.Errorf("video: H.265 encoding failed (%d)", int(rc))
	}
	return append([]byte(nil), e.buf[:n]...), isKey != 0, nil
}

func (e *h265Enc) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.s != nil {
		C.hv5_enc_close(e.s)
		e.s = nil
	}
}
