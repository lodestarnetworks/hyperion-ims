//go:build cgo && linux

package video

/*
#cgo CFLAGS: -I${SRCDIR}/include
#cgo LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include "wels/codec_api.h"
#include "vpx/vpx_encoder.h"
#include "vpx/vpx_decoder.h"
#include "vpx/vp8cx.h"
#include "vpx/vp8dx.h"

static void *hv_open(const char *n) { return dlopen(n, RTLD_NOW | RTLD_LOCAL); }
static void *hv_sym(void *h, const char *n) { return dlsym(h, n); }
static const char *hv_err(void) { const char *e = dlerror(); return e ? e : "unknown error"; }

// A decoded picture (pointers into the decoder's buffers).
typedef struct { int w, h; uint8_t *y, *u, *v; int ys, us, vs; } hv_pic;

// ---------------------------------------------------------------- OpenH264

typedef struct {
	__typeof__(&WelsCreateSVCEncoder) create_enc;
	__typeof__(&WelsDestroySVCEncoder) destroy_enc;
	__typeof__(&WelsCreateDecoder) create_dec;
	__typeof__(&WelsDestroyDecoder) destroy_dec;
} hv_wels;

static hv_wels *hv_wels_new(void *a, void *b, void *c, void *d) {
	hv_wels *f = calloc(1, sizeof *f);
	if (!f) return NULL;
	f->create_enc = a; f->destroy_enc = b; f->create_dec = c; f->destroy_dec = d;
	return f;
}

typedef struct { ISVCEncoder *e; hv_wels *f; int w, h; SFrameBSInfo info; } hv_h264enc;

static int hv_h264enc_open(hv_wels *f, hv_h264enc **out, int w, int h, int bps, float fps) {
	hv_h264enc *s = calloc(1, sizeof *s);
	if (!s) return -1;
	s->f = f; s->w = w; s->h = h;
	if (f->create_enc(&s->e) != 0 || !s->e) { free(s); return -2; }
	SEncParamExt p;
	memset(&p, 0, sizeof p);
	(*s->e)->GetDefaultParams(s->e, &p);
	p.iUsageType = CAMERA_VIDEO_REAL_TIME;
	p.iPicWidth = w; p.iPicHeight = h;
	p.iTargetBitrate = bps; p.iMaxBitrate = UNSPECIFIED_BIT_RATE;
	p.iRCMode = RC_BITRATE_MODE;
	p.fMaxFrameRate = fps;
	p.bEnableFrameSkip = false;
	p.uiIntraPeriod = (unsigned int)(fps * 10);
	p.eSpsPpsIdStrategy = CONSTANT_ID;
	p.bPrefixNalAddingCtrl = false;
	p.iEntropyCodingModeFlag = 0;
	p.iMultipleThreadIdc = 1;
	p.iSpatialLayerNum = 1; p.iTemporalLayerNum = 1;
	p.sSpatialLayers[0].iVideoWidth = w;
	p.sSpatialLayers[0].iVideoHeight = h;
	p.sSpatialLayers[0].fFrameRate = fps;
	p.sSpatialLayers[0].iSpatialBitrate = bps;
	p.sSpatialLayers[0].iMaxSpatialBitrate = UNSPECIFIED_BIT_RATE;
	p.sSpatialLayers[0].uiProfileIdc = PRO_BASELINE;
	p.sSpatialLayers[0].sSliceArgument.uiSliceMode = SM_SINGLE_SLICE;
	if ((*s->e)->InitializeExt(s->e, &p) != cmResultSuccess) { f->destroy_enc(s->e); free(s); return -3; }
	int fmt = videoFormatI420;
	(*s->e)->SetOption(s->e, ENCODER_OPTION_DATAFORMAT, &fmt);
	*out = s;
	return 0;
}

// The frame as Annex B NAL units (with start codes); iskey for an IDR.
static int hv_h264enc_encode(hv_h264enc *s, uint8_t *y, uint8_t *u, uint8_t *v, int ys, int us, int vs, long long ms, int key,
                             uint8_t *out, int cap, int *len, int *iskey) {
	if (key) (*s->e)->ForceIntraFrame(s->e, true);
	SSourcePicture pic;
	memset(&pic, 0, sizeof pic);
	pic.iColorFormat = videoFormatI420;
	pic.iPicWidth = s->w; pic.iPicHeight = s->h;
	pic.iStride[0] = ys; pic.iStride[1] = us; pic.iStride[2] = vs;
	pic.pData[0] = y; pic.pData[1] = u; pic.pData[2] = v;
	pic.uiTimeStamp = ms;
	memset(&s->info, 0, sizeof s->info);
	if ((*s->e)->EncodeFrame(s->e, &pic, &s->info) != cmResultSuccess) return -1;
	*len = 0;
	*iskey = s->info.eFrameType == videoFrameTypeIDR;
	if (s->info.eFrameType == videoFrameTypeSkip) return 0;
	for (int l = 0; l < s->info.iLayerNum; l++) {
		SLayerBSInfo *li = &s->info.sLayerInfo[l];
		int sz = 0;
		for (int n = 0; n < li->iNalCount; n++) sz += li->pNalLengthInByte[n];
		if (*len + sz > cap) return -2;
		memcpy(out + *len, li->pBsBuf, sz);
		*len += sz;
	}
	return 0;
}

static void hv_h264enc_close(hv_h264enc *s) {
	if (!s) return;
	(*s->e)->Uninitialize(s->e);
	s->f->destroy_enc(s->e);
	free(s);
}

typedef struct { ISVCDecoder *d; hv_wels *f; } hv_h264dec;

static int hv_h264dec_open(hv_wels *f, hv_h264dec **out) {
	hv_h264dec *s = calloc(1, sizeof *s);
	if (!s) return -1;
	s->f = f;
	if (f->create_dec(&s->d) != 0 || !s->d) { free(s); return -2; }
	SDecodingParam p;
	memset(&p, 0, sizeof p);
	p.eEcActiveIdc = ERROR_CON_SLICE_COPY;
	p.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
	if ((*s->d)->Initialize(s->d, &p) != 0) { f->destroy_dec(s->d); free(s); return -3; }
	*out = s;
	return 0;
}

// 1 with a picture, 0 without, negative on a decoding error.
static int hv_h264dec_decode(hv_h264dec *s, const uint8_t *data, int len, hv_pic *pic) {
	unsigned char *dst[3] = {0, 0, 0};
	SBufferInfo info;
	memset(&info, 0, sizeof info);
	DECODING_STATE st = (*s->d)->DecodeFrameNoDelay(s->d, data, len, dst, &info);
	if (info.iBufferStatus == 1 && dst[0]) {
		pic->w = info.UsrData.sSystemBuffer.iWidth;
		pic->h = info.UsrData.sSystemBuffer.iHeight;
		pic->ys = info.UsrData.sSystemBuffer.iStride[0];
		pic->us = pic->vs = info.UsrData.sSystemBuffer.iStride[1];
		pic->y = dst[0]; pic->u = dst[1]; pic->v = dst[2];
		return 1;
	}
	return st == dsErrorFree ? 0 : -(int)st;
}

static void hv_h264dec_close(hv_h264dec *s) {
	if (!s) return;
	(*s->d)->Uninitialize(s->d);
	s->f->destroy_dec(s->d);
	free(s);
}

// ---------------------------------------------------------------- libvpx (VP8)

typedef struct {
	__typeof__(&vpx_codec_vp8_cx) cx;
	__typeof__(&vpx_codec_vp8_dx) dx;
	__typeof__(&vpx_codec_enc_config_default) enc_config_default;
	__typeof__(&vpx_codec_enc_init_ver) enc_init_ver;
	__typeof__(&vpx_codec_encode) encode;
	__typeof__(&vpx_codec_get_cx_data) get_cx_data;
	__typeof__(&vpx_codec_dec_init_ver) dec_init_ver;
	__typeof__(&vpx_codec_decode) decode;
	__typeof__(&vpx_codec_get_frame) get_frame;
	__typeof__(&vpx_codec_destroy) destroy;
	__typeof__(&vpx_codec_control_) control;
} hv_vpx;

static hv_vpx *hv_vpx_new(void **s) {
	hv_vpx *f = calloc(1, sizeof *f);
	if (!f) return NULL;
	f->cx = s[0]; f->dx = s[1]; f->enc_config_default = s[2]; f->enc_init_ver = s[3]; f->encode = s[4];
	f->get_cx_data = s[5]; f->dec_init_ver = s[6]; f->decode = s[7]; f->get_frame = s[8]; f->destroy = s[9]; f->control = s[10];
	return f;
}

typedef struct { vpx_codec_ctx_t ctx; vpx_codec_enc_cfg_t cfg; hv_vpx *f; int w, h; } hv_vp8enc;

static int hv_vp8enc_open(hv_vpx *f, hv_vp8enc **out, int w, int h, int kbps) {
	hv_vp8enc *s = calloc(1, sizeof *s);
	if (!s) return -1;
	s->f = f; s->w = w; s->h = h;
	vpx_codec_iface_t *iface = f->cx();
	if (f->enc_config_default(iface, &s->cfg, 0) != VPX_CODEC_OK) { free(s); return -2; }
	s->cfg.g_w = w; s->cfg.g_h = h;
	s->cfg.g_timebase.num = 1; s->cfg.g_timebase.den = 90000;
	s->cfg.rc_target_bitrate = kbps;
	s->cfg.rc_end_usage = VPX_CBR;
	s->cfg.g_lag_in_frames = 0;
	s->cfg.g_error_resilient = VPX_ERROR_RESILIENT_DEFAULT;
	s->cfg.g_threads = 2;
	s->cfg.rc_dropframe_thresh = 0;
	s->cfg.rc_min_quantizer = 2; s->cfg.rc_max_quantizer = 56;
	s->cfg.rc_undershoot_pct = 100; s->cfg.rc_overshoot_pct = 15;
	s->cfg.rc_buf_initial_sz = 500; s->cfg.rc_buf_optimal_sz = 600; s->cfg.rc_buf_sz = 1000;
	s->cfg.kf_mode = VPX_KF_AUTO; s->cfg.kf_max_dist = 300;
	if (f->enc_init_ver(&s->ctx, iface, &s->cfg, 0, VPX_ENCODER_ABI_VERSION) != VPX_CODEC_OK) { free(s); return -3; }
	f->control(&s->ctx, VP8E_SET_CPUUSED, -6);
	f->control(&s->ctx, VP8E_SET_NOISE_SENSITIVITY, 0);
	*out = s;
	return 0;
}

static int hv_vp8enc_encode(hv_vp8enc *s, uint8_t *y, uint8_t *u, uint8_t *v, int ys, int us, int vs, int64_t pts, int key,
                            uint8_t *out, int cap, int *len, int *iskey) {
	vpx_image_t img;
	memset(&img, 0, sizeof img);
	img.fmt = VPX_IMG_FMT_I420;
	img.w = img.d_w = s->w; img.h = img.d_h = s->h;
	img.x_chroma_shift = 1; img.y_chroma_shift = 1; img.bps = 12;
	img.planes[0] = y; img.planes[1] = u; img.planes[2] = v;
	img.stride[0] = ys; img.stride[1] = us; img.stride[2] = vs;
	if (s->f->encode(&s->ctx, &img, pts, 3000, key ? VPX_EFLAG_FORCE_KF : 0, VPX_DL_REALTIME) != VPX_CODEC_OK) return -1;
	*len = 0; *iskey = 0;
	vpx_codec_iter_t it = NULL;
	const vpx_codec_cx_pkt_t *pkt;
	while ((pkt = s->f->get_cx_data(&s->ctx, &it)) != NULL) {
		if (pkt->kind != VPX_CODEC_CX_FRAME_PKT) continue;
		if (*len + (int)pkt->data.frame.sz > cap) return -2;
		memcpy(out + *len, pkt->data.frame.buf, pkt->data.frame.sz);
		*len += (int)pkt->data.frame.sz;
		if (pkt->data.frame.flags & VPX_FRAME_IS_KEY) *iskey = 1;
	}
	return 0;
}

static void hv_vp8enc_close(hv_vp8enc *s) {
	if (!s) return;
	s->f->destroy(&s->ctx);
	free(s);
}

typedef struct { vpx_codec_ctx_t ctx; hv_vpx *f; } hv_vp8dec;

static int hv_vp8dec_open(hv_vpx *f, hv_vp8dec **out) {
	hv_vp8dec *s = calloc(1, sizeof *s);
	if (!s) return -1;
	s->f = f;
	vpx_codec_dec_cfg_t cfg;
	memset(&cfg, 0, sizeof cfg);
	cfg.threads = 2;
	if (f->dec_init_ver(&s->ctx, f->dx(), &cfg, 0, VPX_DECODER_ABI_VERSION) != VPX_CODEC_OK) { free(s); return -2; }
	*out = s;
	return 0;
}

static int hv_vp8dec_decode(hv_vp8dec *s, const uint8_t *data, int len, hv_pic *pic) {
	if (s->f->decode(&s->ctx, data, (unsigned int)len, NULL, 0) != VPX_CODEC_OK) return -1;
	vpx_codec_iter_t it = NULL;
	vpx_image_t *img = s->f->get_frame(&s->ctx, &it);
	if (!img) return 0;
	pic->w = (int)img->d_w; pic->h = (int)img->d_h;
	pic->y = img->planes[0]; pic->u = img->planes[1]; pic->v = img->planes[2];
	pic->ys = img->stride[0]; pic->us = img->stride[1]; pic->vs = img->stride[2];
	return 1;
}

static void hv_vp8dec_close(hv_vp8dec *s) {
	if (!s) return;
	s->f->destroy(&s->ctx);
	free(s);
}
*/
import "C"

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"unsafe"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
)

const (
	libOpenH264 = "libopenh264.so.7"
	libVPX      = "libvpx.so.9"
)

var (
	loadMu  sync.Mutex
	wels    *C.hv_wels
	welsErr error
	vpx     *C.hv_vpx
	vpxErr  error
	tried   = map[string]bool{}
)

func open(soname string) (unsafe.Pointer, error) {
	var last string
	for _, cand := range append(dirCandidates(soname), soname) {
		cs := C.CString(cand)
		h := C.hv_open(cs)
		C.free(unsafe.Pointer(cs))
		if h != nil {
			return h, nil
		}
		last = C.GoString(C.hv_err())
	}
	return nil, fmt.Errorf("%s is not installed (%s)", soname, last)
}

func dirCandidates(soname string) []string {
	var out []string
	for _, d := range codec.LibraryDirs() {
		out = append(out, filepath.Join(d, soname))
	}
	return out
}

func syms(h unsafe.Pointer, soname string, names ...string) ([]unsafe.Pointer, error) {
	out := make([]unsafe.Pointer, len(names))
	for i, n := range names {
		cs := C.CString(n)
		out[i] = C.hv_sym(h, cs)
		C.free(unsafe.Pointer(cs))
		if out[i] == nil {
			return nil, fmt.Errorf("%s has no %s", soname, n)
		}
	}
	return out, nil
}

func loadH264() error {
	loadMu.Lock()
	defer loadMu.Unlock()
	if tried[libOpenH264] {
		return welsErr
	}
	tried[libOpenH264] = true
	h, err := open(libOpenH264)
	if err != nil {
		welsErr = err
		return err
	}
	s, err := syms(h, libOpenH264, "WelsCreateSVCEncoder", "WelsDestroySVCEncoder", "WelsCreateDecoder", "WelsDestroyDecoder")
	if err != nil {
		welsErr = err
		return err
	}
	wels = C.hv_wels_new(s[0], s[1], s[2], s[3])
	return nil
}

func loadVP8() error {
	loadMu.Lock()
	defer loadMu.Unlock()
	if tried[libVPX] {
		return vpxErr
	}
	tried[libVPX] = true
	h, err := open(libVPX)
	if err != nil {
		vpxErr = err
		return err
	}
	s, err := syms(h, libVPX, "vpx_codec_vp8_cx", "vpx_codec_vp8_dx", "vpx_codec_enc_config_default", "vpx_codec_enc_init_ver",
		"vpx_codec_encode", "vpx_codec_get_cx_data", "vpx_codec_dec_init_ver", "vpx_codec_decode", "vpx_codec_get_frame",
		"vpx_codec_destroy", "vpx_codec_control_")
	if err != nil {
		vpxErr = err
		return err
	}
	arr := (*[11]unsafe.Pointer)(C.malloc(C.size_t(11 * unsafe.Sizeof(uintptr(0)))))
	copy(arr[:], s)
	vpx = C.hv_vpx_new(&arr[0])
	C.free(unsafe.Pointer(arr))
	return nil
}

func probe(name string) error {
	switch name {
	case H264:
		return loadH264()
	case VP8:
		return loadVP8()
	case H265:
		return probeH265()
	}
	return ErrUnsupported
}

// copyPic copies a decoder's picture into Go memory.
func copyPic(p *C.hv_pic) *Picture {
	w, h := int(p.w), int(p.h)
	out := &Picture{W: w, H: h}
	cw, ch := (w+1)/2, (h+1)/2
	out.Y = make([]byte, w*h)
	out.U = make([]byte, cw*ch)
	out.V = make([]byte, cw*ch)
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

// ---------------------------------------------------------------- H.264

type h264Dec struct {
	mu sync.Mutex
	s  *C.hv_h264dec
}

func newH264Decoder() (Decoder, error) {
	if err := loadH264(); err != nil {
		return nil, err
	}
	d := &h264Dec{}
	if rc := C.hv_h264dec_open(wels, &d.s); rc != 0 {
		return nil, fmt.Errorf("video: OpenH264 decoder (%d)", int(rc))
	}
	return d, nil
}

func (d *h264Dec) Decode(frame []byte) (*Picture, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.s == nil || len(frame) == 0 {
		return nil, errClosed
	}
	var pic C.hv_pic
	rc := C.hv_h264dec_decode(d.s, (*C.uint8_t)(unsafe.Pointer(&frame[0])), C.int(len(frame)), &pic)
	switch {
	case rc == 1:
		return copyPic(&pic), nil
	case rc < 0:
		return nil, fmt.Errorf("video: H.264 decoding state %d", -int(rc))
	}
	return nil, nil
}

func (d *h264Dec) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.s != nil {
		C.hv_h264dec_close(d.s)
		d.s = nil
	}
}

type h264Enc struct {
	mu  sync.Mutex
	s   *C.hv_h264enc
	w   int
	h   int
	buf []byte
}

func newH264Encoder(w, h, kbps int) (Encoder, error) {
	if err := loadH264(); err != nil {
		return nil, err
	}
	e := &h264Enc{w: w, h: h, buf: make([]byte, 1<<20)}
	if rc := C.hv_h264enc_open(wels, &e.s, C.int(w), C.int(h), C.int(kbps*1000), 30); rc != 0 {
		return nil, fmt.Errorf("video: OpenH264 encoder (%d) for %dx%d", int(rc), w, h)
	}
	return e, nil
}

func (e *h264Enc) Encode(p *Picture, ts uint32, key bool) ([]byte, bool, error) {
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
	rc := C.hv_h264enc_encode(e.s, (*C.uint8_t)(unsafe.Pointer(&p.Y[0])), (*C.uint8_t)(unsafe.Pointer(&p.U[0])), (*C.uint8_t)(unsafe.Pointer(&p.V[0])),
		C.int(p.W), C.int(cw), C.int(cw), C.longlong(int64(ts)/90), k, (*C.uint8_t)(unsafe.Pointer(&e.buf[0])), C.int(len(e.buf)), &n, &isKey)
	if rc != 0 {
		return nil, false, fmt.Errorf("video: H.264 encoding failed (%d)", int(rc))
	}
	return append([]byte(nil), e.buf[:n]...), isKey != 0, nil
}

func (e *h264Enc) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.s != nil {
		C.hv_h264enc_close(e.s)
		e.s = nil
	}
}

// ---------------------------------------------------------------- VP8

type vp8Dec struct {
	mu sync.Mutex
	s  *C.hv_vp8dec
}

func newVP8Decoder() (Decoder, error) {
	if err := loadVP8(); err != nil {
		return nil, err
	}
	d := &vp8Dec{}
	if rc := C.hv_vp8dec_open(vpx, &d.s); rc != 0 {
		return nil, fmt.Errorf("video: libvpx decoder (%d)", int(rc))
	}
	return d, nil
}

func (d *vp8Dec) Decode(frame []byte) (*Picture, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.s == nil || len(frame) == 0 {
		return nil, errClosed
	}
	var pic C.hv_pic
	rc := C.hv_vp8dec_decode(d.s, (*C.uint8_t)(unsafe.Pointer(&frame[0])), C.int(len(frame)), &pic)
	switch {
	case rc == 1:
		return copyPic(&pic), nil
	case rc < 0:
		return nil, errors.New("video: VP8 decoding failed")
	}
	return nil, nil
}

func (d *vp8Dec) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.s != nil {
		C.hv_vp8dec_close(d.s)
		d.s = nil
	}
}

type vp8Enc struct {
	mu  sync.Mutex
	s   *C.hv_vp8enc
	w   int
	h   int
	buf []byte
}

func newVP8Encoder(w, h, kbps int) (Encoder, error) {
	if err := loadVP8(); err != nil {
		return nil, err
	}
	e := &vp8Enc{w: w, h: h, buf: make([]byte, 1<<20)}
	if rc := C.hv_vp8enc_open(vpx, &e.s, C.int(w), C.int(h), C.int(kbps)); rc != 0 {
		return nil, fmt.Errorf("video: libvpx encoder (%d) for %dx%d", int(rc), w, h)
	}
	return e, nil
}

func (e *vp8Enc) Encode(p *Picture, ts uint32, key bool) ([]byte, bool, error) {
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
	rc := C.hv_vp8enc_encode(e.s, (*C.uint8_t)(unsafe.Pointer(&p.Y[0])), (*C.uint8_t)(unsafe.Pointer(&p.U[0])), (*C.uint8_t)(unsafe.Pointer(&p.V[0])),
		C.int(p.W), C.int(cw), C.int(cw), C.int64_t(ts), k, (*C.uint8_t)(unsafe.Pointer(&e.buf[0])), C.int(len(e.buf)), &n, &isKey)
	if rc != 0 {
		return nil, false, fmt.Errorf("video: VP8 encoding failed (%d)", int(rc))
	}
	return append([]byte(nil), e.buf[:n]...), isKey != 0, nil
}

func (e *vp8Enc) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.s != nil {
		C.hv_vp8enc_close(e.s)
		e.s = nil
	}
}
