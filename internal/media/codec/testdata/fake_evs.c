/*
 * A stand-in for testing Hyperion's codec plug-in interface. It is NOT
 * EVS and must never be used for calls: each frame carries mu-law samples
 * taken at even spacing through the 20 ms, as many as the requested EVS
 * bit-rate's frame size holds, and the decoder joins them up again by
 * linear interpolation. Low tones survive, which is enough to check that
 * audio crosses the relay in EVS-sized frames.
 *
 * cc -shared -fPIC -O2 -I.. -o libfake-evs.so fake_evs.c
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "hyperion_codec.h"

struct fake {
	uint32_t rate;
	int16_t last;
};

static const uint32_t io_rates[9] = {6600, 8850, 12650, 14250, 15850, 18250, 19850, 23050, 23850};
static const uint32_t io_bits[9] = {132, 177, 253, 285, 317, 365, 397, 461, 477};
static const uint32_t primary_rates[11] = {7200, 8000, 9600, 13200, 16400, 24400, 32000, 48000, 64000, 96000, 128000};

static uint8_t ulaw(int16_t pcm) {
	int v = pcm, sign = 0, exp = 7, mask;
	if (v < 0) {
		v = -v;
		sign = 0x80;
	}
	if (v > 32635)
		v = 32635;
	v += 0x84;
	for (mask = 0x4000; (v & mask) == 0 && exp > 0; exp--, mask >>= 1) {
	}
	return (uint8_t) ~(sign | (exp << 4) | ((v >> (exp + 3)) & 0x0F));
}

static int16_t unulaw(uint8_t u) {
	int t;
	u = (uint8_t)~u;
	t = ((u & 0x0F) << 3) + 0x84;
	t <<= (u & 0x70) >> 4;
	return (int16_t)((u & 0x80) ? 0x84 - t : t - 0x84);
}

static void *fake_new(uint32_t rate) {
	struct fake *f;
	if (rate != 8000 && rate != 16000 && rate != 32000 && rate != 48000)
		return NULL;
	f = calloc(1, sizeof *f);
	if (f)
		f->rate = rate;
	return f;
}

static void fake_free(void *p) { free(p); }

static int32_t fake_encode(void *st, const int16_t *pcm, const struct hyperion_encode_params *p, uint8_t *out,
                           uint32_t cap, uint32_t *flags) {
	struct fake *f = st;
	uint32_t n = f->rate / 50, bits = 0, whole, i;
	*flags = 0;
	if (p->io) {
		for (i = 0; i < 9; i++)
			if (io_rates[i] == p->bitrate)
				bits = io_bits[i];
		*flags = HYPERION_FRAME_IO;
	} else {
		uint32_t rate = p->bitrate == 5900 ? 7200 : p->bitrate;
		for (i = 0; i < 11; i++)
			if (primary_rates[i] == rate)
				bits = rate / 50;
	}
	if (bits == 0 || (bits + 7) / 8 > cap)
		return -1;
	whole = bits / 8;
	memset(out, 0, (bits + 7) / 8);
	for (i = 0; i < whole; i++)
		out[i] = ulaw(pcm[(2 * i + 1) * n / (2 * whole)]);
	return (int32_t)bits;
}

static int32_t fake_decode(void *st, const uint8_t *frame, uint32_t bits, uint32_t flags, int16_t *pcm) {
	struct fake *f = st;
	uint32_t n = f->rate / 50, whole = bits / 8, j, k = 0;
	double prevpos, nextpos;
	int16_t prev, next;
	if ((flags & (HYPERION_FRAME_LOST | HYPERION_FRAME_NODATA)) || frame == NULL || whole == 0) {
		memset(pcm, 0, n * sizeof *pcm);
		f->last = 0;
		return 0;
	}
	prev = f->last;
	prevpos = (2.0 * (whole - 1) + 1) * n / (2.0 * whole) - n; /* the last sample of the frame before */
	for (j = 0; j < n; j++) {
		while (k < whole && (2.0 * k + 1) * n / (2.0 * whole) <= j) {
			prev = unulaw(frame[k]);
			prevpos = (2.0 * k + 1) * n / (2.0 * whole);
			k++;
		}
		if (k == whole) {
			pcm[j] = prev;
			continue;
		}
		nextpos = (2.0 * k + 1) * n / (2.0 * whole);
		next = unulaw(frame[k]);
		pcm[j] = (int16_t)(prev + (j - prevpos) / (nextpos - prevpos) * (next - prev));
	}
	f->last = unulaw(frame[whole - 1]);
	return 0;
}

static const struct hyperion_codec_v1 fake_evs = {
	.abi = HYPERION_CODEC_ABI,
	.name = "EVS",
	.version = "test stand-in, not EVS",
	.encoder_new = fake_new,
	.decoder_new = fake_new,
	.encode = fake_encode,
	.decode = fake_decode,
	.encoder_free = fake_free,
	.decoder_free = fake_free,
};

const struct hyperion_codec_v1 *hyperion_codec_v1(void) { return &fake_evs; }
