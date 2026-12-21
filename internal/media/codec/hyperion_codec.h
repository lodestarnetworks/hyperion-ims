/*
 * hyperion_codec.h: the Hyperion IMS codec plug-in interface, version 1.
 *
 * A plug-in is a shared library that exports hyperion_codec_v1(), which
 * returns the description of one codec working on 20 ms frames. Hyperion
 * does everything around the frames (the RTP payload format, codec mode
 * requests, bit-rate and bandwidth from SDP, resampling, DTMF); the
 * plug-in only encodes and decodes frames. Hyperion uses plug-ins for EVS
 * (name "EVS"), so that a licensed EVS implementation can be used for
 * transcoding and for the application server's media.
 *
 * Configure it with media.builtin.codec_plugins: [/path/to/plugin.so].
 * Plug-ins run inside the Hyperion process: a crash in one stops Hyperion.
 *
 * Threads: one encoder or decoder is used by one thread at a time; other
 * instances may be in use on other threads at the same time.
 *
 * Frames are bit strings, first bit in the most significant bit of the
 * first byte, the last byte padded with zero bits.
 *
 * EVS (3GPP TS 26.441 to TS 26.445):
 *   - bitrate is in bit/s. EVS Primary: 7200, 8000, 9600, 13200, 16400,
 *     24400, 32000, 48000, 64000, 96000 or 128000, and 5900 for
 *     source-controlled VBR (frames of 2800, 7200 or 8000 bit/s). SID
 *     frames are 48 bits (2400 bit/s).
 *   - EVS AMR-WB IO frames (HYPERION_FRAME_IO) use the AMR-WB rates 6600,
 *     8850, 12650, 14250, 15850, 18250, 19850, 23050 and 23850; their SID
 *     is 40 bits. Their bits are in the order of RFC 4867, d(0) first.
 *   - EVS Primary frames hold the encoder's bits in the order it produces
 *     them (TS 26.445 A.2.1.1).
 *   - A frame's size in bits identifies its bit-rate.
 */
#ifndef HYPERION_CODEC_H
#define HYPERION_CODEC_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HYPERION_CODEC_ABI 1

/* Audio bandwidths. */
#define HYPERION_BW_NB 0u
#define HYPERION_BW_WB 1u
#define HYPERION_BW_SWB 2u
#define HYPERION_BW_FB 3u

/* Frame flags. */
#define HYPERION_FRAME_IO 0x01u     /* an EVS AMR-WB IO frame */
#define HYPERION_FRAME_LOST 0x02u   /* decode: lost or damaged; conceal it */
#define HYPERION_FRAME_NODATA 0x04u /* decode: no frame (DTX); go on with comfort noise */

/* How to encode the next frame. */
struct hyperion_encode_params {
	uint32_t bitrate;   /* bit/s, as above */
	uint32_t bandwidth; /* HYPERION_BW_*: the widest audio bandwidth to code */
	uint32_t io;        /* 1: EVS AMR-WB IO mode (bitrate is an AMR-WB rate) */
	uint32_t ca_offset; /* EVS channel-aware mode at 13200: offset 2, 3, 5 or 7; 0: off */
	uint32_t ca_high;   /* channel-aware mode: 1 for the high FEC indicator */
	uint32_t dtx;       /* 1: discontinuous transmission may be used */
};

struct hyperion_codec_v1 {
	uint32_t abi;        /* HYPERION_CODEC_ABI */
	const char *name;    /* encoding name, as in SDP: "EVS" */
	const char *version; /* free text shown in the console */

	/* A new encoder or decoder for PCM at sample_rate Hz (8000, 16000,
	 * 32000 or 48000), in frames of sample_rate / 50 samples. NULL if
	 * the rate is not supported or on failure. */
	void *(*encoder_new)(uint32_t sample_rate);
	void *(*decoder_new)(uint32_t sample_rate);

	/* Encodes one frame. Writes the frame's bits into out (cap bytes,
	 * at least 320) and returns their number: 0 when there is nothing to
	 * send (DTX), -1 on error. *flags receives HYPERION_FRAME_IO for an
	 * AMR-WB IO frame. */
	int32_t (*encode)(void *enc, const int16_t *pcm, const struct hyperion_encode_params *params,
	                  uint8_t *out, uint32_t cap, uint32_t *flags);

	/* Decodes one frame of bits bits (frame may be NULL when flags has
	 * HYPERION_FRAME_LOST or HYPERION_FRAME_NODATA) into sample_rate / 50
	 * samples. Returns 0, or -1 on error. */
	int32_t (*decode)(void *dec, const uint8_t *frame, uint32_t bits, uint32_t flags, int16_t *pcm);

	void (*encoder_free)(void *enc);
	void (*decoder_free)(void *dec);
};

/* The plug-in's entry point. */
const struct hyperion_codec_v1 *hyperion_codec_v1(void);

#ifdef __cplusplus
}
#endif

#endif
