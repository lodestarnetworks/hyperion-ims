package codec

// G.722 (ITU-T G.722) at 64 kbit/s: 16 kHz wideband audio, split by a
// quadrature mirror filter into a low band coded with 6-bit ADPCM and a
// high band coded with 2-bit ADPCM, one byte per pair of samples. The RTP
// clock rate is 8000 (RFC 3551) although the audio is sampled at 16 kHz.

var (
	g722QMF  = [12]int32{3, -11, 12, 32, -210, 951, 3876, -805, 362, -156, 53, -11}
	g722Q6   = [32]int32{0, 35, 72, 110, 150, 190, 233, 276, 323, 370, 422, 473, 530, 587, 650, 714, 786, 858, 940, 1023, 1121, 1219, 1339, 1458, 1612, 1765, 1980, 2195, 2557, 2919, 0, 0}
	g722ILN  = [32]int32{0, 63, 62, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 0}
	g722ILP  = [32]int32{0, 61, 60, 59, 58, 57, 56, 55, 54, 53, 52, 51, 50, 49, 48, 47, 46, 45, 44, 43, 42, 41, 40, 39, 38, 37, 36, 35, 34, 33, 32, 0}
	g722WL   = [8]int32{-60, -30, 58, 172, 334, 538, 1198, 3042}
	g722RL42 = [16]int32{0, 7, 6, 5, 4, 3, 2, 1, 7, 6, 5, 4, 3, 2, 1, 0}
	g722ILB  = [32]int32{2048, 2093, 2139, 2186, 2233, 2282, 2332, 2383, 2435, 2489, 2543, 2599, 2656, 2714, 2774, 2834, 2896, 2960, 3025, 3091, 3158, 3228, 3298, 3371, 3444, 3520, 3597, 3676, 3756, 3838, 3922, 4008}
	g722QM4  = [16]int32{0, -20456, -12896, -8968, -6288, -4240, -2584, -1200, 20456, 12896, 8968, 6288, 4240, 2584, 1200, 0}
	g722QM2  = [4]int32{-7408, -1616, 7408, 1616}
	g722QM6  = [64]int32{-136, -136, -136, -136, -24808, -21904, -19008, -16704, -14984, -13512, -12280, -11192, -10232, -9360, -8576, -7856,
		-7192, -6576, -6000, -5456, -4944, -4464, -4008, -3576, -3168, -2776, -2400, -2032, -1688, -1360, -1040, -728,
		24808, 21904, 19008, 16704, 14984, 13512, 12280, 11192, 10232, 9360, 8576, 7856, 7192, 6576, 6000, 5456,
		4944, 4464, 4008, 3576, 3168, 2776, 2400, 2032, 1688, 1360, 1040, 728, 432, 136, -432, -136}
	g722IHN = [3]int32{0, 1, 0}
	g722IHP = [3]int32{0, 3, 2}
	g722WH  = [3]int32{0, -214, 798}
	g722RH2 = [4]int32{2, 1, 2, 1}
)

// g722Band is the adaptive predictor state of one sub-band.
type g722Band struct {
	s, sp, sz    int32
	r, a, ap, p  [3]int32
	d, b, bp, sg [7]int32
	nb, det      int32
}

func sat(v int32) int32 {
	if v > 32767 {
		return 32767
	}
	if v < -32768 {
		return -32768
	}
	return v
}

// update is block 4 of G.722: reconstruction and predictor adaptation.
func (b *g722Band) update(d int32) {
	// RECONS, PARREC
	b.d[0] = d
	b.r[0] = sat(b.s + d)
	b.p[0] = sat(b.sz + d)
	// UPPOL2
	for i := 0; i < 3; i++ {
		b.sg[i] = b.p[i] >> 15
	}
	wd1 := sat(b.a[1] << 2)
	wd2 := wd1
	if b.sg[0] == b.sg[1] {
		wd2 = -wd1
	}
	if wd2 > 32767 {
		wd2 = 32767
	}
	wd3 := int32(-128)
	if b.sg[0] == b.sg[2] {
		wd3 = 128
	}
	wd3 += wd2 >> 7
	wd3 += (b.a[2] * 32512) >> 15
	if wd3 > 12288 {
		wd3 = 12288
	} else if wd3 < -12288 {
		wd3 = -12288
	}
	b.ap[2] = wd3
	// UPPOL1
	b.sg[0] = b.p[0] >> 15
	b.sg[1] = b.p[1] >> 15
	wd1 = -192
	if b.sg[0] == b.sg[1] {
		wd1 = 192
	}
	wd2 = (b.a[1] * 32640) >> 15
	b.ap[1] = sat(wd1 + wd2)
	wd3 = sat(15360 - b.ap[2])
	if b.ap[1] > wd3 {
		b.ap[1] = wd3
	} else if b.ap[1] < -wd3 {
		b.ap[1] = -wd3
	}
	// UPZERO
	wd1 = 128
	if d == 0 {
		wd1 = 0
	}
	b.sg[0] = d >> 15
	for i := 1; i < 7; i++ {
		b.sg[i] = b.d[i] >> 15
		wd2 = -wd1
		if b.sg[i] == b.sg[0] {
			wd2 = wd1
		}
		wd3 = (b.b[i] * 32640) >> 15
		b.bp[i] = sat(wd2 + wd3)
	}
	// DELAYA
	for i := 6; i > 0; i-- {
		b.d[i] = b.d[i-1]
		b.b[i] = b.bp[i]
	}
	for i := 2; i > 0; i-- {
		b.r[i] = b.r[i-1]
		b.p[i] = b.p[i-1]
		b.a[i] = b.ap[i]
	}
	// FILTEP
	wd1 = sat(b.r[1] + b.r[1])
	wd1 = (b.a[1] * wd1) >> 15
	wd2 = sat(b.r[2] + b.r[2])
	wd2 = (b.a[2] * wd2) >> 15
	b.sp = sat(wd1 + wd2)
	// FILTEZ
	b.sz = 0
	for i := 6; i > 0; i-- {
		wd1 = sat(b.d[i] + b.d[i])
		b.sz += (b.b[i] * wd1) >> 15
	}
	b.sz = sat(b.sz)
	// PREDIC
	b.s = sat(b.sp + b.sz)
}

// scaleLow and scaleHigh are blocks 3L and 3H: log scale factor adaptation.
func (b *g722Band) scaleLow(il4 int32) {
	nb := (b.nb*127)>>7 + g722WL[il4]
	if nb < 0 {
		nb = 0
	} else if nb > 18432 {
		nb = 18432
	}
	b.nb = nb
	b.det = scale(nb, 8)
}

func (b *g722Band) scaleHigh(ih2 int32) {
	nb := (b.nb*127)>>7 + g722WH[ih2]
	if nb < 0 {
		nb = 0
	} else if nb > 22528 {
		nb = 22528
	}
	b.nb = nb
	b.det = scale(nb, 10)
}

func scale(nb, shift int32) int32 {
	wd1 := (nb >> 6) & 31
	wd2 := shift - (nb >> 11)
	var wd3 int32
	if wd2 < 0 {
		wd3 = g722ILB[wd1] << uint(-wd2)
	} else {
		wd3 = g722ILB[wd1] >> uint(wd2)
	}
	return wd3 << 2
}

type g722 struct {
	enc, dec [2]g722Band
	encX     [24]int32 // transmit QMF delay line
	decX     [24]int32 // receive QMF delay line
}

func newG722() *g722 {
	g := &g722{}
	g.enc[0].det, g.enc[1].det = 32, 8
	g.dec[0].det, g.dec[1].det = 32, 8
	return g
}

func (g *g722) SampleRate() int   { return 16000 }
func (g *g722) FrameSamples() int { return 2 }
func (g *g722) Close()            {}

// Encode codes pairs of 16 kHz samples into bytes.
func (g *g722) Encode(pcm []int16) ([]byte, error) {
	out := make([]byte, 0, len(pcm)/2)
	lo, hi := &g.enc[0], &g.enc[1]
	for j := 0; j+1 < len(pcm); j += 2 {
		// Transmit QMF: two samples in, one low and one high band sample out.
		copy(g.encX[:22], g.encX[2:])
		g.encX[22], g.encX[23] = int32(pcm[j]), int32(pcm[j+1])
		var sumEven, sumOdd int32
		for i := 0; i < 12; i++ {
			sumOdd += g.encX[2*i] * g722QMF[i]
			sumEven += g.encX[2*i+1] * g722QMF[11-i]
		}
		xlow := (sumEven + sumOdd) >> 14
		xhigh := (sumEven - sumOdd) >> 14

		// Low band: SUBTRA, QUANTL
		el := sat(xlow - lo.s)
		wd := el
		if el < 0 {
			wd = -(el + 1)
		}
		i := 1
		for ; i < 30; i++ {
			if wd < (g722Q6[i]*lo.det)>>12 {
				break
			}
		}
		ilow := g722ILP[i]
		if el < 0 {
			ilow = g722ILN[i]
		}
		// INVQAL, LOGSCL, SCALEL, then adaptation
		ril := ilow >> 2
		dlow := (lo.det * g722QM4[ril]) >> 15
		lo.scaleLow(g722RL42[ril])
		lo.update(dlow)

		// High band: SUBTRA, QUANTH
		eh := sat(xhigh - hi.s)
		wd = eh
		if eh < 0 {
			wd = -(eh + 1)
		}
		mih := int32(1)
		if wd >= (564*hi.det)>>12 {
			mih = 2
		}
		ihigh := g722IHP[mih]
		if eh < 0 {
			ihigh = g722IHN[mih]
		}
		dhigh := (hi.det * g722QM2[ihigh]) >> 15
		hi.scaleHigh(g722RH2[ihigh])
		hi.update(dhigh)

		out = append(out, byte(ihigh<<6|ilow))
	}
	return out, nil
}

// Decode turns bytes into pairs of 16 kHz samples.
func (g *g722) Decode(p []byte, out []int16) ([]int16, error) {
	lo, hi := &g.dec[0], &g.dec[1]
	for _, code := range p {
		ilow := int32(code & 0x3F)
		ihigh := int32(code>>6) & 3

		// Low band: INVQBL with the 6-bit quantizer, RECONS, LIMIT.
		rlow := lo.s + (lo.det*g722QM6[ilow])>>15
		if rlow > 16383 {
			rlow = 16383
		} else if rlow < -16384 {
			rlow = -16384
		}
		// INVQAL (4-bit) drives the adaptation, as in the encoder.
		ril := ilow >> 2
		dlow := (lo.det * g722QM4[ril]) >> 15
		lo.scaleLow(g722RL42[ril])
		lo.update(dlow)

		// High band: INVQAH, RECONS, LIMIT.
		dhigh := (hi.det * g722QM2[ihigh]) >> 15
		rhigh := dhigh + hi.s
		if rhigh > 16383 {
			rhigh = 16383
		} else if rhigh < -16384 {
			rhigh = -16384
		}
		hi.scaleHigh(g722RH2[ihigh])
		hi.update(dhigh)

		// Receive QMF: one low and one high band sample in, two out.
		copy(g.decX[:22], g.decX[2:])
		g.decX[22], g.decX[23] = rlow+rhigh, rlow-rhigh
		var xout1, xout2 int32
		for i := 0; i < 12; i++ {
			xout2 += g.decX[2*i] * g722QMF[i]
			xout1 += g.decX[2*i+1] * g722QMF[11-i]
		}
		out = append(out, clamp16(xout1>>11), clamp16(xout2>>11))
	}
	return out, nil
}
