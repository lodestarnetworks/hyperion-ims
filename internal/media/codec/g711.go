package codec

// G.711 (ITU-T G.711): A-law (PCMA) and mu-law (PCMU), 8 kHz, one byte per
// sample. Encoding and decoding use tables built once.

var (
	alawDec, ulawDec [256]int16
	alawEnc, ulawEnc [65536]byte
)

func init() {
	for i := 0; i < 256; i++ {
		alawDec[i] = alawToLinear(byte(i))
		ulawDec[i] = ulawToLinear(byte(i))
	}
	for i := 0; i < 65536; i++ {
		s := int(int16(uint16(i)))
		alawEnc[i] = linearToAlaw(s)
		ulawEnc[i] = linearToUlaw(s)
	}
}

var segAEnd = [8]int{0x1F, 0x3F, 0x7F, 0xFF, 0x1FF, 0x3FF, 0x7FF, 0xFFF}
var segUEnd = [8]int{0x3F, 0x7F, 0xFF, 0x1FF, 0x3FF, 0x7FF, 0xFFF, 0x1FFF}

func segment(v int, table [8]int) int {
	for i, end := range table {
		if v <= end {
			return i
		}
	}
	return 8
}

func linearToAlaw(pcm int) byte {
	var mask byte
	pcm >>= 3
	if pcm >= 0 {
		mask = 0xD5
	} else {
		mask = 0x55
		pcm = -pcm - 1
	}
	seg := segment(pcm, segAEnd)
	if seg >= 8 {
		return 0x7F ^ mask
	}
	aval := byte(seg << 4)
	if seg < 2 {
		aval |= byte(pcm>>1) & 0x0F
	} else {
		aval |= byte(pcm>>uint(seg)) & 0x0F
	}
	return aval ^ mask
}

func alawToLinear(a byte) int16 {
	a ^= 0x55
	t := int(a&0x0F) << 4
	switch seg := int(a&0x70) >> 4; seg {
	case 0:
		t += 8
	case 1:
		t += 0x108
	default:
		t += 0x108
		t <<= uint(seg - 1)
	}
	if a&0x80 != 0 {
		return int16(t)
	}
	return int16(-t)
}

func linearToUlaw(pcm int) byte {
	const bias, clip = 0x84, 8159
	var mask byte
	pcm >>= 2
	if pcm < 0 {
		pcm = -pcm
		mask = 0x7F
	} else {
		mask = 0xFF
	}
	if pcm > clip {
		pcm = clip
	}
	pcm += bias >> 2
	seg := segment(pcm, segUEnd)
	if seg >= 8 {
		return 0x7F ^ mask
	}
	return (byte(seg<<4) | byte(pcm>>uint(seg+1))&0x0F) ^ mask
}

func ulawToLinear(u byte) int16 {
	const bias = 0x84
	u = ^u
	t := (int(u&0x0F) << 3) + bias
	t <<= uint(u&0x70) >> 4
	if u&0x80 != 0 {
		return int16(bias - t)
	}
	return int16(t - bias)
}

type g711 struct{ alaw bool }

func (g *g711) SampleRate() int   { return 8000 }
func (g *g711) FrameSamples() int { return 80 } // 10 ms: any ptime that is a multiple works
func (g *g711) Close()            {}

func (g *g711) Decode(p []byte, out []int16) ([]int16, error) {
	table := &ulawDec
	if g.alaw {
		table = &alawDec
	}
	for _, b := range p {
		out = append(out, table[b])
	}
	return out, nil
}

func (g *g711) Encode(pcm []int16) ([]byte, error) {
	table := &ulawEnc
	if g.alaw {
		table = &alawEnc
	}
	out := make([]byte, len(pcm))
	for i, s := range pcm {
		out[i] = table[uint16(s)]
	}
	return out, nil
}
