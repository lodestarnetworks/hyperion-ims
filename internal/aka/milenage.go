package aka

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

// Milenage implements TS 35.206 with the standard rotation constants. It is
// used by the UE simulator and the self-test; CSCFs get vectors from the HSS.
type Milenage struct {
	block cipher.Block
	opc   [16]byte
}

var (
	milenageR = [5]int{64, 0, 32, 64, 96}
	milenageC = [5][16]byte{{}, {15: 1}, {15: 2}, {15: 4}, {15: 8}}
)

// ErrKeyLength reports a key of the wrong size.
var ErrKeyLength = errors.New("aka: MILENAGE requires 128-bit K and OP/OPc")

// NewMilenage creates a MILENAGE instance. op is OPc when isOPc is set.
func NewMilenage(k, op []byte, isOPc bool) (*Milenage, error) {
	if len(k) != 16 || len(op) != 16 {
		return nil, ErrKeyLength
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	m := &Milenage{block: b}
	if isOPc {
		copy(m.opc[:], op)
	} else {
		b.Encrypt(m.opc[:], op)
		for i := range m.opc {
			m.opc[i] ^= op[i]
		}
	}
	return m, nil
}

func (m *Milenage) temp(rand []byte) (t [16]byte) {
	for i := range t {
		t[i] = rand[i] ^ m.opc[i]
	}
	m.block.Encrypt(t[:], t[:])
	return t
}

func rot(x [16]byte, r int) (y [16]byte) {
	byteShift, bitShift := r/8, uint(r%8)
	for j := 0; j < 16; j++ {
		hi := x[(j+byteShift)%16]
		if bitShift == 0 {
			y[j] = hi
			continue
		}
		lo := x[(j+byteShift+1)%16]
		y[j] = hi<<bitShift | lo>>(8-bitShift)
	}
	return y
}

func (m *Milenage) out(t [16]byte, i int) (o [16]byte) {
	var x [16]byte
	for j := range x {
		x[j] = t[j] ^ m.opc[j]
	}
	in := rot(x, milenageR[i])
	for j := range in {
		in[j] ^= milenageC[i][j]
	}
	m.block.Encrypt(o[:], in[:])
	for j := range o {
		o[j] ^= m.opc[j]
	}
	return o
}

func (m *Milenage) f1out(rand, sqn, amf []byte) [16]byte {
	t := m.temp(rand)
	var in1 [16]byte
	copy(in1[0:6], sqn)
	copy(in1[6:8], amf)
	copy(in1[8:14], sqn)
	copy(in1[14:16], amf)
	var x [16]byte
	for i := range x {
		x[i] = in1[i] ^ m.opc[i]
	}
	r := rot(x, milenageR[0])
	var in [16]byte
	for i := range in {
		in[i] = t[i] ^ r[i] ^ milenageC[0][i]
	}
	var o [16]byte
	m.block.Encrypt(o[:], in[:])
	for i := range o {
		o[i] ^= m.opc[i]
	}
	return o
}

// F1 returns MAC-A.
func (m *Milenage) F1(rand, sqn, amf []byte) []byte {
	o := m.f1out(rand, sqn, amf)
	return append([]byte(nil), o[0:8]...)
}

// F1Star returns MAC-S.
func (m *Milenage) F1Star(rand, sqn, amf []byte) []byte {
	o := m.f1out(rand, sqn, amf)
	return append([]byte(nil), o[8:16]...)
}

// F2345 returns RES, CK, IK and AK.
func (m *Milenage) F2345(rand []byte) (res, ck, ik, ak []byte) {
	t := m.temp(rand)
	o2, o3, o4 := m.out(t, 1), m.out(t, 2), m.out(t, 3)
	return append([]byte(nil), o2[8:16]...), o3[:], o4[:], append([]byte(nil), o2[0:6]...)
}

// F5Star returns AK*.
func (m *Milenage) F5Star(rand []byte) []byte {
	o5 := m.out(m.temp(rand), 4)
	return append([]byte(nil), o5[0:6]...)
}
