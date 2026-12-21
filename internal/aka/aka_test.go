package aka

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func hx(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// TS 35.207 test set 1.
func TestMilenageTestSet1(t *testing.T) {
	m, err := NewMilenage(hx("465b5ce8b199b49faa5f0a2ee238a6bc"), hx("cdc202d5123e20f62b6d676ac72cb318"), false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m.opc[:], hx("cd63cb71954a9f4e48a5994e37a02baf")) {
		t.Fatalf("OPc %x", m.opc)
	}
	rand, sqn, amf := hx("23553cbe9637a89d218ae64dae47bf35"), hx("ff9bb4d0b607"), hx("b9b9")
	if got := m.F1(rand, sqn, amf); !bytes.Equal(got, hx("4a9ffac354dfafb3")) {
		t.Fatalf("f1 %x", got)
	}
	if got := m.F1Star(rand, sqn, amf); !bytes.Equal(got, hx("01cfaf9ec4e871e9")) {
		t.Fatalf("f1* %x", got)
	}
	res, ck, ik, ak := m.F2345(rand)
	for name, pair := range map[string][2][]byte{
		"res": {res, hx("a54211d5e3ba50bf")}, "ck": {ck, hx("b40ba9a3c58b2a05bbf0d987b21bf8cb")},
		"ik": {ik, hx("f769bcd751044604127672711c6d3441")}, "ak": {ak, hx("aa689c648370")},
		"ak*": {m.F5Star(rand), hx("451e8beca43b")},
	} {
		if !bytes.Equal(pair[0], pair[1]) {
			t.Errorf("%s = %x, want %x", name, pair[0], pair[1])
		}
	}
}

// autn builds an AUTN as an HSS would.
func autn(m *Milenage, rand, sqn, amf []byte) []byte {
	_, _, _, ak := m.F2345(rand)
	out := make([]byte, 0, 16)
	for i := 0; i < 6; i++ {
		out = append(out, sqn[i]^ak[i])
	}
	out = append(out, amf...)
	return append(out, m.F1(rand, sqn, amf)...)
}

func TestDigestAKARoundTrip(t *testing.T) {
	m, _ := NewMilenage(hx("465b5ce8b199b49faa5f0a2ee238a6bc"), hx("cd63cb71954a9f4e48a5994e37a02baf"), true)
	rand := hx("23553cbe9637a89d218ae64dae47bf35")
	a := autn(m, rand, hx("000000000021"), hx("8000"))
	nonce := Nonce(append(append([]byte(nil), rand...), a...))
	ue := &UE{M: m}
	res, ck, ik, _, err := ue.Answer(rand, a)
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []string{AKAv1MD5, AKAv2MD5} {
		cred := sip.Auth{Scheme: "Digest"}
		cred.Set("username", "999700000000001@ims.mnc070.mcc999.3gppnetwork.org", true)
		cred.Set("realm", "ims.mnc070.mcc999.3gppnetwork.org", true)
		cred.Set("nonce", nonce, true)
		cred.Set("uri", "sip:ims.mnc070.mcc999.3gppnetwork.org", true)
		cred.Set("qop", "auth", false)
		cred.Set("nc", "00000001", false)
		cred.Set("cnonce", "0a4f113b", true)
		cred.Set("algorithm", alg, false)
		h := sip.DigestHash(alg)
		ha1 := sip.DigestHA1(h, cred.Get("username"), cred.Get("realm"), Password(alg, res, ik, ck))
		cred.Set("response", sip.DigestResponse(h, ha1, "REGISTER", cred.Get("uri"), nonce, "00000001", "0a4f113b", "auth", nil), true)
		parsed, _ := sip.ParseAuth(cred.String())
		if !Verify(&parsed, "REGISTER", nil, alg, Password(alg, res, ik, ck), "") {
			t.Fatalf("%s: valid response rejected", alg)
		}
		if Verify(&parsed, "REGISTER", nil, alg, Password(alg, hx("0000000000000000"), ik, ck), "") {
			t.Fatalf("%s: wrong RES accepted", alg)
		}
	}
	// Replay of the same SQN is a synchronisation failure with a valid AUTS.
	_, _, _, auts, err := ue.Answer(rand, a)
	if err != ErrSyncFail || len(auts) != 14 {
		t.Fatalf("expected sync failure, got %v", err)
	}
	cred := sip.Auth{Scheme: "Digest"}
	cred.Set("nonce", nonce, true)
	cred.Set("auts", base64.StdEncoding.EncodeToString(auts), true)
	rs, err := ResyncData(&cred)
	if err != nil || len(rs) != 30 {
		t.Fatalf("resync data %x %v", rs, err)
	}
	akStar := m.F5Star(rand)
	sqnms := make([]byte, 6)
	for i := range sqnms {
		sqnms[i] = auts[i] ^ akStar[i]
	}
	if !bytes.Equal(m.F1Star(rand, sqnms, []byte{0, 0}), auts[6:]) || !bytes.Equal(sqnms, hx("000000000021")) {
		t.Fatalf("AUTS does not verify: sqnms %x", sqnms)
	}
	// Tampered AUTN is rejected.
	bad := append([]byte(nil), a...)
	bad[15] ^= 1
	if _, _, _, _, err := (&UE{M: m}).Answer(rand, bad); err != ErrMAC {
		t.Fatalf("tampered AUTN: %v", err)
	}
}
