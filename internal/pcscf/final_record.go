package pcscf

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// The last record of a completed leg used to repeat the Call-ID, the full
// key and a hex-encoded generation inside an encrypted, base64-encoded item.
// A compact record preserves the entire identity and both timestamps. The
// seal, associated data and validation in KeepLeg are identical to JSON.
//
// Layout: NUL, 'L', version, two big-endian int64s (tenure, answer in
// nanoseconds), 16 generation bytes, byte-counted address and leg suffix,
// then the Call-ID. No prefix of a JSON record begins with NUL.
const compactLegHeader = "\x00L\x01"

func (r legRecord) compactFinal() ([]byte, bool) {
	t := r.Audio
	if r.Version != 1 || r.Leg != nil || t == nil || !t.ValidIncarnation() || !t.Addr.IsValid() || t.Addr.Zone() != "" {
		return nil, false
	}
	side, ok := strings.CutPrefix(t.Key, calls.Key("pcscf", t.CallID, ""))
	ns := r.Answered.UnixNano()
	if !ok || len(side) == 0 || len(side) > 255 || strings.Contains(side, "|") || t.CallID == "" || !utf8.ValidString(t.Key) || !time.Unix(0, ns).Equal(r.Answered) {
		return nil, false
	}
	out := make([]byte, 0, 53+len(side)+len(t.CallID))
	out = append(out, compactLegHeader...)
	out = binary.BigEndian.AppendUint64(out, uint64(r.Since))
	out = binary.BigEndian.AppendUint64(out, uint64(ns))
	out, err := hex.AppendDecode(out, []byte(t.Incarnation))
	if err != nil {
		return nil, false
	}
	ip := t.Addr.AsSlice()
	out = append(out, byte(len(ip)))
	out = append(out, ip...)
	out = append(out, byte(len(side)))
	out = append(out, side...)
	return append(out, t.CallID...), true
}

func readLegRecord(data []byte, r *legRecord) error {
	if len(data) == 0 || data[0] != 0 {
		return json.Unmarshal(data, r)
	}
	invalid := errors.New("not a compact final leg record")
	if len(data) < 36 || string(data[:3]) != compactLegHeader {
		return invalid
	}
	n := int(data[35])
	if n != 4 && n != 16 || len(data) < 37+n {
		return invalid
	}
	addr, ok := netip.AddrFromSlice(data[36 : 36+n])
	rest := data[36+n:]
	size := int(rest[0])
	if !ok || size == 0 || len(rest) <= 1+size || !utf8.Valid(rest[1:1+size]) || !utf8.Valid(rest[1+size:]) {
		return invalid
	}
	id := string(rest[1+size:])
	t := &media.SessionToken{Key: calls.Key("pcscf", id, string(rest[1:1+size])), CallID: id, Incarnation: hex.EncodeToString(data[19:35]), Addr: addr}
	*r = legRecord{Version: 1, Since: int64(binary.BigEndian.Uint64(data[3:11])), Answered: time.Unix(0, int64(binary.BigEndian.Uint64(data[11:19]))).UTC(), Audio: t}
	return nil
}

// ExpandFinalLeg returns the full JSON form for an older peer.
func ExpandFinalLeg(data []byte) ([]byte, error) {
	var r legRecord
	if err := readLegRecord(data, &r); err != nil {
		return nil, err
	}
	return json.Marshal(r)
}
