package fax

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// ---------------------------------------------------------------- SDP

// T38Params are the T.38 session parameters of an m=image udptl t38
// stream (T.38 Annex D).
type T38Params struct {
	Version        int    `json:"version"`
	MaxBitRate     int    `json:"max_bit_rate"`
	RateManagement string `json:"rate_management"` // transferredTCF (UDP) or localTCF
	MaxBuffer      int    `json:"max_buffer"`
	MaxDatagram    int    `json:"max_datagram"`
	EC             string `json:"error_correction"` // t38UDPRedundancy, t38UDPFEC or t38UDPNoEC
}

// DefaultT38 is what Hyperion offers.
func DefaultT38() T38Params {
	return T38Params{Version: 0, MaxBitRate: 14400, RateManagement: "transferredTCF", MaxBuffer: 2000, MaxDatagram: 400, EC: "t38UDPRedundancy"}
}

// ImageMedia finds a session's T.38 stream with a non-zero port.
func ImageMedia(s *sdp.Session) *sdp.Media {
	for _, m := range s.Media {
		if m.Type == "image" && m.Port != 0 && strings.EqualFold(m.Proto, "udptl") {
			for _, f := range m.Formats {
				if strings.EqualFold(f, "t38") {
					return m
				}
			}
		}
	}
	return nil
}

// ParseT38 reads the parameters of an m=image stream (missing ones take
// T.38's defaults).
func ParseT38(m *sdp.Media) T38Params {
	p := T38Params{Version: 0, MaxBitRate: 14400, RateManagement: "transferredTCF", MaxBuffer: 2000, MaxDatagram: 400, EC: "t38UDPRedundancy"}
	num := func(name string, into *int) {
		for _, l := range m.Lines {
			if l.Type != 'a' {
				continue
			}
			k, v, _ := strings.Cut(l.Value, ":")
			if strings.EqualFold(k, name) {
				if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
					*into = n
				}
			}
		}
	}
	str := func(name string, into *string) {
		for _, l := range m.Lines {
			if l.Type != 'a' {
				continue
			}
			k, v, _ := strings.Cut(l.Value, ":")
			if strings.EqualFold(k, name) {
				*into = strings.TrimSpace(v)
			}
		}
	}
	num("T38FaxVersion", &p.Version)
	num("T38MaxBitRate", &p.MaxBitRate)
	num("T38FaxMaxBuffer", &p.MaxBuffer)
	num("T38FaxMaxDatagram", &p.MaxDatagram)
	str("T38FaxRateManagement", &p.RateManagement)
	str("T38FaxUdpEC", &p.EC)
	return p
}

// Answer negotiates an offer against ours: the lower version and rate,
// the offer's rate management, and redundancy unless the offer has none.
func (offer T38Params) Answer(ours T38Params) T38Params {
	a := ours
	a.Version = min(offer.Version, ours.Version)
	if offer.MaxBitRate > 0 {
		a.MaxBitRate = min(offer.MaxBitRate, ours.MaxBitRate)
	}
	if offer.RateManagement != "" {
		a.RateManagement = offer.RateManagement
	}
	switch offer.EC {
	case "t38UDPNoEC":
		a.EC = "t38UDPNoEC"
	default:
		a.EC = "t38UDPRedundancy"
	}
	return a
}

// MediaSection writes the m=image section (with its c= line when addr is
// given).
func (p T38Params) MediaSection(port int, addr string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "m=image %d udptl t38\r\n", port)
	if addr != "" {
		ipv := "IP4"
		if strings.Contains(addr, ":") {
			ipv = "IP6"
		}
		fmt.Fprintf(&b, "c=IN %s %s\r\n", ipv, addr)
	}
	fmt.Fprintf(&b, "a=T38FaxVersion:%d\r\na=T38MaxBitRate:%d\r\na=T38FaxRateManagement:%s\r\na=T38FaxMaxBuffer:%d\r\na=T38FaxMaxDatagram:%d\r\na=T38FaxUdpEC:%s\r\n",
		p.Version, p.MaxBitRate, p.RateManagement, p.MaxBuffer, p.MaxDatagram, p.EC)
	return b.String()
}

// ---------------------------------------------------------------- UDPTL

// udptl packs IFP packets into UDPTL datagrams (T.38 §9.1, ASN.1 PER)
// with redundancy, and unpacks them, recovering lost packets from the
// redundancy that later ones carry.
type udptl struct {
	mu          sync.Mutex
	seq         uint16
	sent        [][]byte // recent IFPs, newest last
	redundancy  int
	maxDatagram int
	rxNext      int // -1 before the first packet
	// A run of packets that jump away from rxNext: how many have come in
	// a row, the first, and the number the next must have to extend it.
	jumps               int
	jumpFirst, jumpNext uint16
}

// A packet seqWindow or more from the expected sequence number is a jump:
// its sender started its numbering again or lost a long run of packets,
// or it is not the peer's at all. The stream follows a jump only once
// resyncAfter packets have come in a row, each following the last, so a
// stray or forged datagram cannot move it.
const (
	seqWindow   = 64
	resyncAfter = 3
)

type ifpPacket struct {
	seq  uint16
	data []byte
}

func newUDPTL(redundancy, maxDatagram int) *udptl {
	if maxDatagram < 64 {
		maxDatagram = 400
	}
	return &udptl{redundancy: redundancy, maxDatagram: maxDatagram, rxNext: -1}
}

var errUDPTL = errors.New("fax: malformed UDPTL packet")

func appendLen(b []byte, n int) []byte {
	if n < 128 {
		return append(b, byte(n))
	}
	return append(b, byte(0x80|n>>8), byte(n))
}

func readLen(p []byte) (n, used int, err error) {
	if len(p) < 1 {
		return 0, 0, errUDPTL
	}
	switch {
	case p[0]&0x80 == 0:
		return int(p[0]), 1, nil
	case p[0]&0xC0 == 0x80 && len(p) >= 2:
		return int(p[0]&0x3F)<<8 | int(p[1]), 2, nil
	}
	return 0, 0, errUDPTL // fragmented lengths: never needed for IFPs
}

func lenSize(n int) int {
	if n < 128 {
		return 1
	}
	return 2
}

// pack wraps one IFP packet.
func (u *udptl) pack(ifp []byte) []byte {
	u.mu.Lock()
	defer u.mu.Unlock()
	b := make([]byte, 0, 2+lenSize(len(ifp))+len(ifp)+2+u.redundancy*(len(ifp)+2))
	b = binary.BigEndian.AppendUint16(b, u.seq)
	u.seq++
	b = appendLen(b, len(ifp))
	b = append(b, ifp...)
	// Error recovery: secondary IFP packets, newest first, as many as fit.
	n := min(u.redundancy, len(u.sent))
	size := len(b) + 2
	for i := 0; i < n; i++ {
		p := u.sent[len(u.sent)-1-i]
		if size+lenSize(len(p))+len(p) > u.maxDatagram {
			n = i
			break
		}
		size += lenSize(len(p)) + len(p)
	}
	b = append(b, 0x00)
	b = appendLen(b, n)
	for i := 0; i < n; i++ {
		p := u.sent[len(u.sent)-1-i]
		b = appendLen(b, len(p))
		b = append(b, p...)
	}
	if u.redundancy > 0 {
		u.sent = append(u.sent, append([]byte(nil), ifp...))
		if len(u.sent) > u.redundancy {
			u.sent = u.sent[len(u.sent)-u.redundancy:]
		}
	}
	return b
}

// unpack reads a datagram and returns the IFP packets to process, in
// order: any lost ones the redundancy recovers, then the primary.
// Duplicates and late packets return nothing.
func (u *udptl) unpack(p []byte) ([]ifpPacket, error) {
	if len(p) < 3 {
		return nil, errUDPTL
	}
	seq := binary.BigEndian.Uint16(p)
	off := 2
	n, k, err := readLen(p[off:])
	if err != nil || off+k+n > len(p) {
		return nil, errUDPTL
	}
	off += k
	primary := append([]byte(nil), p[off:off+n]...)
	off += n
	var secondary [][]byte
	if off < len(p) && p[off]&0x80 == 0 {
		off++
		cnt, k, err := readLen(p[off:])
		if err == nil {
			off += k
			for i := 0; i < cnt; i++ {
				l, k, err := readLen(p[off:])
				if err != nil || off+k+l > len(p) {
					break
				}
				off += k
				secondary = append(secondary, p[off:off+l])
				off += l
			}
		}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []ifpPacket
	if u.rxNext >= 0 {
		gap := int(int16(seq - uint16(u.rxNext)))
		switch {
		case gap < 0 && gap > -seqWindow:
			return nil, nil // late, or a duplicate
		case gap < 0 || gap >= seqWindow:
			if u.jumps > 0 && seq == u.jumpNext {
				u.jumps++
			} else {
				u.jumps, u.jumpFirst = 1, seq
			}
			u.jumpNext = seq + 1
			if u.jumps < resyncAfter {
				return nil, nil
			}
			// Follow the new numbering from the run's first packet,
			// recovering those before this one from its redundancy.
			u.rxNext = int(u.jumpFirst)
		}
		u.jumps = 0
		// Fewer than seqWindow packets are missing here.
		for s := uint16(u.rxNext); s != seq; s++ {
			if idx := int(seq-s) - 1; idx < len(secondary) {
				out = append(out, ifpPacket{seq: s, data: append([]byte(nil), secondary[idx]...)})
			}
		}
	}
	out = append(out, ifpPacket{seq: seq, data: primary})
	u.rxNext = int(seq + 1)
	return out, nil
}
