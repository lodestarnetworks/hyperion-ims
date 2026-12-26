package media

// What a party sends to a relay port. Only media is relayed, and only
// what looks like media for the stream teaches the relay where a party is
// (latching): anything else would have the relay send what a party likes,
// from the relay's address, to whatever the other party's SDP names, or
// point the party's media at whoever sent it.

// Kinds of datagram (RFC 7983 tells RTP, RTCP, STUN, DTLS and ZRTP apart).
const (
	notMedia  = iota
	mediaRTP  // RTP version 2
	mediaRTCP // RTCP version 2 (RFC 5761 packet types 192-223)
	mediaZRTP // phones agreeing their keys end to end (RFC 6189)
	// mediaUDPTL is T.38 fax (UDPTL) on a fax stream.
	mediaUDPTL
	// mediaCheck is STUN or DTLS on a stream that does not use them
	// (keepalives, a party's connectivity checks): it shows where the
	// party is, and is not relayed.
	mediaCheck
)

// kindOf tells what a datagram is; fax says the stream carries T.38, and
// faxTLS that it carries it in DTLS (RFC 7345), whose records are then the
// fax itself. On a fax stream UDPTL comes first: a sequence number from
// 0x8000 on makes its first octet look like RTP's.
func kindOf(p []byte, fax, faxTLS bool) int {
	switch {
	case fax && udptlFramed(p):
		return mediaUDPTL
	case fax && faxTLS && isDTLS(p):
		return mediaUDPTL
	case isRTP(p):
		return mediaRTP
	case isRTCP(p):
		return mediaRTCP
	case isZRTP(p):
		return mediaZRTP
	case isSTUN(p), isDTLS(p):
		return mediaCheck
	}
	return notMedia
}

// isDTLS recognises a DTLS record (RFC 7983: first octet 20 to 63).
func isDTLS(p []byte) bool {
	return len(p) >= 13 && p[0] >= 20 && p[0] <= 63
}

// udptlFramed reports whether a datagram is framed as UDPTL (ITU-T T.38
// §9.1, ASN.1 aligned PER): a 16-bit sequence number, the primary IFP
// packet as a length-prefixed open type, then the error recovery, either
// secondary IFP packets (a count, then each length-prefixed) or FEC
// information (fec-npackets as a one-octet INTEGER, then the FEC
// entries, counted and length-prefixed), ending exactly where the
// datagram ends. Decoders such as spandsp's hold packets to the same
// rules. A datagram that stops after the primary IFP is taken too (some
// decoders accept it); nothing else may follow it.
func udptlFramed(p []byte) bool {
	off := 2
	n, ok := perLength(p, &off)
	if !ok || n == 0 || n > len(p)-off {
		return false
	}
	off += n
	if off == len(p) {
		return true
	}
	choice := p[off]
	off++
	if choice&0x80 != 0 {
		// fec-info: fec-npackets is an INTEGER of one octet.
		if len(p)-off < 2 || p[off] != 1 {
			return false
		}
		off += 2
	}
	count, ok := perLength(p, &off)
	if !ok {
		return false
	}
	for range count {
		l, ok := perLength(p, &off)
		if !ok || l > len(p)-off {
			return false
		}
		off += l
	}
	return off == len(p)
}

// perLength reads an aligned PER length determinant at *off: one octet
// below 128, or two (10 and fourteen bits). Fragmented lengths (16384 and
// more) never fit a datagram and are refused.
func perLength(p []byte, off *int) (int, bool) {
	i := *off
	switch {
	case i >= len(p):
		return 0, false
	case p[i]&0x80 == 0:
		*off = i + 1
		return int(p[i]), true
	case p[i]&0xC0 == 0x80 && i+1 < len(p):
		*off = i + 2
		return int(p[i]&0x3F)<<8 | int(p[i+1]), true
	}
	return 0, false
}
