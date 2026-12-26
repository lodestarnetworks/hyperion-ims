package sms

import (
	"errors"
	"time"
)

// RP message types (TS 24.011 §8.2.2), by direction.
const (
	RPDataMS   = 0 // RP-DATA, handset to network
	RPDataNet  = 1 // RP-DATA, network to handset
	RPAckMS    = 2
	RPAckNet   = 3
	RPErrorMS  = 4
	RPErrorNet = 5
	RPSMMA     = 6 // memory available again (handset to network)
)

// RP-Cause values (TS 24.011 §8.2.5.4, table 8.4).
const (
	CauseUnassignedNumber   = 1
	CauseBarred             = 10
	CauseTransferRejected   = 21
	CauseMemoryExceeded     = 22
	CauseDestinationDown    = 27
	CauseUnknownSubscriber  = 30
	CauseNetworkOutOfOrder  = 38
	CauseTemporaryFailure   = 41
	CauseCongestion         = 42
	CauseNotSubscribed      = 50
	CauseNotImplemented     = 69
	CauseInvalidReference   = 81
	CauseSemanticsIncorrect = 95
	CauseInvalidMandatory   = 96
	CauseProtocolError      = 111
)

// rpUserData is the element identifier of RP-User-Data in RP-ACK and
// RP-ERROR (TS 24.011 §8.2.5.3).
const rpUserData = 0x41

// RP is a relay layer message: the body of a SIP MESSAGE of type
// application/vnd.3gpp.sms (TS 24.341 §7.3).
type RP struct {
	Type byte
	Ref  byte
	// OA and DA are RP-DATA's originator and destination addresses: a
	// handset's RP-DATA names the service centre in DA, the network's
	// names it in OA.
	OA, DA *Address
	// Cause and Diagnostic belong to RP-ERROR.
	Cause      byte
	Diagnostic []byte
	// UserData is the TPDU: mandatory in RP-DATA, optional in RP-ACK and
	// RP-ERROR.
	UserData []byte
}

var errRP = errors.New("sms: malformed RP message")

// ParseRP decodes a relay layer message.
func ParseRP(b []byte) (*RP, error) {
	if len(b) < 2 {
		return nil, errShort
	}
	r := &RP{Type: b[0] & 7, Ref: b[1]}
	rest := b[2:]
	switch r.Type {
	case RPDataMS, RPDataNet:
		oa, n, err := parseRPAddress(rest)
		if err != nil {
			return nil, err
		}
		rest = rest[n:]
		da, n, err := parseRPAddress(rest)
		if err != nil {
			return nil, err
		}
		rest = rest[n:]
		if len(rest) < 1 || len(rest) < 1+int(rest[0]) || rest[0] == 0 {
			return nil, errRP
		}
		r.OA, r.DA, r.UserData = oa, da, rest[1:1+int(rest[0])]
	case RPAckMS, RPAckNet:
		ud, err := optionalUserData(rest)
		if err != nil {
			return nil, err
		}
		r.UserData = ud
	case RPErrorMS, RPErrorNet:
		if len(rest) < 2 || rest[0] < 1 || len(rest) < 1+int(rest[0]) {
			return nil, errRP
		}
		r.Cause = rest[1] & 0x7F
		r.Diagnostic = rest[2 : 1+int(rest[0])]
		ud, err := optionalUserData(rest[1+int(rest[0]):])
		if err != nil {
			return nil, err
		}
		r.UserData = ud
	case RPSMMA:
	default:
		return nil, errRP
	}
	return r, nil
}

func optionalUserData(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, nil
	}
	if b[0] != rpUserData || len(b) < 2 || len(b) < 2+int(b[1]) {
		return nil, errRP
	}
	return b[2 : 2+int(b[1])], nil
}

// Bytes encodes the relay layer message.
func (r *RP) Bytes() []byte {
	out := []byte{r.Type, r.Ref}
	switch r.Type {
	case RPDataMS, RPDataNet:
		out = append(out, r.OA.rpBytes()...)
		out = append(out, r.DA.rpBytes()...)
		out = append(out, byte(len(r.UserData)))
		out = append(out, r.UserData...)
	case RPAckMS, RPAckNet:
		if len(r.UserData) > 0 {
			out = append(out, rpUserData, byte(len(r.UserData)))
			out = append(out, r.UserData...)
		}
	case RPErrorMS, RPErrorNet:
		out = append(out, byte(1+len(r.Diagnostic)), r.Cause&0x7F)
		out = append(out, r.Diagnostic...)
		if len(r.UserData) > 0 {
			out = append(out, rpUserData, byte(len(r.UserData)))
			out = append(out, r.UserData...)
		}
	}
	return out
}

// Ack answers a handset's RP-DATA (an SMS-SUBMIT) as accepted: an RP-ACK
// with an SMS-SUBMIT-REPORT carrying the time it was taken.
func Ack(ref byte, at time.Time) []byte {
	return (&RP{Type: RPAckNet, Ref: ref, UserData: SubmitReport(-1, at.UTC())}).Bytes()
}

// AckOnly is an RP-ACK without user data (the answer to an RP-SMMA).
func AckOnly(ref byte) []byte { return []byte{RPAckNet, ref} }

// Error answers a handset's RP-DATA as refused, with an RP-Cause.
func Error(ref byte, cause byte) []byte {
	return (&RP{Type: RPErrorNet, Ref: ref, Cause: cause}).Bytes()
}

// ErrorReport answers a handset's RP-DATA as refused, with an RP-Cause
// and an SMS-SUBMIT-REPORT giving the TP-Failure-Cause fcs (TS 24.011
// §7.3.4, TS 23.040 §9.2.2.2a).
func ErrorReport(ref, cause, fcs byte, at time.Time) []byte {
	return (&RP{Type: RPErrorNet, Ref: ref, Cause: cause, UserData: SubmitReport(int(fcs), at.UTC())}).Bytes()
}

// DataToMS wraps a TPDU (an SMS-DELIVER or SMS-STATUS-REPORT) in an
// RP-DATA from the service centre sc.
func DataToMS(ref byte, sc Address, tpdu []byte) []byte {
	return (&RP{Type: RPDataNet, Ref: ref, OA: &sc, UserData: tpdu}).Bytes()
}

// TemporaryCause reports whether an RP-Cause a handset or network gives
// for a failed delivery is worth trying again later (TS 24.011 table 8.4
// classes; memory full waits for the handset's RP-SMMA).
func TemporaryCause(c byte) bool {
	switch c {
	case CauseMemoryExceeded, CauseDestinationDown, CauseNetworkOutOfOrder, CauseTemporaryFailure, CauseCongestion, 47, 127:
		return true
	}
	return false
}
