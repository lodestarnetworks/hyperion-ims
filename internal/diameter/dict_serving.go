package diameter

// Serving registration restoration, TS 29.229 sections 6.3.46–52 and 6.3.71.
var (
	CallIDSIPHeader           = def(643, v3, "Call-ID-SIP-Header", OctetString, opt)
	InitialCSeqSequenceNumber = def(654, v3, "Initial-CSeq-Sequence-Number", Unsigned32, opt)
	RegistrationTimeOut       = def(661, v3, "Registration-Time-Out", Time, opt)
)
