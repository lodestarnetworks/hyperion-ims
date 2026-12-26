package smsc

import "lodestarnetworks.co.uk/hyperion-ims/internal/sms"

// special recognises a message only the network may send a handset,
// which the handset acts on without its user: it returns the
// TP-Failure-Cause to refuse it with and what it is, or -1. Concatenation
// and other application ports are ordinary.
func special(sub *sms.Submit) (int, string) {
	switch {
	case sub.PID == 0x40:
		// Short message Type 0: taken and discarded without a trace
		// (TS 23.040 §9.2.3.9), as used to locate a handset unseen.
		return sms.FCSType0NotSupported, "a silent (Type 0) message"
	case sub.PID >= 0x7C && sub.PID <= 0x7F:
		// ANSI-136 R-DATA, ME data download, ME de-personalisation and
		// (U)SIM data download: commands for the handset or its SIM
		// (TS 23.040 §9.2.3.9, TS 31.111 §7.1).
		return sms.FCSUnspecifiedPID, "a handset or SIM data download"
	case sub.DCS >= 0xC0 && sub.DCS <= 0xEF:
		// Message waiting indication groups: they set the handset's
		// voicemail, fax or email indicator (TS 23.038 §4).
		return sms.FCSDCSNotSupported, "a message waiting indication"
	}
	h, err := sub.Header()
	if err != nil {
		// A header that does not parse hides what its elements ask of a
		// handset, which may act on those it can read (TS 23.040
		// §9.2.3.24).
		return sms.FCSTPDUNotSupported, "a message with a malformed header"
	}
	for _, ie := range h {
		switch {
		case ie.ID == 0x01 || ie.ID == 0x23:
			// Special SMS message indication and enhanced voice mail
			// information (TS 23.040 §9.2.3.24.2, §9.2.3.24.13).
			return sms.FCSTPDUNotSupported, "a message waiting indication"
		case ie.ID >= 0x70 && ie.ID <= 0x7F:
			// (U)SIM toolkit security headers (TS 31.115): OTA commands.
			return sms.FCSTPDUNotSupported, "a SIM toolkit command"
		case ie.ID == sms.IEPort16 && len(ie.Data) == 4:
			// WAP push to the connectionless or secure push port (WAP-259
			// WDP, OMA client provisioning): settings the handset installs.
			if port := int(ie.Data[0])<<8 | int(ie.Data[1]); port == 2948 || port == 2949 {
				return sms.FCSTPDUNotSupported, "a WAP push"
			}
		}
	}
	return -1, ""
}

// mayBeSpecial reports whether a sender may send what special refuses
// (sms.special_from).
func (k *compiled) mayBeSpecial(number string) bool {
	return k.specialFrom != nil && k.specialFrom.MatchString(number)
}
