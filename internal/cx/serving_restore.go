package cx

import (
	"context"
	"errors"
	"strings"
	"time"

	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
)

// ServingBinding carries one authenticated registration. Expiry is an
// absolute instant. Replaying the Contact's relative expires would extend it.
type ServingBinding struct {
	IMPI, Scheme, Path, Contact, CallID string
	CSeq                                uint32
	Expires                             time.Time
}

func (b *ServingBinding) Valid() bool {
	if b == nil || b.Scheme != "Digest-AKAv1-MD5" || b.CSeq == 0 || b.CSeq >= 1<<31 || !b.Expires.After(time.Now()) {
		return false
	}
	for _, value := range []string{b.IMPI, b.Path, b.Contact, b.CallID} {
		if value == "" || len(value) > 4096 || strings.ContainsAny(value, "\x00\r\n") {
			return false
		}
	}
	return true
}

func (b *ServingBinding) group() *d.AVP {
	return d.SCSCFRestorationInfo.Group(d.UserName.Str(b.IMPI),
		d.RestorationInfo.Group(d.Path.Str(b.Path), d.Contact.Str(b.Contact),
			d.InitialCSeqSequenceNumber.U32(b.CSeq), d.CallIDSIPHeader.Str(b.CallID)),
		d.RegistrationTimeOut.Time(b.Expires), d.SIPAuthenticationScheme.Str(b.Scheme))
}

func servingFeature() *d.AVP {
	return d.SupportedFeatures.Group(d.VendorID.U32(d.Vendor3GPP), d.FeatureListID.U32(1), d.FeatureList.U32(1<<2))
}

// ServingSAR backs up an authenticated registration or asks for a missing
// binding on a terminating request. No SAR-Flags (P-CSCF recovery) are set.
func (c *Client) ServingSAR(ctx context.Context, impu, serverName string, sat uint32, backup *ServingBinding) (*SAA, error) {
	impi := ""
	switch {
	case sat == SATUnregisteredUser && backup == nil:
	case (sat == SATRegistration || sat == SATReRegistration) && backup.Valid():
		impi = backup.IMPI
	default:
		return nil, errors.New("cx: invalid serving restoration assignment")
	}
	if c.DestHost == "" {
		return nil, errors.New("cx: serving restoration requires a pinned HSS")
	}
	return c.assignment(ctx, impi, impu, serverName, sat, sat == SATReRegistration, false, true, backup)
}

// Exact group shape also excludes partial decodes (Children exposes a
// successfully decoded prefix), duplicate fields and unsupported subscriptions.
func exactGroup(a *d.AVP, count int) bool {
	if a == nil {
		return false
	}
	fields, err := d.DecodeAVPs(a.Bytes())
	return err == nil && len(fields) == count
}

// TS 23.380 section 4.3.2: on UNREGISTERED_USER the HSS that still knows
// the registration returns experimental 5007 plus the profile and backup.
// This is not a general success result and must never authenticate a REGISTER.
func (c *Client) restoredBinding(m *d.Message) *ServingBinding {
	code, vendor, exp := m.ResultCodes()
	if !exp || vendor != d.Vendor3GPP || code != d.ExpErrorInAssignmentType ||
		m.Find(d.ResultCode) != nil || len(m.FindAll(d.ExperimentalResult)) != 1 || !exactGroup(m.Find(d.ExperimentalResult), 2) ||
		c.DestHost == "" || !strings.EqualFold(m.OriginHostValue(), c.DestHost) || len(m.FindAll(d.OriginHost)) != 1 ||
		len(m.FindAll(d.CxUserData)) != 1 || len(m.Find(d.CxUserData).Bytes()) == 0 ||
		len(m.FindAll(d.SCSCFRestorationInfo)) != 1 || len(m.FindAll(d.UserName)) > 1 ||
		m.Find(d.AssociatedIdentities) != nil || m.Find(d.AssociatedRegisteredIdentities) != nil ||
		m.Find(d.WildcardedPSI) != nil || m.Find(d.WildcardedIMPU) != nil || m.Find(d.MultipleRegistrationIndication) != nil ||
		m.Find(d.IdentityWithEmergencyRegistration) != nil {
		return nil
	}
	supported := false
	for _, f := range m.FindAll(d.SupportedFeatures) {
		if f.Child(d.VendorID).Uint32() == d.Vendor3GPP && f.Child(d.FeatureListID).Uint32() == 1 {
			if supported || !exactGroup(f, 3) || f.Child(d.FeatureList).Uint32()&(1<<2) == 0 {
				return nil
			}
			supported = true
		}
	}
	group := m.Find(d.SCSCFRestorationInfo)
	info := group.Child(d.RestorationInfo)
	if !supported || !exactGroup(group, 4) || !exactGroup(info, 4) || len(info.Child(d.InitialCSeqSequenceNumber).Bytes()) != 4 {
		return nil
	}
	b := &ServingBinding{IMPI: group.Child(d.UserName).String(), Scheme: group.Child(d.SIPAuthenticationScheme).String(),
		Expires: group.Child(d.RegistrationTimeOut).Time(), Path: info.Child(d.Path).String(), Contact: info.Child(d.Contact).String(),
		CSeq: info.Child(d.InitialCSeqSequenceNumber).Uint32(), CallID: info.Child(d.CallIDSIPHeader).String()}
	if !b.Valid() || (m.Find(d.UserName) != nil && m.Str(d.UserName) != b.IMPI) {
		return nil
	}
	return b
}
