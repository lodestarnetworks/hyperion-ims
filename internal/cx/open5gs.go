package cx

import (
	"bytes"
	"encoding/xml"
	"errors"
	"strings"

	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
)

// Open5GS 2.8.0 includes digits from the realm when extracting an IMSI.
// Limit its compatibility mode to matching IMSI-derived home identities.
// A failed match must never be retried under a different private identity.
func (c *Client) wireIMPI(impi, impu string) (string, bool) {
	if c.Open5GS280Domain == nil {
		return impi, true
	}
	domain := c.Open5GS280Domain()
	if domain == "" {
		return impi, true
	}
	imsi, realm, ok := strings.Cut(impi, "@")
	if !ok || realm != domain || len(imsi) != 15 || impu != "sip:"+impi {
		return "", false
	}
	for i := range imsi {
		if imsi[i] < '0' || imsi[i] > '9' {
			return "", false
		}
	}
	return imsi, true
}

var errIdentityMismatch = errors.New("cx: unexpected Open5GS subscriber identity")

// Map only a verified echo of the identity sent on this request. Both MAA
// and SAA echo User-Name on this HSS. MAA also echoes Public-Identity.
func verifyEcho(ans *d.Message, wire, impu string) error {
	names := ans.FindAll(d.UserName)
	if len(names) != 1 || names[0].String() != wire {
		return errIdentityMismatch
	}
	if impu != "" {
		public := ans.FindAll(d.PublicIdentity)
		if len(public) != 1 || public[0].String() != impu {
			return errIdentityMismatch
		}
	}
	return nil
}

// Restore the direct PrivateID in the Open5GS profile, preserving public
// identities, barring flags and all other XML exactly as received.
func restorePrivateID(data []byte, wire, impi string) ([]byte, error) {
	if len(data) == 0 {
		return data, nil
	}
	var profile struct {
		XMLName xml.Name `xml:"IMSSubscription"`
		IDs     []string `xml:"PrivateID"`
	}
	if err := xml.Unmarshal(data, &profile); err != nil || len(profile.IDs) != 1 || profile.IDs[0] != wire {
		return nil, errIdentityMismatch
	}
	original := []byte("<PrivateID>" + wire + "</PrivateID>")
	if bytes.Count(data, original) != 1 {
		return nil, errIdentityMismatch
	}
	var full bytes.Buffer
	full.WriteString("<PrivateID>")
	if err := xml.EscapeText(&full, []byte(impi)); err != nil {
		return nil, err
	}
	full.WriteString("</PrivateID>")
	return bytes.Replace(data, original, full.Bytes(), 1), nil
}
