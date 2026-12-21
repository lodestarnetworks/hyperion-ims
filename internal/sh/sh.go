// Package sh is the Sh interface client (TS 29.328/29.329) an application
// server uses towards the HSS: User-Data-Request for a user's public
// identities, MSISDN, private identity and transparent repository data,
// and Profile-Update-Request to store repository data.
package sh

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"strconv"
	"strings"

	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
)

// Data references (TS 29.328 §7.6).
const (
	RepositoryData         uint32 = 0
	IMSPublicIdentity      uint32 = 10
	MSISDN                 uint32 = 17
	IMSPrivateUserIdentity uint32 = 33
)

// Client sends Sh requests.
type Client struct {
	Node      *d.Node
	DestRealm string
	DestHost  string
}

// Data is the part of an Sh-Data document this client reads.
type Data struct {
	PublicIdentities []string `xml:"PublicIdentifiers>IMSPublicIdentity"`
	MSISDNs          []string `xml:"PublicIdentifiers>MSISDN"`
	Repository       []struct {
		ServiceIndication string `xml:"ServiceIndication"`
		SequenceNumber    int    `xml:"SequenceNumber"`
		ServiceData       struct {
			Inner string `xml:",innerxml"`
		} `xml:"ServiceData"`
	} `xml:"RepositoryData"`
	PrivateIdentities []string `xml:"Extension>IMSPrivateUserIdentity"`
	Private2          []string `xml:"IMSPrivateUserIdentity"`
}

// Private lists the private identities in the data.
func (x *Data) Private() []string {
	return append(append([]string(nil), x.PrivateIdentities...), x.Private2...)
}

// Repository returns the service data and sequence number stored under a
// service indication.
func (x *Data) RepositoryFor(indication string) (string, int, bool) {
	for _, r := range x.Repository {
		if r.ServiceIndication == indication {
			return r.ServiceData.Inner, r.SequenceNumber, true
		}
	}
	return "", 0, false
}

// ErrUser is returned when the HSS does not know the user or refuses.
var ErrUser = errors.New("sh: user or data not available")

func (c *Client) request(cmd uint32, impu string) *d.Message {
	m := d.NewRequest(cmd, d.AppSh)
	m.Add(d.SessionID.Str(c.Node.NewSessionID()),
		d.VendorSpecificApplicationID.Group(d.VendorID.U32(d.Vendor3GPP), d.AuthApplicationID.U32(d.AppSh)),
		d.AuthSessionState.U32(1))
	host, realm := c.Node.Identity()
	m.Add(d.OriginHost.Str(host), d.OriginRealm.Str(realm))
	if c.DestHost != "" {
		m.Add(d.DestinationHost.Str(c.DestHost))
	}
	m.Add(d.DestinationRealm.Str(c.DestRealm), d.UserIdentity.Group(d.PublicIdentity.Str(impu)))
	return m
}

func ok(ans *d.Message) error {
	code, vendor, exp := ans.ResultCodes()
	if !exp && code >= 2000 && code < 3000 {
		return nil
	}
	return fmt.Errorf("%w (result %d, vendor %d)", ErrUser, code, vendor)
}

// UDR reads data of a public identity.
func (c *Client) UDR(ctx context.Context, impu string, refs []uint32, serviceIndication string) (*Data, error) {
	m := c.request(d.CmdUserData, impu)
	for _, r := range refs {
		m.Add(d.DataReference.U32(r))
	}
	if serviceIndication != "" {
		m.Add(d.ServiceIndication.Raw([]byte(serviceIndication)))
	}
	ans, err := c.Node.Send(ctx, m)
	if err != nil {
		return nil, err
	}
	if err := ok(ans); err != nil {
		return nil, err
	}
	var x Data
	if a := ans.Find(d.ShUserData); a != nil {
		if err := xml.Unmarshal(a.Bytes(), &x); err != nil {
			return nil, fmt.Errorf("sh: bad Sh-Data: %w", err)
		}
	}
	return &x, nil
}

// PUR stores repository data (sequence numbers per TS 29.328 §7.6.1).
func (c *Client) PUR(ctx context.Context, impu, indication string, seq int, serviceData string) error {
	var b strings.Builder
	b.WriteString(xml.Header + `<Sh-Data><RepositoryData><ServiceIndication>`)
	_ = xml.EscapeText(&b, []byte(indication))
	b.WriteString(`</ServiceIndication><SequenceNumber>` + strconv.Itoa(seq) + `</SequenceNumber><ServiceData>`)
	b.WriteString(serviceData)
	b.WriteString(`</ServiceData></RepositoryData></Sh-Data>`)
	m := c.request(d.CmdProfileUpdate, impu)
	m.Add(d.DataReference.U32(RepositoryData), d.ShUserData.Raw([]byte(b.String())))
	ans, err := c.Node.Send(ctx, m)
	if err != nil {
		return err
	}
	return ok(ans)
}
