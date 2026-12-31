// Package cx is the CSCF side of the Cx interface (TS 29.228/29.229):
// UAR, MAR, SAR and LIR towards the HSS, and handlers for HSS-initiated
// Registration-Termination and Push-Profile.
package cx

import (
	"context"
	"errors"
	"fmt"

	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
)

// Server-Assignment-Type values (TS 29.229 §6.3.15).
const (
	SATNoAssignment          uint32 = 0
	SATRegistration          uint32 = 1
	SATReRegistration        uint32 = 2
	SATUnregisteredUser      uint32 = 3
	SATTimeoutDeregistration uint32 = 4
	SATUserDeregistration    uint32 = 5
	SATAdministrativeDereg   uint32 = 8
	SATAuthenticationFailure uint32 = 9
	SATAuthenticationTimeout uint32 = 10
)

// User-Authorization-Type values.
const (
	UATRegistration                uint32 = 0
	UATDeRegistration              uint32 = 1
	UATRegistrationAndCapabilities uint32 = 2
)

// App is the Cx application id with vendor.
var App = d.AppSpec{ID: d.AppCx, Vendor: d.Vendor3GPP}

// Result is a Diameter result: Result-Code or 3GPP Experimental-Result-Code.
type Result struct {
	Code         uint32
	Experimental bool
}

// Success reports DIAMETER_SUCCESS or one of the Cx 2xxx experimental
// successes (first/subsequent registration, unregistered service).
func (r Result) Success() bool { return r.Code >= 2000 && r.Code < 3000 }

func (r Result) String() string {
	if r.Experimental {
		return fmt.Sprintf("experimental %d", r.Code)
	}
	return fmt.Sprintf("%d", r.Code)
}

func resultOf(m *d.Message) Result {
	code, _, exp := m.ResultCodes()
	return Result{Code: code, Experimental: exp}
}

// Client sends Cx requests from one Diameter node.
type Client struct {
	Open5GS280Domain func() string // empty or nil for normal Cx identities
	Node             *d.Node
	DestRealm        string
	DestHost         string // optional: pin a specific HSS
}

func (c *Client) request(cmd uint32) *d.Message {
	m := d.NewRequest(cmd, d.AppCx)
	m.Add(d.SessionID.Str(c.Node.NewSessionID()),
		d.VendorSpecificApplicationID.Group(d.VendorID.U32(d.Vendor3GPP), d.AuthApplicationID.U32(d.AppCx)),
		d.AuthSessionState.U32(1)) // NO_STATE_MAINTAINED
	host, realm := c.Node.Identity()
	m.Add(d.OriginHost.Str(host), d.OriginRealm.Str(realm))
	if c.DestHost != "" {
		m.Add(d.DestinationHost.Str(c.DestHost))
	}
	m.Add(d.DestinationRealm.Str(c.DestRealm))
	return m
}

// ErrNoHSS is returned when no HSS is reachable.
var ErrNoHSS = errors.New("cx: HSS unreachable")

func (c *Client) send(ctx context.Context, m *d.Message) (*d.Message, error) {
	return c.sendTo(ctx, m, false)
}

func (c *Client) sendTo(ctx context.Context, m *d.Message, direct bool) (*d.Message, error) {
	send := c.Node.Send
	if direct {
		send = c.Node.SendDirect
	}
	ans, err := send(ctx, m)
	if err != nil {
		if errors.Is(err, d.ErrNoRoute) {
			return nil, ErrNoHSS
		}
		return nil, err
	}
	return ans, nil
}

// Capabilities are S-CSCF selection hints (TS 29.228 §6.7).
type Capabilities struct {
	Mandatory   []uint32
	Optional    []uint32
	ServerNames []string
}

// UAA is the User-Authorization answer.
type UAA struct {
	Result       Result
	ServerName   string
	Capabilities *Capabilities
}

// UAR asks which S-CSCF serves a registering user.
func (c *Client) UAR(ctx context.Context, impi, impu, visitedNetwork string, authType uint32, emergency bool) (*UAA, error) {
	wire, ok := c.wireIMPI(impi, impu)
	if !ok {
		return &UAA{Result: Result{Code: d.ExpErrorIdentitiesDontMatch, Experimental: true}}, nil
	}
	m := c.request(d.CmdUserAuthorization)
	m.Add(d.UserName.Str(wire), d.PublicIdentity.Str(impu))
	if visitedNetwork != "" {
		m.Add(d.VisitedNetworkIdentifier.Str(visitedNetwork))
	}
	m.Add(d.UserAuthorizationType.U32(authType))
	if emergency {
		m.Add(d.UARFlags.U32(1))
	}
	ans, err := c.send(ctx, m)
	if err != nil {
		return nil, err
	}
	return &UAA{Result: resultOf(ans), ServerName: ans.Str(d.ServerName), Capabilities: capabilities(ans)}, nil
}

func capabilities(m *d.Message) *Capabilities {
	sc := m.Find(d.ServerCapabilities)
	if sc == nil {
		return nil
	}
	c := &Capabilities{}
	for _, a := range sc.ChildrenOf(d.MandatoryCapability) {
		c.Mandatory = append(c.Mandatory, a.Uint32())
	}
	for _, a := range sc.ChildrenOf(d.OptionalCapability) {
		c.Optional = append(c.Optional, a.Uint32())
	}
	for _, a := range sc.ChildrenOf(d.ServerName) {
		c.ServerNames = append(c.ServerNames, a.String())
	}
	return c
}

// AuthItem is one SIP-Auth-Data-Item.
type AuthItem struct {
	Scheme        string
	Authenticate  []byte // RAND || AUTN for AKA
	Authorization []byte // XRES for AKA
	CK, IK        []byte
	// SIP Digest (TS 29.229 §6.3.37)
	DigestRealm, DigestAlgorithm, DigestQoP, DigestHA1 string
}

// MAA is the Multimedia-Auth answer.
type MAA struct {
	Result Result
	IMPI   string
	Items  []AuthItem
}

// MAR requests authentication vectors. resync carries RAND||AUTS (30
// bytes) for AKA re-synchronisation.
func (c *Client) MAR(ctx context.Context, impi, impu, serverName, scheme string, n int, resync []byte) (*MAA, error) {
	wire, ok := c.wireIMPI(impi, impu)
	if !ok {
		return &MAA{Result: Result{Code: d.ExpErrorIdentitiesDontMatch, Experimental: true}}, nil
	}
	m := c.request(d.CmdMultimediaAuth)
	if n <= 0 {
		n = 1
	}
	item := []*d.AVP{d.SIPAuthenticationScheme.Str(scheme)}
	if len(resync) > 0 {
		item = append(item, d.SIPAuthorization.Raw(resync))
	}
	m.Add(d.UserName.Str(wire), d.PublicIdentity.Str(impu), d.SIPNumberAuthItems.U32(uint32(n)),
		d.SIPAuthDataItem.Group(item...), d.ServerName.Str(serverName))
	ans, err := c.send(ctx, m)
	if err != nil {
		return nil, err
	}
	out := &MAA{Result: resultOf(ans), IMPI: ans.Str(d.UserName)}
	if wire != impi && out.Result.Success() {
		if err := verifyEcho(ans, wire, impu); err != nil {
			return nil, err
		}
		out.IMPI = impi
	}
	for _, it := range ans.FindAll(d.SIPAuthDataItem) {
		item := AuthItem{Scheme: it.Child(d.SIPAuthenticationScheme).String(),
			Authenticate: it.Child(d.SIPAuthenticate).Bytes(), Authorization: it.Child(d.SIPAuthorization).Bytes(),
			CK: it.Child(d.ConfidentialityKey).Bytes(), IK: it.Child(d.IntegrityKey).Bytes()}
		if dg := it.Child(d.SIPDigestAuthenticate); dg != nil {
			item.DigestRealm = dg.Child(d.DigestRealm).String()
			item.DigestAlgorithm = dg.Child(d.DigestAlgorithm).String()
			item.DigestQoP = dg.Child(d.DigestQoP).String()
			item.DigestHA1 = dg.Child(d.DigestHA1).String()
		}
		out.Items = append(out.Items, item)
	}
	return out, nil
}

// SAA is the Server-Assignment answer.
type SAA struct {
	Serving            *ServingBinding
	OriginHost         string
	PCSCFRestoration   bool
	Result             Result
	IMPI               string
	UserData           []byte
	PrimaryCCF         string
	SecondaryCCF       string
	PrimaryECF         string
	SecondaryECF       string
	AssociatedIMPIs    []string
	WildcardedIdentity string
}

// SAR tells the HSS about a registration state change and fetches the
// user profile.
func (c *Client) SAR(ctx context.Context, impi, impu, serverName string, sat uint32, dataAvailable bool, pcscfRestoration bool) (*SAA, error) {
	return c.assignment(ctx, impi, impu, serverName, sat, dataAvailable, pcscfRestoration, false, nil)
}

func (c *Client) assignment(ctx context.Context, impi, impu, serverName string, sat uint32, dataAvailable, pcscfRestoration, serving bool, backup *ServingBinding) (*SAA, error) {
	if pcscfRestoration && sat != SATUnregisteredUser && sat != SATAdministrativeDereg {
		return nil, errors.New("cx: invalid Server-Assignment-Type for P-CSCF restoration")
	}
	wire := impi
	if impi != "" {
		var ok bool
		wire, ok = c.wireIMPI(impi, impu)
		if !ok {
			return &SAA{Result: Result{Code: d.ExpErrorIdentitiesDontMatch, Experimental: true}}, nil
		}
	}
	m := c.request(d.CmdServerAssignment)
	if serving {
		m.Add(servingFeature())
		if backup != nil {
			m.Add(backup.group())
		}
	}
	// TS 29.229 clauses 6.3.63 and 7.2: discover Cx support without
	// requiring the feature, and require it on a request that uses it.
	if sat == SATNoAssignment || pcscfRestoration {
		features := d.SupportedFeatures.Group(d.VendorID.U32(d.Vendor3GPP), d.FeatureListID.U32(1), d.FeatureList.U32(1<<3))
		if pcscfRestoration {
			features.Flags |= d.FlagMandatory
		}
		m.Add(features)
	}
	if impi != "" {
		m.Add(d.UserName.Str(wire))
	}
	if impu != "" {
		m.Add(d.PublicIdentity.Str(impu))
	}
	avail := uint32(0)
	if dataAvailable {
		avail = 1
	}
	m.Add(d.ServerName.Str(serverName), d.ServerAssignmentType.U32(sat), d.UserDataAlreadyAvailable.U32(avail))
	if pcscfRestoration {
		m.Add(d.SARFlags.U32(1))
	}
	ans, err := c.sendTo(ctx, m, serving)
	if err != nil {
		return nil, err
	}
	out := &SAA{Result: resultOf(ans), IMPI: ans.Str(d.UserName), UserData: ans.Find(d.CxUserData).Bytes(),
		WildcardedIdentity: ans.Str(d.WildcardedPSI), OriginHost: ans.OriginHostValue()}
	if serving && sat == SATUnregisteredUser {
		out.Serving = c.restoredBinding(ans)
	}
	if wire != impi && out.Result.Success() {
		if err := verifyEcho(ans, wire, ""); err != nil {
			return nil, err
		}
		out.IMPI = impi
		out.UserData, err = restorePrivateID(out.UserData, wire, impi)
		if err != nil {
			return nil, err
		}
	}
	for _, f := range ans.FindAll(d.SupportedFeatures) {
		if f.Child(d.VendorID).Uint32() == d.Vendor3GPP && f.Child(d.FeatureListID).Uint32() == 1 &&
			f.Child(d.FeatureList).Uint32()&(1<<3) != 0 {
			out.PCSCFRestoration = true
		}
	}
	if ci := ans.Find(d.ChargingInformation); ci != nil {
		out.PrimaryCCF = ci.Child(d.PrimaryChargingCollectionFunctionName).String()
		out.SecondaryCCF = ci.Child(d.SecondaryChargingCollectionFunctionName).String()
		out.PrimaryECF = ci.Child(d.PrimaryEventChargingFunctionName).String()
		out.SecondaryECF = ci.Child(d.SecondaryEventChargingFunctionName).String()
	}
	if identities := ans.Find(d.AssociatedIdentities); identities != nil {
		for _, u := range identities.ChildrenOf(d.UserName) {
			out.AssociatedIMPIs = append(out.AssociatedIMPIs, u.String())
		}
	}
	return out, nil
}

// LIA is the Location-Info answer.
type LIA struct {
	Result       Result
	ServerName   string
	Capabilities *Capabilities
}

// LIR asks which S-CSCF serves a terminating public identity.
func (c *Client) LIR(ctx context.Context, impu string, originating bool) (*LIA, error) {
	m := c.request(d.CmdLocationInfo)
	if originating {
		m.Add(d.OriginatingRequest.U32(0))
	}
	m.Add(d.PublicIdentity.Str(impu))
	ans, err := c.send(ctx, m)
	if err != nil {
		return nil, err
	}
	return &LIA{Result: resultOf(ans), ServerName: ans.Str(d.ServerName), Capabilities: capabilities(ans)}, nil
}

// RTR is a Registration-Termination request from the HSS.
type RTR struct {
	IMPI       string
	IMPUs      []string
	ReasonCode uint32
	ReasonInfo string
}

// PPR is a Push-Profile request from the HSS.
type PPR struct {
	IMPI     string
	UserData []byte
}

// Handlers serve HSS-initiated requests at an S-CSCF.
type Handlers struct {
	OnRTR func(ctx context.Context, r RTR) error
	OnPPR func(ctx context.Context, r PPR) error
}

// Serve installs RTR and PPR handlers on the node.
func Serve(n *d.Node, h Handlers) {
	answer := func(req *d.Message, err error) *d.Message {
		a := req.Answer()
		a.Add(d.VendorSpecificApplicationID.Group(d.VendorID.U32(d.Vendor3GPP), d.AuthApplicationID.U32(d.AppCx)), d.AuthSessionState.U32(1))
		if err != nil {
			return a.Result(d.ResultUnableToComply)
		}
		return a.Result(d.ResultSuccess)
	}
	n.Handle(App, d.CmdRegistrationTermination, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		r := RTR{IMPI: req.UserNameValue()}
		for _, a := range req.FindAll(d.PublicIdentity) {
			r.IMPUs = append(r.IMPUs, a.String())
		}
		if dr := req.Find(d.DeregistrationReason); dr != nil {
			r.ReasonCode = dr.Child(d.ReasonCode).Uint32()
			r.ReasonInfo = dr.Child(d.ReasonInfo).String()
		}
		if h.OnRTR == nil {
			return answer(req, errors.New("unsupported"))
		}
		return answer(req, h.OnRTR(ctx, r))
	})
	n.Handle(App, d.CmdPushProfile, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		r := PPR{IMPI: req.UserNameValue(), UserData: req.Find(d.CxUserData).Bytes()}
		if h.OnPPR == nil {
			return answer(req, errors.New("unsupported"))
		}
		return answer(req, h.OnPPR(ctx, r))
	})
}
