// Package ro is the S-CSCF / IMS gateway side of online charging over Ro
// (RFC 4006 with TS 32.299 IMS-Information): session based credit control
// for calls (CCR-I/U/T) and event charging for messages.
package ro

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
)

// App is the credit control application.
var App = d.AppSpec{ID: d.AppCreditControl}

// CC-Request-Type values.
const (
	Initial     uint32 = 1
	Update      uint32 = 2
	Termination uint32 = 3
	Event       uint32 = 4
)

// Role-Of-Node values.
const (
	RoleOriginating uint32 = 0
	RoleTerminating uint32 = 1
)

// Request describes one credit control request.
type Request struct {
	SessionID      string
	Type           uint32
	Number         uint32
	Subscriber     string // IMPU of the charged party
	Role           uint32
	CallID         string
	Calling        string
	Called         string
	ICID           string
	Method         string
	RequestSeconds uint32
	UsedSeconds    uint32
	ServiceID      uint32
	RatingGroup    uint32
	Cause          int32
	When           time.Time
	// Units is how many events an EVENT_REQUEST debits (messages).
	Units uint64
	// Repeat marks a request the OCS may have had before with the same
	// session and number (RFC 6733 §3, the T flag): it is to count once.
	Repeat bool
}

// Answer is the credit control answer.
type Answer struct {
	// FinalCode is set only for an unambiguous reply to this final report.
	// Code retains its original meaning for the call handling state machine.
	FinalCode       uint32
	Code            uint32
	GrantedSeconds  uint32
	ValidityTime    uint32
	FinalUnit       bool
	FinalUnitAction uint32
}

// Success reports DIAMETER_SUCCESS.
func (a *Answer) Success() bool { return a.Code == d.ResultSuccess }

// CreditLimitReached is DIAMETER_CREDIT_LIMIT_REACHED (4012).
const CreditLimitReached = 4012

// EndUserServiceDenied is DIAMETER_END_USER_SERVICE_DENIED (4010).
const EndUserServiceDenied = 4010

// Client sends credit control requests to an OCS.
type Client struct {
	Node      *d.Node
	DestRealm string
	DestHost  string
}

// ErrNoOCS is returned when no OCS answers.
var ErrNoOCS = errors.New("ro: OCS unreachable")

// NewSessionID returns a new Ro session id.
func (c *Client) NewSessionID() string { return c.Node.NewSessionID() }

// CCR sends a Credit-Control-Request.
func (c *Client) CCR(ctx context.Context, r *Request) (*Answer, error) {
	m := d.NewRequest(d.CmdCreditControl, d.AppCreditControl)
	if r.Repeat {
		m.Flags |= d.FlagRetransmitted
	}
	m.Add(d.SessionID.Str(r.SessionID))
	host, realm := c.Node.Identity()
	m.Add(d.OriginHost.Str(host), d.OriginRealm.Str(realm), d.DestinationRealm.Str(c.DestRealm))
	if c.DestHost != "" {
		m.Add(d.DestinationHost.Str(c.DestHost))
	}
	m.Add(d.AuthApplicationID.U32(d.AppCreditControl), d.ServiceContextID.Str(d.ServiceContextIMS),
		d.CCRequestType.U32(r.Type), d.CCRequestNumber.U32(r.Number))
	when := r.When
	if when.IsZero() {
		when = time.Now()
	}
	m.Add(d.EventTimestamp.Time(when))
	if r.Type == Event {
		m.Add(d.RequestedAction.U32(0)) // DIRECT_DEBITING
	}
	if r.Subscriber != "" {
		typ, val := uint32(2), r.Subscriber
		if strings.HasPrefix(val, "tel:") {
			typ, val = 0, strings.TrimPrefix(strings.TrimPrefix(val, "tel:"), "+")
		}
		m.Add(d.SubscriptionID.Group(d.SubscriptionIDType.U32(typ), d.SubscriptionIDData.Str(val)))
	}
	m.Add(d.MultipleServicesIndicator.U32(1))
	mscc := []*d.AVP{}
	if r.Type == Initial || r.Type == Update {
		req := r.RequestSeconds
		if req == 0 {
			req = 60
		}
		mscc = append(mscc, d.RequestedServiceUnit.Group(d.CCTime.U32(req)))
	}
	if r.Type == Update || r.Type == Termination {
		mscc = append(mscc, d.UsedServiceUnit.Group(d.CCTime.U32(r.UsedSeconds)))
	}
	if r.Type == Event {
		units := r.Units
		if units == 0 {
			units = 1
		}
		mscc = append(mscc, d.RequestedServiceUnit.Group(d.CCServiceSpecificUnits.U64(units)))
	}
	if r.ServiceID != 0 {
		mscc = append(mscc, d.ServiceIdentifier.U32(r.ServiceID))
	}
	if r.RatingGroup != 0 {
		mscc = append(mscc, d.RatingGroup.U32(r.RatingGroup))
	}
	if len(mscc) > 0 {
		m.Add(d.MultipleServicesCreditCtrl.Group(mscc...))
	}
	ims := []*d.AVP{
		d.EventType.Group(d.SIPMethod.Str(orDefault(r.Method, "INVITE"))),
		d.RoleOfNode.U32(r.Role),
		d.NodeFunctionality.U32(0), // S-CSCF
		d.UserSessionID.Str(r.CallID),
		d.CallingPartyAddress.Str(r.Calling),
		d.CalledPartyAddress.Str(r.Called),
		d.TimeStamps.Group(d.SIPRequestTimestamp.Time(when)),
	}
	if r.ICID != "" {
		ims = append(ims, d.IMSChargingIdentifier.Str(r.ICID))
	}
	if r.Cause != 0 {
		ims = append(ims, d.CauseCode.I32(r.Cause))
	}
	m.Add(d.ServiceInformation.Group(d.IMSInformation.Group(ims...)))
	ans, err := c.Node.Send(ctx, m)
	if err != nil {
		if errors.Is(err, d.ErrNoRoute) {
			return nil, ErrNoOCS
		}
		return nil, err
	}
	code, _, _ := ans.ResultCodes()
	out := &Answer{Code: code}
	if r.Type == Termination {
		out.FinalCode = finalCode(r, m, ans)
	}
	if ms := ans.Find(d.MultipleServicesCreditCtrl); ms != nil {
		if c := ms.Child(d.ResultCode); c != nil && out.Code == d.ResultSuccess {
			out.Code = c.Uint32()
		}
		if g := ms.Child(d.GrantedServiceUnit); g != nil {
			out.GrantedSeconds = g.Child(d.CCTime).Uint32()
		}
		out.ValidityTime = ms.Child(d.ValidityTime).Uint32()
		if fui := ms.Child(d.FinalUnitIndication); fui != nil {
			out.FinalUnit = true
			out.FinalUnitAction = fui.Child(d.FinalUnitAction).Uint32()
		}
	}
	return out, nil
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// String describes an answer.
func (a *Answer) String() string {
	return fmt.Sprintf("result %d granted %ds final=%v", a.Code, a.GrantedSeconds, a.FinalUnit)
}
