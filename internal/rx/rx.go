// Package rx is the P-CSCF (AF) side of Rx (TS 29.214): AAR/STR towards the
// PCRF for the IMS signalling bearer and for each call's media, and handlers
// for PCRF-initiated Abort-Session and Re-Auth requests.
package rx

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// App is the Rx application.
var App = d.AppSpec{ID: d.AppRx, Vendor: d.Vendor3GPP}

// Media-Type values.
const (
	MediaAudio       uint32 = 0
	MediaVideo       uint32 = 1
	MediaData        uint32 = 2
	MediaApplication uint32 = 3
	MediaControl     uint32 = 4
	MediaText        uint32 = 5
	MediaMessage     uint32 = 6
	MediaOther       uint32 = 0xFFFFFFFF
)

// Flow-Status values.
const (
	FlowEnabledUplink   uint32 = 0
	FlowEnabledDownlink uint32 = 1
	FlowEnabled         uint32 = 2
	FlowDisabled        uint32 = 3
	FlowRemoved         uint32 = 4
)

// Specific-Action values.
const (
	ActionChargingCorrelation  uint32 = 1
	ActionLossOfBearer         uint32 = 2
	ActionRecoveryOfBearer     uint32 = 3
	ActionReleaseOfBearer      uint32 = 4
	ActionIPCANChange          uint32 = 6
	ActionAccessNetInfoReport  uint32 = 12
	ActionSuccessfulAllocation uint32 = 8
	ActionFailedAllocation     uint32 = 9
)

// Flow is one IP flow of a media component.
type Flow struct {
	Number       uint32
	Descriptions []string // IPFilterRule text
	Usage        uint32   // 0 none, 1 RTCP, 2 AF signalling
}

// MediaComponent is one Media-Component-Description.
type MediaComponent struct {
	Number    uint32
	Type      uint32
	MaxUL     uint32 // bit/s
	MaxDL     uint32
	RR, RS    uint32
	Status    uint32
	Flows     []Flow
	CodecData []string
}

// AAR describes an AA-Request.
type AAR struct {
	SessionID   string // empty starts a new Rx session
	UE          netip.Addr
	Subscriber  string // IMPU (sip: or tel:)
	ICID        string
	Media       []MediaComponent
	Actions     []uint32
	Update      bool
	Signalling  bool // registration-level AAR for the SIP signalling flows
	AFAppID     string
	SIPForking  bool
	Description string
	// ServiceURN marks an emergency session with the emergency service it
	// is for, without "urn:service:" ("sos", "sos.police"): the PCRF gives
	// its bearers emergency priority (TS 29.214, TS 23.167).
	ServiceURN string
}

// Result is the answer outcome.
type Result struct {
	Code         uint32
	Experimental bool
}

// Success reports 2xxx.
func (r Result) Success() bool { return r.Code >= 2000 && r.Code < 3000 }

func (r Result) String() string {
	if r.Experimental {
		return fmt.Sprintf("experimental %d", r.Code)
	}
	return fmt.Sprintf("%d", r.Code)
}

// Policy is what the P-CSCF asks of policy control: this Rx client
// towards a PCRF, or an N5 client towards a 5G PCF (package n5).
type Policy interface {
	AAR(ctx context.Context, a *AAR) (string, Result, error)
	STR(ctx context.Context, sid string, cause uint32) error
}

// Client sends Rx requests.
type Client struct {
	Node      *d.Node
	DestRealm string
	DestHost  string
}

// ErrNoPCRF is returned when no PCRF answers.
var ErrNoPCRF = errors.New("rx: PCRF unreachable")

func (c *Client) base(cmd uint32, sid string) *d.Message {
	m := d.NewRequest(cmd, d.AppRx)
	m.Add(d.SessionID.Str(sid), d.AuthApplicationID.U32(d.AppRx))
	host, realm := c.Node.Identity()
	m.Add(d.OriginHost.Str(host), d.OriginRealm.Str(realm))
	if c.DestHost != "" {
		m.Add(d.DestinationHost.Str(c.DestHost))
	}
	m.Add(d.DestinationRealm.Str(c.DestRealm))
	return m
}

// AAR sends an AA-Request and returns the session id used.
func (c *Client) AAR(ctx context.Context, a *AAR) (string, Result, error) {
	sid := a.SessionID
	if sid == "" {
		sid = c.Node.NewSessionID()
	}
	ans, err := c.Node.Send(ctx, c.request(a, sid))
	if err != nil {
		if errors.Is(err, d.ErrNoRoute) {
			return sid, Result{}, ErrNoPCRF
		}
		return sid, Result{}, err
	}
	code, _, exp := ans.ResultCodes()
	return sid, Result{Code: code, Experimental: exp}, nil
}

// request builds the AA-Request.
func (c *Client) request(a *AAR, sid string) *d.Message {
	m := c.base(d.CmdAA, sid)
	app := a.AFAppID
	if app == "" {
		app = "IMS Services"
	}
	m.Add(d.AFApplicationIdentifier.Str(app))
	for _, mc := range a.Media {
		m.Add(mcd(mc))
	}
	if a.Signalling {
		m.Add(d.MediaComponentDescription.Group(d.MediaComponentNumber.U32(0),
			d.MediaSubComponent.Group(d.FlowNumber.U32(1), d.FlowUsage.U32(2)), d.FlowStatus.U32(FlowEnabled)))
		m.Add(d.AFSignallingProtocol.U32(1)) // SIP
	}
	if a.ICID != "" {
		m.Add(d.AFChargingIdentifier.Str(a.ICID))
	}
	if a.ServiceURN != "" {
		m.Add(d.ServiceURN.Str(a.ServiceURN))
	}
	if a.SIPForking {
		m.Add(d.SIPForkingIndication.U32(1))
	}
	for _, act := range a.Actions {
		m.Add(d.SpecificAction.U32(act))
	}
	if a.Subscriber != "" {
		typ, val := uint32(2), a.Subscriber // END_USER_SIP_URI
		if strings.HasPrefix(a.Subscriber, "tel:") {
			typ, val = 0, strings.TrimPrefix(strings.TrimPrefix(a.Subscriber, "tel:"), "+") // END_USER_E164
		}
		m.Add(d.SubscriptionID.Group(d.SubscriptionIDType.U32(typ), d.SubscriptionIDData.Str(val)))
	}
	if a.UE.IsValid() {
		ue := a.UE.Unmap()
		if ue.Is4() {
			b := ue.As4()
			m.Add(d.FramedIPAddress.Raw(b[:]))
		} else {
			b := ue.As16()
			m.Add(d.FramedIPv6Prefix.Raw(append([]byte{0, 128}, b[:]...)))
		}
	}
	rt := uint32(0)
	if a.Update {
		rt = 1
	}
	m.Add(d.RxRequestType.U32(rt))
	return m
}

func mcd(mc MediaComponent) *d.AVP {
	g := []*d.AVP{d.MediaComponentNumber.U32(mc.Number)}
	for _, f := range mc.Flows {
		sub := []*d.AVP{d.FlowNumber.U32(f.Number)}
		for _, fd := range f.Descriptions {
			sub = append(sub, d.FlowDescription.Str(fd))
		}
		if f.Usage != 0 {
			sub = append(sub, d.FlowUsage.U32(f.Usage))
		}
		g = append(g, d.MediaSubComponent.Group(sub...))
	}
	g = append(g, d.MediaType.U32(mc.Type))
	if mc.MaxUL > 0 {
		g = append(g, d.MaxRequestedBandwidthUL.U32(mc.MaxUL))
	}
	if mc.MaxDL > 0 {
		g = append(g, d.MaxRequestedBandwidthDL.U32(mc.MaxDL))
	}
	if mc.RR > 0 {
		g = append(g, d.RRBandwidth.U32(mc.RR))
	}
	if mc.RS > 0 {
		g = append(g, d.RSBandwidth.U32(mc.RS))
	}
	g = append(g, d.FlowStatus.U32(mc.Status))
	for _, cd := range mc.CodecData {
		g = append(g, d.CodecData.Str(cd))
	}
	return d.MediaComponentDescription.Group(g...)
}

// STR ends an Rx session (Termination-Cause DIAMETER_LOGOUT by default).
func (c *Client) STR(ctx context.Context, sid string, cause uint32) error {
	_, err := c.End(ctx, sid, cause)
	return err
}

// End is STR, and reports whether the PCRF had the session. One that it does not
// know is over, unless it goes by the name of the client that opened it.
func (c *Client) End(ctx context.Context, sid string, cause uint32) (known bool, err error) {
	if cause == 0 {
		cause = 1
	}
	m := c.base(d.CmdSessionTermination, sid)
	m.Add(d.TerminationCause.U32(cause))
	ans, err := c.Node.Send(ctx, m)
	if err != nil {
		return false, err
	}
	code, _, _ := ans.ResultCodes()
	if code != d.ResultSuccess && code != d.ResultUnknownSessionID {
		return false, fmt.Errorf("STR answered %d", code)
	}
	return code == d.ResultSuccess, nil
}

// Handlers serve PCRF-initiated requests.
type Handlers struct {
	// OnAbort is called for ASR (the bearer or IP-CAN session is gone).
	OnAbort func(sid string, cause uint32)
	// OnReAuth is called for RAR with its Specific-Action list.
	OnReAuth func(sid string, actions []uint32)
}

// Serve installs ASR and RAR handlers.
func Serve(n *d.Node, h Handlers) {
	n.Handle(App, d.CmdAbortSession, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		sid := req.SessionIDValue()
		a := req.Answer()
		a.Add(d.SessionID.Str(sid)).Result(d.ResultSuccess)
		if h.OnAbort != nil {
			cause := req.U32(d.AbortCause)
			safe.Go(nil, "rx abort session", func() { h.OnAbort(sid, cause) })
		}
		return a
	})
	n.Handle(App, d.CmdReAuth, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		sid := req.SessionIDValue()
		var acts []uint32
		for _, x := range req.FindAll(d.SpecificAction) {
			acts = append(acts, x.Uint32())
		}
		a := req.Answer()
		a.Add(d.SessionID.Str(sid)).Result(d.ResultSuccess)
		if h.OnReAuth != nil {
			safe.Go(nil, "rx re-auth", func() { h.OnReAuth(sid, acts) })
		}
		return a
	})
}

// ---------------------------------------------------------------- SDP to media components

// Defaults for bandwidth when SDP carries no b=AS.
const (
	DefaultAudioBps = 49_000
	DefaultVideoBps = 1_000_000
)

// MediaFromSDP derives media components from an offer and answer (TS 29.214
// Annex B, TS 29.213 §6). ue is the UE address; uplink filters are written
// "permit in" (UE to remote), downlink "permit out" (remote to UE). The
// caller says which side of the call the UE is on: ueOffer reports whether
// the UE sent the offer.
func MediaFromSDP(offer, answer *sdp.Session, ueOffer bool) []MediaComponent {
	ueSide, remote := offer, answer
	if !ueOffer {
		ueSide, remote = answer, offer
	}
	var out []MediaComponent
	n := len(ueSide.Media)
	if len(remote.Media) < n {
		n = len(remote.Media)
	}
	for i := 0; i < n; i++ {
		um, rm := ueSide.Media[i], remote.Media[i]
		mc := MediaComponent{Number: uint32(i + 1), Type: mediaType(um.Type), Status: FlowEnabled}
		if um.Port == 0 || rm.Port == 0 {
			mc.Status = FlowRemoved
			out = append(out, mc)
			continue
		}
		switch ueSide.Direction(um) {
		case "sendonly":
			mc.Status = FlowEnabledUplink
		case "recvonly":
			mc.Status = FlowEnabledDownlink
		case "inactive":
			mc.Status = FlowDisabled
		}
		bw := func(s *sdp.Session, m *sdp.Media) uint32 {
			if as := s.Bandwidth(m, "AS"); as > 0 {
				return uint32(as) * 1000
			}
			if mc.Type == MediaVideo {
				return DefaultVideoBps
			}
			return DefaultAudioBps
		}
		// MaxDL from what the UE is prepared to receive, MaxUL from the remote.
		mc.MaxDL, mc.MaxUL = bw(ueSide, um), bw(remote, rm)
		if rs := ueSide.Bandwidth(um, "RS"); rs >= 0 {
			mc.RS = uint32(rs)
		}
		if rr := ueSide.Bandwidth(um, "RR"); rr >= 0 {
			mc.RR = uint32(rr)
		}
		ueIP, ok1 := ueSide.Addr(um)
		remIP, ok2 := remote.Addr(rm)
		if ok1 && ok2 && strings.HasPrefix(um.Proto, "RTP") {
			proto := "17"
			mc.Flows = append(mc.Flows,
				Flow{Number: 1, Descriptions: []string{
					filter("out", proto, remIP, rm.Port, ueIP, um.Port),
					filter("in", proto, ueIP, um.Port, remIP, rm.Port)}},
				Flow{Number: 2, Usage: 1, Descriptions: []string{
					filter("out", proto, remIP, rtcpPort(remote, rm), ueIP, rtcpPort(ueSide, um)),
					filter("in", proto, ueIP, rtcpPort(ueSide, um), remIP, rtcpPort(remote, rm))}})
		}
		mc.CodecData = []string{codecData(offer, offer.Media[i], true, ueOffer), codecData(answer, answer.Media[i], false, !ueOffer)}
		out = append(out, mc)
	}
	return out
}

func rtcpPort(s *sdp.Session, m *sdp.Media) int {
	if v, ok := s.Attr(m, "rtcp"); ok {
		var p int
		if _, err := fmt.Sscanf(v, "%d", &p); err == nil && p > 0 {
			return p
		}
	}
	if _, ok := s.Attr(m, "rtcp-mux"); ok {
		return m.Port
	}
	return m.Port + 1
}

func filter(dir, proto string, from netip.Addr, fromPort int, to netip.Addr, toPort int) string {
	return fmt.Sprintf("permit %s %s from %s %d to %s %d", dir, proto, from.Unmap(), fromPort, to.Unmap(), toPort)
}

func mediaType(t string) uint32 {
	switch strings.ToLower(t) {
	case "audio":
		return MediaAudio
	case "video":
		return MediaVideo
	case "application":
		return MediaApplication
	case "text":
		return MediaText
	case "message":
		return MediaMessage
	case "data":
		return MediaData
	}
	return MediaOther
}

// codecData formats Codec-Data (TS 29.214 §5.3.7): direction, offer/answer
// and the SDP lines of the media section.
func codecData(s *sdp.Session, m *sdp.Media, isOffer, fromUE bool) string {
	dir := "downlink"
	if fromUE {
		dir = "uplink"
	}
	kind := "answer"
	if isOffer {
		kind = "offer"
	}
	return dir + "\n" + kind + "\n" + s.LinesText(m)
}
