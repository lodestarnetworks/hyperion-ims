// Package n5 is the P-CSCF's policy interface to a 5G core: the
// Npcf_PolicyAuthorization service of the PCF (TS 29.514) over HTTP/2,
// the 5G counterpart of Rx. It takes the same requests as the Rx client
// (media components from SDP, signalling flows at registration) so the
// P-CSCF reserves QoS for VoNR calls exactly as for VoLTE.
//
// The PCF is configured, or found per UE address through the BSF
// (Nbsf_Management, TS 29.521). Notifications (resources lost or not
// allocated, session terminated) arrive on this node's own HTTP/2
// listener.
package n5

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// Config sets up the client.
type Config struct {
	PCF           string // base URI, http://pcf.5gc.example:7777
	BSF           string // base URI of the BSF; used when PCF is empty
	NotifyURI     string // base URI the PCF reaches this node at, http://10.0.0.5:7781
	AFAppID       string
	DNN           string
	Timeout       time.Duration
	RecoveryDir   string // empty disables durable N5 recovery
	RecoveryLimit int
}

// Client implements rx.Policy over N5.
type Client struct {
	// Guarded by smu. Present only while waiting for a create response.
	pendingCreates map[string]*pendingCreate
	mu             sync.RWMutex
	cfg            Config
	http           *http.Client
	log            *slog.Logger

	// OnAbort and OnReAuth carry the PCF's notifications to the P-CSCF in
	// the Rx form it already handles.
	OnAbort  func(sid string, cause uint32)
	OnReAuth func(sid string, actions []uint32)
	// Late, when set, reports whether a session that is not known here may still be
	// on its way from another node, which has had it until now (TakeOver). What the
	// PCF says of it waits for that.
	Late func() bool

	smu      sync.Mutex
	sessions map[string]string // our session id -> app session resource URI
	deletes  map[string]*deletion

	journal     *journal
	recoveryErr error
	srv         *http.Server
}

// New creates a client.
func New(cfg Config, log *slog.Logger) *Client {
	if log == nil {
		log = slog.Default()
	}
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true) // 5G service interfaces: HTTP/2 without TLS (h2c) or with it
	p.SetHTTP2(true)
	tr := &http.Transport{Protocols: p, DialContext: (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		IdleConnTimeout: 90 * time.Second}
	c := &Client{log: log.With("component", "n5"), sessions: map[string]string{}, deletes: map[string]*deletion{}, http: &http.Client{Transport: tr}}
	c.Configure(cfg)
	if cfg.RecoveryDir != "" {
		c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		c.recoveryErr = c.openJournal(cfg)
	}
	return c
}

// Configure applies new settings.
func (c *Client) Configure(cfg Config) {
	if cfg.AFAppID == "" {
		cfg.AFAppID = "IMS Services"
	}
	if cfg.DNN == "" {
		cfg.DNN = "ims"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	c.mu.Lock()
	if c.cfg.RecoveryDir != "" {
		cfg.PCF, cfg.BSF, cfg.RecoveryDir, cfg.RecoveryLimit = c.cfg.PCF, "", c.cfg.RecoveryDir, c.cfg.RecoveryLimit
	}
	c.cfg = cfg
	c.mu.Unlock()
}

func (c *Client) conf() Config {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

// ---------------------------------------------------------------- TS 29.514 data types (the parts used)

// MediaSubComponent is one flow (Rx Media-Sub-Component).
type MediaSubComponent struct {
	FNum      int      `json:"fNum"`
	FDescs    []string `json:"fDescs,omitempty"`
	FlowUsage string   `json:"flowUsage,omitempty"` // NO_INFO, RTCP, AF_SIGNALLING
}

// MediaComponent is one media line (Rx Media-Component-Description).
type MediaComponent struct {
	MedCompN    int                          `json:"medCompN"`
	MedType     string                       `json:"medType,omitempty"` // AUDIO, VIDEO, ...
	MarBwUl     string                       `json:"marBwUl,omitempty"`
	MarBwDl     string                       `json:"marBwDl,omitempty"`
	FStatus     string                       `json:"fStatus,omitempty"`
	Codecs      []string                     `json:"codecs,omitempty"`
	MedSubComps map[string]MediaSubComponent `json:"medSubComps,omitempty"`
}

// EventSubscription is one event the AF wants to hear about.
type EventSubscription struct {
	Event string `json:"event"`
}

// EventsSubscReqData subscribes to events.
type EventsSubscReqData struct {
	Events   []EventSubscription `json:"events"`
	NotifURI string              `json:"notifUri,omitempty"`
}

// AppSessionContextReqData creates an application session.
type AppSessionContextReqData struct {
	AFAppID       string                    `json:"afAppId,omitempty"`
	AFChargID     string                    `json:"afChargId,omitempty"`
	NotifURI      string                    `json:"notifUri"`
	SuppFeat      string                    `json:"suppFeat"`
	UEIPv4        string                    `json:"ueIpv4,omitempty"`
	UEIPv6        string                    `json:"ueIpv6,omitempty"`
	DNN           string                    `json:"dnn,omitempty"`
	GPSI          string                    `json:"gpsi,omitempty"`
	MedComponents map[string]MediaComponent `json:"medComponents,omitempty"`
	EvSubsc       *EventsSubscReqData       `json:"evSubsc,omitempty"`
	SIPForkInd    string                    `json:"sipForkInd,omitempty"`
	// ServURN marks an emergency session (rx.AAR.ServiceURN, TS 29.514).
	ServURN string `json:"servUrn,omitempty"`
}

// AppSessionContext is the resource.
type AppSessionContext struct {
	AscReqData *AppSessionContextReqData `json:"ascReqData,omitempty"`
}

// EventsNotification is the PCF's notification.
type EventsNotification struct {
	EvNotifs []struct {
		Event string `json:"event"`
	} `json:"evNotifs"`
}

// TerminationInfo is the PCF's request to end a session.
type TerminationInfo struct {
	TermCause string `json:"termCause"`
	ResURI    string `json:"resUri"`
}

// ProblemDetails is an error answer (RFC 7807).
type ProblemDetails struct {
	Status int    `json:"status"`
	Cause  string `json:"cause"`
	Detail string `json:"detail"`
}

func bitRate(bps uint32) string {
	switch {
	case bps == 0:
		return ""
	case bps%1000 == 0:
		return fmt.Sprintf("%d Kbps", bps/1000)
	}
	return fmt.Sprintf("%d bps", bps)
}

var mediaTypes = map[uint32]string{0: "AUDIO", 1: "VIDEO", 2: "DATA", 3: "APPLICATION", 4: "CONTROL", 5: "TEXT", 6: "MESSAGE", 0xFFFFFFFF: "OTHER"}

var flowUsage = map[uint32]string{0: "NO_INFO", 1: "RTCP", 2: "AF_SIGNALLING"}

// components turns Rx media components into N5 ones.
func components(mcs []rx.MediaComponent) map[string]MediaComponent {
	if len(mcs) == 0 {
		return nil
	}
	out := map[string]MediaComponent{}
	for _, mc := range mcs {
		c := MediaComponent{MedCompN: int(mc.Number), MedType: mediaTypes[mc.Type], MarBwUl: bitRate(mc.MaxUL), MarBwDl: bitRate(mc.MaxDL), Codecs: mc.CodecData}
		// Rx Flow-Status values, as TS 29.514 spells them.
		switch mc.Status {
		case 0:
			c.FStatus = "ENABLED-UPLINK"
		case 1:
			c.FStatus = "ENABLED-DOWNLINK"
		case 3:
			c.FStatus = "DISABLED"
		case 4:
			c.FStatus = "REMOVED"
		default:
			c.FStatus = "ENABLED"
		}
		if len(mc.Flows) > 0 {
			c.MedSubComps = map[string]MediaSubComponent{}
			for _, f := range mc.Flows {
				c.MedSubComps[fmt.Sprint(f.Number)] = MediaSubComponent{FNum: int(f.Number), FDescs: f.Descriptions, FlowUsage: flowUsage[f.Usage]}
			}
		}
		out[fmt.Sprint(mc.Number)] = c
	}
	return out
}

// ---------------------------------------------------------------- rx.Policy

// N5 has no result codes; answers are given Rx's.
const (
	codeSuccess        = 2001
	codeNotAuthorized  = 5063 // REQUESTED_SERVICE_NOT_AUTHORIZED
	codeNoSession      = 5065 // IP-CAN_SESSION_NOT_AVAILABLE
	codeUnableToComply = 5012
)

var errNoPCF = errors.New("n5: no PCF for this UE")

func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// AAR creates or updates the UE's application session.
func (c *Client) AAR(ctx context.Context, a *rx.AAR) (string, rx.Result, error) {
	if c.recoveryErr != nil {
		return "", rx.Result{}, c.recoveryErr
	}
	cfg := c.conf()
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	sid := a.SessionID
	c.smu.Lock()
	res := c.sessions[sid]
	deleting := c.deletingLocked(sid)
	c.smu.Unlock()
	if deleting || a.Update && res == "" {
		return sid, rx.Result{}, errors.New("n5: session is no longer bound to a PCF resource")
	}
	if sid != "" && res != "" {
		patch := map[string]any{"ascReqData": map[string]any{"medComponents": components(a.Media)}}
		code, _, err := c.do(ctx, http.MethodPatch, res, "application/merge-patch+json", patch, nil)
		if err != nil {
			return sid, rx.Result{}, err
		}
		return sid, result(code), nil
	}
	if sid == "" {
		sid = "n5-" + newID()
	} else if c.journal != nil {
		return "", rx.Result{}, errors.New("n5: recovery requires locally allocated session IDs")
	}
	if c.journal != nil && !c.journal.current() {
		c.journal.failures.Add(1)
		return "", rx.Result{}, errJournal
	}
	base := cfg.PCF
	if base == "" && cfg.BSF != "" {
		pcf, err := c.discover(ctx, a.UE)
		if err != nil {
			return "", rx.Result{}, err
		}
		base = pcf
	}
	if base == "" {
		return "", rx.Result{}, errNoPCF
	}
	notify := strings.TrimRight(cfg.NotifyURI, "/") + "/n5/" + sid
	req := &AppSessionContextReqData{AFAppID: cfg.AFAppID, AFChargID: a.ICID, NotifURI: notify, SuppFeat: "0", DNN: cfg.DNN,
		MedComponents: components(a.Media)}
	if a.AFAppID != "" {
		req.AFAppID = a.AFAppID
	}
	req.ServURN = a.ServiceURN
	if a.UE.Is4() {
		req.UEIPv4 = a.UE.String()
	} else if a.UE.IsValid() {
		req.UEIPv6 = a.UE.String()
	}
	if strings.HasPrefix(a.Subscriber, "tel:+") {
		req.GPSI = "msisdn-" + strings.TrimPrefix(a.Subscriber, "tel:+")
	}
	if a.SIPForking {
		req.SIPForkInd = "SEVERAL_DIALOGUES"
	}
	events := []EventSubscription{{Event: "FAILED_RESOURCES_ALLOCATION"}, {Event: "SUCCESSFUL_RESOURCES_ALLOCATION"}}
	if a.Signalling && len(req.MedComponents) == 0 {
		// The SIP signalling flows, for as long as the UE is registered.
		req.MedComponents = map[string]MediaComponent{"0": {MedCompN: 0, FStatus: "ENABLED",
			MedSubComps: map[string]MediaSubComponent{"1": {FNum: 1, FlowUsage: "AF_SIGNALLING"}}}}
	}
	req.EvSubsc = &EventsSubscReqData{Events: events, NotifURI: notify}
	pending := &pendingCreate{}
	if !c.beginCreate(sid, pending) {
		return "", rx.Result{}, errors.New("n5: pending policy operations at capacity or duplicate session")
	}
	defer c.finishCreate(sid)
	var created AppSessionContext
	code, loc, err := c.do(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/npcf-policyauthorization/v1/app-sessions", "application/json",
		AppSessionContext{AscReqData: req}, &created)
	if err != nil {
		return "", rx.Result{}, err
	}
	r := result(code)
	if r.Success() {
		if loc == "" {
			if c.journal != nil {
				c.journal.failures.Add(1)
			}
			return "", rx.Result{}, errors.New("n5: the PCF gave no Location for the session")
		}
		if c.journal != nil && strings.HasPrefix(loc, "//") {
			c.journal.failures.Add(1)
			return "", rx.Result{}, errJournal
		}
		if u, err := url.Parse(loc); err == nil && !u.IsAbs() {
			loc = strings.TrimRight(base, "/") + "/" + strings.TrimLeft(loc, "/")
		}
		if c.journal != nil {
			if err := c.recordGrant(sid, loc, a.Signalling); err != nil {
				return "", rx.Result{}, err
			}
		}
		c.smu.Lock()
		lost, terminated := pending.lost, pending.terminated
		if !terminated || c.journal != nil {
			c.sessions[sid] = loc
		}
		delete(c.pendingCreates, sid)
		c.smu.Unlock()
		if terminated && c.journal != nil {
			if err := c.retireTerminated(ctx, sid); err != nil {
				return "", rx.Result{}, err
			}
		}
		if lost || terminated {
			if !terminated {
				// The PCF supplied a resource for an unsuccessful grant.
				// Retire it even if the calling SIP transaction just ended.
				cleanup, stop := context.WithTimeout(context.Background(), cfg.Timeout)
				defer stop()
				if err := c.STR(cleanup, sid, 1); err != nil {
					return "", rx.Result{}, err
				}
			}
			return "", rx.Result{Code: codeNoSession, Experimental: true}, nil
		}
	}
	return sid, r, nil
}

// STR deletes the application session.
func (c *Client) STR(ctx context.Context, sid string, cause uint32) error {
	return c.deleteSession(ctx, sid, nil)
}

func result(code int) rx.Result {
	switch {
	case code/100 == 2:
		return rx.Result{Code: codeSuccess}
	case code == 403:
		return rx.Result{Code: codeNotAuthorized, Experimental: true}
	case code == 404:
		return rx.Result{Code: codeNoSession, Experimental: true}
	}
	return rx.Result{Code: codeUnableToComply}
}

// do sends a JSON request and decodes a JSON answer.
func (c *Client) do(ctx context.Context, method, uri, ctype string, in, out any) (int, string, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, "", err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, uri, body)
	if err != nil {
		return 0, "", err
	}
	if in != nil {
		req.Header.Set("Content-Type", ctype)
	}
	req.Header.Set("Accept", "application/json, application/problem+json")
	resp, err := c.http.Do(req)
	if err != nil {
		if c.journal != nil {
			if ctx.Err() != nil {
				return 0, "", ctx.Err()
			}
			return 0, "", errors.New("n5: PCF request failed")
		}
		return 0, "", fmt.Errorf("n5: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var pd ProblemDetails
		if c.journal == nil && json.Unmarshal(b, &pd) == nil && pd.Cause != "" {
			c.log.Info("PCF refused", "method", method, "status", resp.StatusCode, "cause", pd.Cause, "detail", pd.Detail)
		}
		return resp.StatusCode, "", nil
	}
	if out != nil && len(b) > 0 {
		_ = json.Unmarshal(b, out)
	}
	return resp.StatusCode, resp.Header.Get("Location"), nil
}

// PcfBinding is the BSF's record of a UE's PCF (TS 29.521).
type PcfBinding struct {
	PcfFqdn        string `json:"pcfFqdn"`
	PcfIPEndPoints []struct {
		IPv4Address string `json:"ipv4Address"`
		IPv6Address string `json:"ipv6Address"`
		Port        int    `json:"port"`
	} `json:"pcfIpEndPoints"`
}

// discover finds the PCF serving a UE address through the BSF.
func (c *Client) discover(ctx context.Context, ue netip.Addr) (string, error) {
	q := url.Values{}
	if ue.Is4() {
		q.Set("ipv4Addr", ue.String())
	} else {
		q.Set("ipv6Prefix", ue.String()+"/128")
	}
	var b PcfBinding
	code, _, err := c.do(ctx, http.MethodGet, strings.TrimRight(c.conf().BSF, "/")+"/nbsf-management/v1/pcfBindings?"+q.Encode(), "", nil, &b)
	if err != nil {
		return "", err
	}
	if code != 200 {
		return "", fmt.Errorf("%w (BSF answered %d)", errNoPCF, code)
	}
	for _, ep := range b.PcfIPEndPoints {
		port := ep.Port
		if port == 0 {
			port = 80
		}
		if ep.IPv4Address != "" {
			return "http://" + net.JoinHostPort(ep.IPv4Address, fmt.Sprint(port)), nil
		}
		if ep.IPv6Address != "" {
			return "http://" + net.JoinHostPort(ep.IPv6Address, fmt.Sprint(port)), nil
		}
	}
	if b.PcfFqdn != "" {
		return "http://" + b.PcfFqdn, nil
	}
	return "", errNoPCF
}

// ---------------------------------------------------------------- notifications

// Rx Specific-Action values the P-CSCF already handles.
const (
	actionSuccessAllocation = 8
	actionFailedAllocation  = 9
	actionLossOfBearer      = 2
)

// Handler serves the PCF's notifications: POST /n5/{sid}/notify and
// /n5/{sid}/terminate.
func (c *Client) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /n5/{sid}/notify", func(w http.ResponseWriter, r *http.Request) {
		sid := c.await(r)
		var n EventsNotification
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&n); err != nil {
			http.Error(w, "bad notification", http.StatusBadRequest)
			return
		}
		var acts []uint32
		for _, e := range n.EvNotifs {
			switch e.Event {
			case "FAILED_RESOURCES_ALLOCATION":
				acts = append(acts, actionFailedAllocation)
			case "SUCCESSFUL_RESOURCES_ALLOCATION":
				acts = append(acts, actionSuccessAllocation)
			case "QOS_NOTIF":
				acts = append(acts, actionLossOfBearer)
			}
		}
		c.smu.Lock()
		pending := c.pendingCreates[sid]
		if pending != nil {
			for _, action := range acts {
				if action == actionFailedAllocation || action == actionLossOfBearer {
					pending.lost = true
				}
			}
		}
		_, known := c.sessions[sid]
		c.smu.Unlock()
		if f := c.OnReAuth; f != nil && known && len(acts) > 0 {
			safe.Go(c.log, "n5 event", func() { f(sid, acts) })
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /n5/{sid}/terminate", func(w http.ResponseWriter, r *http.Request) {
		sid := c.await(r)
		var t TerminationInfo
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&t)
		c.smu.Lock()
		pending := c.pendingCreates[sid]
		if pending != nil {
			pending.terminated = true
		}
		_, known := c.sessions[sid]
		if c.journal == nil {
			c.forgetSessionLocked(sid)
		}
		c.smu.Unlock()
		if c.journal != nil {
			// An early callback cannot wait for its own create response.
			// Record the termination above and ask the PCF to retry.
			if pending != nil && !known {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if known {
				err := c.retireTerminated(r.Context(), sid)
				// Detach the local owner even when storage is unavailable.
				// The PCF must retry until cleanup is durable.
				if f := c.OnAbort; f != nil && !safe.Run(c.log, "n5 termination", func() { f(sid, 0) }) {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				if err != nil {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
			}
		} else if f := c.OnAbort; f != nil && known {
			safe.Go(c.log, "n5 termination", func() { f(sid, 0) })
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

// Listen serves notifications on addr (HTTP/2 without TLS, and HTTP/1.1). It may
// be a floating address that this node does not hold yet.
func (c *Client) Listen(addr string) (net.Addr, error) {
	lc := net.ListenConfig{Control: failover.BindControl}
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, err
	}
	p := new(http.Protocols)
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	c.srv = &http.Server{Handler: c.Handler(), Protocols: p, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = c.srv.Serve(ln) }()
	return ln.Addr(), nil
}

// Close stops the notification listener.
func (c *Client) Close() {
	if c.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = c.srv.Shutdown(ctx)
	}
}

// Sessions is the number of live application sessions.
func (c *Client) Sessions() int {
	c.smu.Lock()
	defer c.smu.Unlock()
	return len(c.sessions)
}
