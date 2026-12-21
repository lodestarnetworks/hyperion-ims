// Package ifc parses the IMS subscription document the HSS returns in Cx
// User-Data (TS 29.228 Annex D/E) and evaluates initial Filter Criteria
// against requests (TS 29.228 Annex F, TS 23.218).
package ifc

import (
	"encoding/xml"
	"errors"
	"regexp"
	"sort"
	"strings"
	"sync"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Session cases.
const (
	Originating             = 0
	TerminatingRegistered   = 1
	TerminatingUnregistered = 2
	OriginatingUnregistered = 3
	OriginatingCDIV         = 4
)

// Registration types for REGISTER triggers.
const (
	RegInitial = 0
	RegRe      = 1
	RegDe      = 2
)

// Subscription is the parsed IMSSubscription.
type Subscription struct {
	PrivateID string           `json:"private_id"`
	Profiles  []ServiceProfile `json:"profiles"`
}

// ServiceProfile groups public identities with their iFCs.
type ServiceProfile struct {
	Identities     []PublicIdentity `json:"identities"`
	IFCs           []IFC            `json:"ifcs"`
	MediaProfileID *int             `json:"media_profile_id,omitempty"`
	SharedIFCSets  []int            `json:"shared_ifc_sets,omitempty"`
}

// PublicIdentity is one IMPU of a profile.
type PublicIdentity struct {
	URI          string `json:"uri"`
	Barred       bool   `json:"barred"`
	IdentityType int    `json:"identity_type"`
	Wildcard     string `json:"wildcard,omitempty"`
	DisplayName  string `json:"display_name,omitempty"`
}

// IFC is one initial Filter Criteria.
type IFC struct {
	Priority    int           `json:"priority"`
	Trigger     *TriggerPoint `json:"trigger,omitempty"`
	AS          AppServer     `json:"as"`
	ProfilePart *int          `json:"profile_part,omitempty"`
}

// TriggerPoint is a CNF or DNF expression of SPTs.
type TriggerPoint struct {
	CNF  bool  `json:"cnf"`
	SPTs []SPT `json:"spts"`
}

// SPT is one service point trigger.
type SPT struct {
	Negated     bool   `json:"negated"`
	Groups      []int  `json:"groups"`
	Method      string `json:"method,omitempty"`
	RequestURI  string `json:"request_uri,omitempty"`
	Header      string `json:"header,omitempty"`
	Content     string `json:"content,omitempty"`
	SessionCase *int   `json:"session_case,omitempty"`
	SDPLine     string `json:"sdp_line,omitempty"`
	SDPContent  string `json:"sdp_content,omitempty"`
	RegTypes    []int  `json:"registration_types,omitempty"`
}

// AppServer is the target of an iFC.
type AppServer struct {
	ServerName              string `json:"server_name"`
	DefaultHandling         int    `json:"default_handling"` // 0 SESSION_CONTINUED, 1 SESSION_TERMINATED
	ServiceInfo             string `json:"service_info,omitempty"`
	IncludeRegisterRequest  bool   `json:"include_register_request,omitempty"`
	IncludeRegisterResponse bool   `json:"include_register_response,omitempty"`
}

// XML shapes (namespace-agnostic).
type xSub struct {
	PrivateID string `xml:"PrivateID"`
	Profiles  []struct {
		Identities []struct {
			Barring  *int   `xml:"BarringIndication"`
			Identity string `xml:"Identity"`
			Ext      *struct {
				IdentityType int `xml:"IdentityType"`
				Ext          *struct {
					DisplayName string `xml:"DisplayName"`
					Ext         *struct {
						Wildcarded string `xml:"Extension>WildcardedIMPU"`
					} `xml:"Extension"`
					WildcardedIMPU string `xml:"WildcardedIMPU"`
				} `xml:"Extension"`
			} `xml:"Extension"`
		} `xml:"PublicIdentity"`
		CNAuth *struct {
			MediaProfileID *int `xml:"SubscribedMediaProfileId"`
		} `xml:"CoreNetworkServicesAuthorization"`
		IFCs []struct {
			Priority int `xml:"Priority"`
			Trigger  *struct {
				CNF  int `xml:"ConditionTypeCNF"`
				SPTs []struct {
					Negated    int    `xml:"ConditionNegated"`
					Groups     []int  `xml:"Group"`
					RequestURI string `xml:"RequestURI"`
					Method     string `xml:"Method"`
					Header     *struct {
						Header  string `xml:"Header"`
						Content string `xml:"Content"`
					} `xml:"SIPHeader"`
					SessionCase *int `xml:"SessionCase"`
					SDP         *struct {
						Line    string `xml:"Line"`
						Content string `xml:"Content"`
					} `xml:"SessionDescription"`
					Ext *struct {
						RegType []int `xml:"RegistrationType"`
					} `xml:"Extension"`
				} `xml:"SPT"`
			} `xml:"TriggerPoint"`
			AS struct {
				ServerName      string `xml:"ServerName"`
				DefaultHandling int    `xml:"DefaultHandling"`
				ServiceInfo     string `xml:"ServiceInfo"`
				Ext             *struct {
					IncReq *struct{} `xml:"IncludeRegisterRequest"`
					IncRes *struct{} `xml:"IncludeRegisterResponse"`
				} `xml:"Extension"`
			} `xml:"ApplicationServer"`
			ProfilePart *int `xml:"ProfilePartIndicator"`
		} `xml:"InitialFilterCriteria"`
		Ext *struct {
			Shared []int `xml:"SharedIFCSetID"`
		} `xml:"Extension"`
	} `xml:"ServiceProfile"`
}

// ErrEmpty is returned for an empty document.
var ErrEmpty = errors.New("ifc: empty user data")

// Parse decodes an IMSSubscription document.
func Parse(b []byte) (*Subscription, error) {
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil, ErrEmpty
	}
	var x xSub
	if err := xml.Unmarshal(b, &x); err != nil {
		return nil, err
	}
	s := &Subscription{PrivateID: strings.TrimSpace(x.PrivateID)}
	for _, xp := range x.Profiles {
		var p ServiceProfile
		for _, xi := range xp.Identities {
			pi := PublicIdentity{URI: strings.TrimSpace(xi.Identity)}
			if xi.Barring != nil && *xi.Barring == 1 {
				pi.Barred = true
			}
			if xi.Ext != nil {
				pi.IdentityType = xi.Ext.IdentityType
				if e := xi.Ext.Ext; e != nil {
					pi.DisplayName = e.DisplayName
					pi.Wildcard = e.WildcardedIMPU
					if e.Ext != nil && e.Ext.Wildcarded != "" {
						pi.Wildcard = e.Ext.Wildcarded
					}
				}
			}
			p.Identities = append(p.Identities, pi)
		}
		if xp.CNAuth != nil {
			p.MediaProfileID = xp.CNAuth.MediaProfileID
		}
		if xp.Ext != nil {
			p.SharedIFCSets = xp.Ext.Shared
		}
		for _, xf := range xp.IFCs {
			f := IFC{Priority: xf.Priority, ProfilePart: xf.ProfilePart,
				AS: AppServer{ServerName: strings.TrimSpace(xf.AS.ServerName), DefaultHandling: xf.AS.DefaultHandling, ServiceInfo: xf.AS.ServiceInfo}}
			if e := xf.AS.Ext; e != nil {
				f.AS.IncludeRegisterRequest = e.IncReq != nil
				f.AS.IncludeRegisterResponse = e.IncRes != nil
			}
			if xt := xf.Trigger; xt != nil {
				t := &TriggerPoint{CNF: xt.CNF == 1}
				for _, xs := range xt.SPTs {
					sp := SPT{Negated: xs.Negated == 1, Groups: xs.Groups, Method: strings.TrimSpace(xs.Method),
						RequestURI: strings.TrimSpace(xs.RequestURI), SessionCase: xs.SessionCase}
					if len(sp.Groups) == 0 {
						sp.Groups = []int{0}
					}
					if xs.Header != nil {
						sp.Header, sp.Content = strings.TrimSpace(xs.Header.Header), strings.TrimSpace(xs.Header.Content)
					}
					if xs.SDP != nil {
						sp.SDPLine, sp.SDPContent = strings.TrimSpace(xs.SDP.Line), strings.TrimSpace(xs.SDP.Content)
					}
					if xs.Ext != nil {
						sp.RegTypes = xs.Ext.RegType
					}
					t.SPTs = append(t.SPTs, sp)
				}
				f.Trigger = t
			}
			p.IFCs = append(p.IFCs, f)
		}
		sort.SliceStable(p.IFCs, func(i, j int) bool { return p.IFCs[i].Priority < p.IFCs[j].Priority })
		s.Profiles = append(s.Profiles, p)
	}
	return s, nil
}

// find locates an identity of the subscription: by its key, so tel:44..
// and tel:+44.. are one identity, and by its '+' form, so
// sip:+44..@d;user=phone finds the sip:44..@d an HSS template wrote beside
// tel:44.. (see sip.PlusIdentities).
func (s *Subscription) find(impu string) (int, int, bool) {
	want := sip.IdentityKey(impu)
	type at struct{ p, i int }
	var uris []string
	var pos []at
	for p := range s.Profiles {
		for i, id := range s.Profiles[p].Identities {
			if id.URI != "" {
				uris = append(uris, id.URI)
				pos = append(pos, at{p, i})
			}
		}
	}
	plus := sip.PlusIdentities(uris)
	for k := range uris {
		if sip.IdentityKey(uris[k]) == want || sip.IdentityKey(plus[k]) == want {
			return pos[k].p, pos[k].i, true
		}
	}
	return 0, 0, false
}

// ProfileFor returns the service profile holding an identity (matching by
// identity key, so sip:+44..;user=phone, tel:+44.. and an HSS's
// sip:44..@d/tel:44.. spellings compare properly).
func (s *Subscription) ProfileFor(impu string) *ServiceProfile {
	if p, _, ok := s.find(impu); ok {
		return &s.Profiles[p]
	}
	for i := range s.Profiles {
		for _, id := range s.Profiles[i].Identities {
			if id.Wildcard != "" && wildcardMatch(id.Wildcard, impu) {
				return &s.Profiles[i]
			}
		}
	}
	return nil
}

// Identity returns the PublicIdentity entry for an IMPU.
func (s *Subscription) Identity(impu string) *PublicIdentity {
	if p, i, ok := s.find(impu); ok {
		return &s.Profiles[p].Identities[i]
	}
	return nil
}

// AllIdentities lists every IMPU in the subscription.
func (s *Subscription) AllIdentities() []PublicIdentity {
	var out []PublicIdentity
	for _, p := range s.Profiles {
		out = append(out, p.Identities...)
	}
	return out
}

func wildcardMatch(pattern, impu string) bool {
	// TS 23.003 §13.5: "!.*!" style regular expression delimited by '!'.
	expr := strings.ReplaceAll(regexp.QuoteMeta(pattern), `!\.\*!`, ".*")
	expr = strings.ReplaceAll(expr, "!", "")
	re, err := compile("^" + expr + "$")
	return err == nil && re.MatchString(impu)
}

var reCache sync.Map // pattern -> *regexp.Regexp

func compile(p string) (*regexp.Regexp, error) {
	if v, ok := reCache.Load(p); ok {
		return v.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, err
	}
	reCache.Store(p, re)
	return re, nil
}

// Context describes the request being evaluated.
type Context struct {
	Msg         *sip.Message
	SessionCase int
	RegType     int // for REGISTER
	Registered  bool
}

// Matches evaluates the iFC against a request.
func (f *IFC) Matches(c *Context) bool {
	if f.ProfilePart != nil {
		if *f.ProfilePart == 0 && !c.Registered || *f.ProfilePart == 1 && c.Registered {
			return false
		}
	}
	if f.Trigger == nil || len(f.Trigger.SPTs) == 0 {
		return true
	}
	groups := map[int][]bool{}
	var order []int
	for i := range f.Trigger.SPTs {
		sp := &f.Trigger.SPTs[i]
		v := sp.eval(c)
		if sp.Negated {
			v = !v
		}
		for _, g := range sp.Groups {
			if _, ok := groups[g]; !ok {
				order = append(order, g)
			}
			groups[g] = append(groups[g], v)
		}
	}
	if f.Trigger.CNF {
		// AND of groups, each group an OR of its SPTs.
		for _, g := range order {
			any := false
			for _, v := range groups[g] {
				any = any || v
			}
			if !any {
				return false
			}
		}
		return true
	}
	// DNF: OR of groups, each group an AND of its SPTs.
	for _, g := range order {
		all := true
		for _, v := range groups[g] {
			all = all && v
		}
		if all {
			return true
		}
	}
	return false
}

func (sp *SPT) eval(c *Context) bool {
	m := c.Msg
	switch {
	case sp.Method != "":
		if !strings.EqualFold(sp.Method, m.Method) {
			return false
		}
		if m.Method == sip.MethodRegister && len(sp.RegTypes) > 0 {
			for _, t := range sp.RegTypes {
				if t == c.RegType {
					return true
				}
			}
			return false
		}
		return true
	case sp.RequestURI != "":
		re, err := compile(sp.RequestURI)
		return err == nil && re.MatchString(m.RequestURI)
	case sp.Header != "":
		name := sip.CanonicalName(sp.Header)
		values := m.GetAll(name)
		if sp.Content == "" {
			return len(values) > 0
		}
		re, err := compile(sp.Content)
		if err != nil {
			return false
		}
		for _, v := range values {
			if re.MatchString(v) {
				return true
			}
		}
		return false
	case sp.SessionCase != nil:
		return *sp.SessionCase == c.SessionCase
	case sp.SDPLine != "":
		if len(m.Body) == 0 || !strings.Contains(m.ContentType(), "sdp") {
			return false
		}
		var re *regexp.Regexp
		if sp.SDPContent != "" {
			var err error
			if re, err = compile(sp.SDPContent); err != nil {
				return false
			}
		}
		for _, line := range strings.Split(string(m.Body), "\n") {
			line = strings.TrimRight(line, "\r")
			if len(line) < 2 || line[1] != '=' || !strings.EqualFold(line[:1], sp.SDPLine) {
				continue
			}
			if re == nil || re.MatchString(line[2:]) {
				return true
			}
		}
		return false
	}
	return false
}

// Next returns the first iFC with priority greater than after (use -1 to
// start) that matches, from the profile serving impu.
func (s *Subscription) Next(impu string, after int, c *Context) *IFC {
	p := s.ProfileFor(impu)
	if p == nil {
		return nil
	}
	for i := range p.IFCs {
		f := &p.IFCs[i]
		if f.Priority <= after {
			continue
		}
		if f.Matches(c) {
			return f
		}
	}
	return nil
}
