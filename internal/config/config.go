// Package config defines the Hyperion IMS configuration: one YAML document
// that the console edits, validated as a whole and applied without a restart
// (listener and Diameter changes are reconciled; everything else is read per
// request through an atomic pointer).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// SMSPrivacyRequired is the service owner's process-wide content privacy pin.
// A nonempty value other than "0" is fail-closed, including a misspelling.
func SMSPrivacyRequired() bool {
	value := os.Getenv("HYPERION_REQUIRE_SMS_PRIVACY")
	return value != "" && value != "0"
}

// Duration is a time.Duration that marshals as "32s".
type Duration struct{ time.Duration }

// MarshalYAML implements yaml.Marshaler.
func (d Duration) MarshalYAML() (any, error) { return d.String(), nil }

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("invalid duration %q", n.Value)
	}
	d.Duration = v
	return nil
}

// MarshalJSON implements json.Marshaler.
func (d Duration) MarshalJSON() ([]byte, error) { return []byte(`"` + d.String() + `"`), nil }

// UnmarshalJSON implements json.Unmarshaler.
func (d *Duration) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		d.Duration = 0
		return nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q", s)
	}
	d.Duration = v
	return nil
}

// D builds a Duration.
func D(v time.Duration) Duration { return Duration{v} }

// Config is the whole configuration.
type Config struct {
	Node        NodeInfo       `yaml:"node" json:"node"`
	IMS         IMS            `yaml:"ims" json:"ims"`
	Listeners   []Listener     `yaml:"listeners" json:"listeners"`
	Diameter    Diameter       `yaml:"diameter" json:"diameter"`
	PCSCF       PCSCF          `yaml:"pcscf" json:"pcscf"`
	ICSCF       ICSCF          `yaml:"icscf" json:"icscf"`
	SCSCF       SCSCF          `yaml:"scscf" json:"scscf"`
	TAS         TAS            `yaml:"tas" json:"tas"`
	SMS         SMS            `yaml:"sms" json:"sms"`
	Accounts    Accounts       `yaml:"accounts" json:"accounts"`
	Routing     Routing        `yaml:"routing" json:"routing"`
	Emergency   EmergencyRoute `yaml:"emergency" json:"emergency"`
	SIPGuard    SIPGuard       `yaml:"sip_guard" json:"sip_guard"`
	Admission   Admission      `yaml:"admission,omitempty" json:"admission"`
	Overload    Overload       `yaml:"overload,omitempty" json:"overload"`
	Media       Media          `yaml:"media" json:"media"`
	Timers      Timers         `yaml:"timers" json:"timers"`
	HTTP        HTTP           `yaml:"http" json:"http"`
	Trace       Trace          `yaml:"trace" json:"trace"`
	Log         Log            `yaml:"log" json:"log"`
	Performance Performance    `yaml:"performance" json:"performance"`
	Data        DataDir        `yaml:"data" json:"data"`
	Security    Security       `yaml:"security" json:"security"`
	Cluster     Cluster        `yaml:"cluster" json:"cluster"`
	TURN        TURN           `yaml:"turn" json:"turn"`
	Extra       map[string]any `yaml:",inline" json:"-"`
	Hosts       []HostEntry    `yaml:"hosts" json:"hosts"`
}

// NodeInfo identifies this instance.
type NodeInfo struct {
	Name string `yaml:"name" json:"name"`
	Site string `yaml:"site" json:"site"`
}

// IMS holds the home network identity.
type IMS struct {
	Domain       string   `yaml:"domain" json:"domain"`               // home domain / realm, e.g. ims.mnc070.mcc999.3gppnetwork.org
	ExtraDomains []string `yaml:"extra_domains" json:"extra_domains"` // other domains treated as home
	MCC          string   `yaml:"mcc" json:"mcc"`
	MNC          string   `yaml:"mnc" json:"mnc"`
	CountryCode  string   `yaml:"country_code" json:"country_code"` // E.164 country code, e.g. "44"
	// NationalPrefix and InternationalPrefix normalise dialled numbers.
	NationalPrefix      string `yaml:"national_prefix" json:"national_prefix"`
	InternationalPrefix string `yaml:"international_prefix" json:"international_prefix"`
	// AllowedSubscribers limits who may register, and so use this IMS:
	// patterns with * and ? wildcards matched against the IMSI, the private
	// identity and the public identity, such as "001010*214" or
	// "sip:+447700900001@*". Empty allows every subscriber.
	AllowedSubscribers []string `yaml:"allowed_subscribers,omitempty" json:"allowed_subscribers"`
}

// SubscriberAllowed reports whether a subscriber, given by any of its
// identities (private identity, public identities), may register here.
func (c *Config) SubscriberAllowed(ids ...string) bool {
	if len(c.IMS.AllowedSubscribers) == 0 {
		return true
	}
	for _, p := range c.IMS.AllowedSubscribers {
		p = strings.ToLower(strings.TrimSpace(p))
		for _, id := range ids {
			for _, form := range identityForms(id) {
				if glob(p, form) {
					return true
				}
			}
		}
	}
	return false
}

// identityForms lists the ways an identity can be written in a pattern:
// as given, without its scheme, and its user part (the IMSI of an IMS AKA
// private identity, the number of a tel URI).
func identityForms(id string) []string {
	id = strings.ToLower(strings.TrimSpace(id))
	if id == "" {
		return nil
	}
	out := []string{id}
	bare := id
	for _, scheme := range []string{"sips:", "sip:", "tel:"} {
		bare = strings.TrimPrefix(bare, scheme)
	}
	if i := strings.IndexAny(bare, ";?"); i >= 0 {
		bare = bare[:i]
	}
	out = append(out, bare)
	if user, _, ok := strings.Cut(bare, "@"); ok {
		out = append(out, user)
	}
	return out
}

// glob matches s against a pattern with * (any run) and ? (one character).
func glob(p, s string) bool {
	star, mark := -1, 0
	i, j := 0, 0
	for j < len(s) {
		switch {
		case i < len(p) && p[i] == '*':
			star, mark = i, j
			i++
		case i < len(p) && (p[i] == '?' || p[i] == s[j]):
			i++
			j++
		case star >= 0:
			i = star + 1
			mark++
			j = mark
		default:
			return false
		}
	}
	for i < len(p) && p[i] == '*' {
		i++
	}
	return i == len(p)
}

// Listener is one named socket group.
type Listener struct {
	Name      string `yaml:"name" json:"name"`
	Proto     string `yaml:"proto" json:"proto"` // udp, tcp, tls, ws, wss
	Address   string `yaml:"address" json:"address"`
	Advertise string `yaml:"advertise,omitempty" json:"advertise,omitempty"`
	Workers   int    `yaml:"workers,omitempty" json:"workers,omitempty"`
	TLSCert   string `yaml:"tls_cert,omitempty" json:"tls_cert,omitempty"`
	TLSKey    string `yaml:"tls_key,omitempty" json:"tls_key,omitempty"`
	DSCP      int    `yaml:"dscp,omitempty" json:"dscp,omitempty"`
	// DialFromPort makes the connections a TCP listener opens itself come
	// from its own port (5060) instead of a port the system picks: for a
	// P-CSCF whose handsets sit behind a firewall that only lets traffic
	// to the SIP port back in.
	DialFromPort bool `yaml:"dial_from_port,omitempty" json:"dial_from_port,omitempty"`
	// Origins, for a ws or wss listener, are the web sites whose pages may
	// connect, separated by spaces or commas ("https://phone.example.com");
	// empty lets a page from any site connect. Phones and other clients
	// that are not browsers send no origin and are not affected.
	Origins string `yaml:"origins,omitempty" json:"origins,omitempty"`
}

// DiameterPeer is a Diameter peer this node connects to or accepts.
type DiameterPeer struct {
	Host         string   `yaml:"host" json:"host"`
	Realm        string   `yaml:"realm" json:"realm"`
	Address      string   `yaml:"address" json:"address"`
	Transport    string   `yaml:"transport" json:"transport"` // tcp | sctp
	Applications []string `yaml:"applications" json:"applications"`
	// Sources are the addresses or networks the peer may connect to this
	// node's Diameter listeners from, besides the IP of Address. A peer
	// that connects in and has no address needs them.
	Sources []string `yaml:"sources,omitempty" json:"sources,omitempty"`
}

// DiameterIdentity is a function's Diameter identity.
type DiameterIdentity struct {
	OriginHost  string `yaml:"origin_host" json:"origin_host"`
	OriginRealm string `yaml:"origin_realm" json:"origin_realm"`
	Listen      string `yaml:"listen,omitempty" json:"listen,omitempty"` // optional inbound listener ("tcp://:3869")
}

// Diameter holds peers shared by all functions.
type Diameter struct {
	// Open5GS280IMSIOnly sends the IMSI alone in Cx User-Name to Open5GS
	// 2.8.0. Only matching IMSI-derived home identities are accepted.
	Open5GS280IMSIOnly bool           `yaml:"open5gs_280_imsi_only,omitempty" json:"open5gs_280_imsi_only,omitempty"`
	Peers              []DiameterPeer `yaml:"peers" json:"peers"`
	WatchdogInterval   Duration       `yaml:"watchdog_interval" json:"watchdog_interval"`
	RequestTimeout     Duration       `yaml:"request_timeout" json:"request_timeout"`
	// AllowUnknownPeers lets hosts that are not configured peers connect
	// to the Diameter listeners, and configured peers that have neither an
	// address nor sources connect from anywhere. Off, each peer is admitted
	// only from its own addresses. A configured peer's name is never
	// admitted from another address.
	AllowUnknownPeers bool `yaml:"allow_unknown_peers,omitempty" json:"allow_unknown_peers,omitempty"`
}

// PCSCF configures the P-CSCF.
type PCSCF struct {
	Enabled   bool             `yaml:"enabled" json:"enabled"`
	Listeners []string         `yaml:"listeners" json:"listeners"`
	Aliases   []string         `yaml:"aliases" json:"aliases"`
	Diameter  DiameterIdentity `yaml:"diameter" json:"diameter"`
	// ICSCF is where initial REGISTERs go (default: the home domain).
	ICSCF string `yaml:"icscf" json:"icscf"`
	// CoreListener is the listener used towards I/S-CSCF (default: first).
	CoreListener string    `yaml:"core_listener" json:"core_listener"`
	IPsec        IPsec     `yaml:"ipsec" json:"ipsec"`
	Rx           Rx        `yaml:"rx" json:"rx"`
	Emergency    Emergency `yaml:"emergency" json:"emergency"`
	Media        string    `yaml:"media" json:"media"` // none | builtin | rtpengine
	// Transcode lets the built-in relay translate for phones and peers
	// with no codec in common (it offers the codecs it can transcode to).
	Transcode bool `yaml:"transcode,omitempty" json:"transcode"`
	NAT       bool `yaml:"nat" json:"nat"` // record the source address of UEs behind NAT
	// OwnAddresses says every handset has an address of its own (an IMS
	// APN, no NAT): a registration from an address then replaces what
	// other subscribers registered from it, because the gateway has given
	// the address to a new handset and the earlier one left without
	// deregistering.
	OwnAddresses bool `yaml:"own_addresses,omitempty" json:"own_addresses"`
	Subscribe    bool `yaml:"subscribe_reg_event" json:"subscribe_reg_event"`
	// Unprotected decides what happens to a request from a handset that
	// registered with IPsec (sec-agree) but sent the request outside its
	// security associations. reject (the default) refuses it with 403, as
	// TS 33.203 §7 and TS 24.229 §5.2.6.3 expect: once registered, a
	// handset's requests must arrive integrity protected. A BYE is still
	// let through, so that a call never outlives its signalling. An answer
	// to a request that went to the handset over its security associations
	// counts only if it comes over them too. allow keeps the earlier
	// behaviour (the handset is recognised by its address alone, and an
	// answer by the request it carries).
	Unprotected string `yaml:"unprotected" json:"unprotected"`
	// VisitedNetworkID is the P-Visited-Network-ID this P-CSCF puts in
	// every REGISTER (TS 24.229 §5.2.2.1): the pre-provisioned name of the
	// network the handset is attached to, as the home network knows it.
	// The I-CSCF passes it to the HSS in the UAR (Visited-Network-
	// Identifier, mandatory in TS 29.229). Default: the IMS domain.
	VisitedNetworkID string     `yaml:"visited_network_id,omitempty" json:"visited_network_id"`
	Headers          HeaderPlan `yaml:"headers" json:"headers"`
}

// HeaderPlan lists header manipulation at a trust boundary.
type HeaderPlan struct {
	StripFromUE []string `yaml:"strip_from_ue" json:"strip_from_ue"`
}

// IPsec configures sec-agree (TS 33.203).
type IPsec struct {
	Enabled    bool     `yaml:"enabled" json:"enabled"`
	PortC      int      `yaml:"port_c" json:"port_c"`
	PortCAlt   int      `yaml:"port_c_alt,omitempty" json:"port_c_alt,omitempty"` // second protected client port during authenticated re-registration
	PortS      int      `yaml:"port_s" json:"port_s"`
	Integrity  []string `yaml:"integrity" json:"integrity"`   // hmac-sha-1-96, hmac-md5-96
	Encryption []string `yaml:"encryption" json:"encryption"` // null, aes-cbc, des-ede3-cbc
	SPIMin     uint32   `yaml:"spi_min" json:"spi_min"`
	SPIMax     uint32   `yaml:"spi_max" json:"spi_max"`
	Address    string   `yaml:"address" json:"address"` // P-CSCF address on the UE side (default: first listener)
	// Addresses serves IPsec on several UE-facing addresses (an IPv4 and
	// an IPv6 P-CSCF), each with its own protected ports and SPI range;
	// it takes the place of address, port_c, port_s, spi_min and spi_max
	// (an entry's zero values default to those). A handset gets the
	// entry for the address its REGISTER arrived on, else one of its
	// address family.
	Addresses []IPsecAddress `yaml:"addresses,omitempty" json:"addresses,omitempty"`
}

// IPsecAddress is one UE-facing IPsec endpoint of the P-CSCF.
type IPsecAddress struct {
	Address  string `yaml:"address" json:"address"`
	PortC    int    `yaml:"port_c,omitempty" json:"port_c"`
	PortCAlt int    `yaml:"port_c_alt,omitempty" json:"port_c_alt,omitempty"`
	PortS    int    `yaml:"port_s,omitempty" json:"port_s"`
	SPIMin   uint32 `yaml:"spi_min,omitempty" json:"spi_min"`
	SPIMax   uint32 `yaml:"spi_max,omitempty" json:"spi_max"`
}

// Sides lists the UE-facing IPsec endpoints: the addresses list, or the
// single address (possibly empty: the first P-CSCF listener's) with the
// top-level ports and SPI range. Zero values take the top-level ones.
func (s IPsec) Sides() []IPsecAddress {
	if len(s.Addresses) == 0 {
		return []IPsecAddress{{Address: s.Address, PortC: s.PortC, PortCAlt: s.PortCAlt, PortS: s.PortS, SPIMin: s.SPIMin, SPIMax: s.SPIMax}}
	}
	out := make([]IPsecAddress, len(s.Addresses))
	for i, a := range s.Addresses {
		if a.PortC == 0 {
			a.PortC = s.PortC
		}
		if a.PortCAlt == 0 {
			a.PortCAlt = s.PortCAlt
		}
		if a.PortS == 0 {
			a.PortS = s.PortS
		}
		if a.SPIMin == 0 && a.SPIMax == 0 {
			a.SPIMin, a.SPIMax = s.SPIMin, s.SPIMax
		}
		out[i] = a
	}
	return out
}

// Rx configures QoS towards the PCRF.
type Rx struct {
	Enabled       bool   `yaml:"enabled" json:"enabled"`
	PCRFRealm     string `yaml:"pcrf_realm" json:"pcrf_realm"`
	PCRFHost      string `yaml:"pcrf_host" json:"pcrf_host"`
	SignallingAAR bool   `yaml:"signalling_aar" json:"signalling_aar"`
	// ChargingID sends the call's IMS charging identifier to the PCRF
	// (AF-Charging-Identifier, with the charging-correlation action). On by
	// default. Turn it off for a PCRF that copies it into its Gx rules
	// when the gateway refuses rules that carry it (result 5004).
	ChargingID        *bool `yaml:"charging_id,omitempty" json:"charging_id"`
	ReleaseOnAbort    bool  `yaml:"release_on_abort" json:"release_on_abort"`
	DeregOnBearerLoss bool  `yaml:"dereg_on_bearer_loss" json:"dereg_on_bearer_loss"`
	// Interface is "rx" (Diameter to a PCRF, 4G) or "n5" (HTTP/2 to a 5G
	// PCF, TS 29.514), or "mixed" for per-registration selection.
	LTEPools  []string `yaml:"lte_pools,omitempty" json:"lte_pools,omitempty"`
	NRPools   []string `yaml:"nr_pools,omitempty" json:"nr_pools,omitempty"`
	Interface string   `yaml:"interface,omitempty" json:"interface"`
	// N5: the PCF's address, or the BSF that finds each UE's PCF; and where
	// the PCF sends notifications (this node's listener and its address).
	N5Recovery      bool   `yaml:"n5_recovery,omitempty" json:"n5_recovery,omitempty"`
	N5RecoveryLimit int    `yaml:"n5_recovery_limit,omitempty" json:"n5_recovery_limit,omitempty"`
	PCF             string `yaml:"pcf,omitempty" json:"pcf"`
	BSF             string `yaml:"bsf,omitempty" json:"bsf"`
	NotifyListen    string `yaml:"notify_listen,omitempty" json:"notify_listen"`
	NotifyURI       string `yaml:"notify_uri,omitempty" json:"notify_uri"`
	AFAppID         string `yaml:"af_app_id,omitempty" json:"af_app_id"`
	DNN             string `yaml:"dnn,omitempty" json:"dnn"`
}

// N5Config returns the N5 client settings.
func (r Rx) N5Config() (pcf, bsf, notify, appID, dnn string) {
	return r.PCF, r.BSF, r.NotifyURI, r.AFAppID, r.DNN
}

// Emergency configures emergency session handling at the P-CSCF.
type Emergency struct {
	Enabled bool     `yaml:"enabled" json:"enabled"`
	Numbers []string `yaml:"numbers" json:"numbers"` // dialled strings treated as emergency
	ECSCF   string   `yaml:"ecscf" json:"ecscf"`     // E-CSCF route; empty: handsets are sent to another network (380)
}

// EmergencyRoute is how this node's S-CSCF, acting as the E-CSCF for SIP
// accounts (TS 24.229 §5.11, TS 23.167), sends their emergency calls out:
// an INVITE to an emergency URN (urn:service:sos...) or number skips the
// application server, barring and charging, presents the caller's number,
// and goes to Trunks in order (call limits do not apply). Without trunks,
// routing rules with "emergency: true" decide. Handsets are not offered
// emergency calls: they are sent to another network with a 380.
type EmergencyRoute struct {
	Numbers []string `yaml:"numbers" json:"numbers"` // dialled numbers that are emergency calls
	Trunks  []string `yaml:"trunks" json:"trunks"`   // in order of preference
	// Dial is the number sent to the trunk (default: as dialled; 999 in
	// the UK, else 112, for emergency URNs).
	Dial string `yaml:"dial,omitempty" json:"dial"`
	// CallbackWindow: after an emergency call, calls to the caller skip
	// barring, forwarding and do-not-disturb for this long, so the
	// emergency service can call back (0s turns it off; default 30m).
	CallbackWindow Duration `yaml:"callback_window" json:"callback_window"`
}

// DialFor is the number an emergency call is sent to a trunk with.
func (e EmergencyRoute) DialFor(dialled, countryCode string) string {
	switch {
	case e.Dial != "":
		return e.Dial
	case dialled != "":
		return dialled
	case countryCode == "44":
		return "999"
	}
	return "112"
}

// RegTimes bounds registration lifetimes.
type RegTimes struct {
	Min     int `yaml:"min_expires" json:"min_expires"`
	Max     int `yaml:"max_expires" json:"max_expires"`
	Default int `yaml:"default_expires" json:"default_expires"`
}

// ICSCF configures the I-CSCF.
type ICSCF struct {
	Enabled   bool             `yaml:"enabled" json:"enabled"`
	Listeners []string         `yaml:"listeners" json:"listeners"`
	Aliases   []string         `yaml:"aliases" json:"aliases"`
	Diameter  DiameterIdentity `yaml:"diameter" json:"diameter"`
	HSSRealm  string           `yaml:"hss_realm" json:"hss_realm"`
	HSSHost   string           `yaml:"hss_host" json:"hss_host"`
	// SCSCFs lists S-CSCFs with their capabilities for selection.
	SCSCFs []SCSCFEntry `yaml:"scscfs" json:"scscfs"`
}

// SCSCFEntry is a selectable S-CSCF.
type SCSCFEntry struct {
	Name         string   `yaml:"name" json:"name"` // sip:scscf.example:6060
	Capabilities []uint32 `yaml:"capabilities" json:"capabilities"`
}

// SCSCF configures the S-CSCF.
type SCSCF struct {
	Enabled      bool             `yaml:"enabled" json:"enabled"`
	Listeners    []string         `yaml:"listeners" json:"listeners"`
	Aliases      []string         `yaml:"aliases" json:"aliases"`
	Name         string           `yaml:"name" json:"name"` // Server-Name, sip:scscf.example:6060
	Diameter     DiameterIdentity `yaml:"diameter" json:"diameter"`
	HSSRealm     string           `yaml:"hss_realm" json:"hss_realm"`
	HSSHost      string           `yaml:"hss_host" json:"hss_host"`
	Auth         Auth             `yaml:"auth" json:"auth"`
	Registration RegTimes         `yaml:"registration" json:"registration"`
	MaxContacts  int              `yaml:"max_contacts" json:"max_contacts"`
	MaxLateAcks  int              `yaml:"max_late_acks,omitempty" json:"max_late_acks,omitempty"`
	RegEvent     bool             `yaml:"reg_event" json:"reg_event"`
	ThirdParty   bool             `yaml:"third_party_registration" json:"third_party_registration"`
	// ServingRestoration allows a cold S-CSCF to recover a single binding
	// from a pinned HSS when the local P-CSCF still owns the authenticated flow.
	ServingRestoration bool `yaml:"serving_restoration,omitempty" json:"serving_restoration,omitempty"`
	// PCSCFRestoration asks the HSS to move a user to a working P-CSCF
	// when the one their calls go through stops answering (TS 23.380 §5.4,
	// SAR-Flags). On by default; HSSs without it ignore the flag.
	PCSCFRestoration *bool `yaml:"pcscf_restoration,omitempty" json:"pcscf_restoration"`
	// AssertedServices are the IMS communication services (ICSIs) the
	// S-CSCF asserts for its users (TS 24.229 §5.4.3.2, RFC 6050): an
	// originating request that asks for one in P-Preferred-Service, or
	// names one in its g.3gpp.icsi-ref feature tag, leaves with it in
	// P-Asserted-Service, for application servers, iFCs and charging.
	// Anything else in P-Preferred-Service is dropped and the request
	// continues. Default: MMTel. [none] asserts nothing.
	AssertedServices []string `yaml:"asserted_services,omitempty" json:"asserted_services"`
	ISC              ISC      `yaml:"isc" json:"isc"`
	Charging         Charging `yaml:"charging" json:"charging"`
	// ICSCF is used to reach terminating users in the home network
	// (default: local I-CSCF if enabled).
	ICSCF string `yaml:"icscf" json:"icscf"`
	// Media anchoring for calls this S-CSCF routes to trunks.
	Media string `yaml:"media" json:"media"` // none | builtin | rtpengine
	// IMPUCheck decides what happens to a registration whose public
	// identity the HSS profile of the authenticated private identity does
	// not list: enforce (the default, also when empty) refuses it, log
	// registers it and reports it.
	IMPUCheck string `yaml:"impu_check,omitempty" json:"impu_check"`
}

// Auth configures authentication at the S-CSCF.
type Auth struct {
	DefaultScheme string   `yaml:"default_scheme" json:"default_scheme"` // Digest-AKAv1-MD5
	NonceTTL      Duration `yaml:"nonce_ttl" json:"nonce_ttl"`
	Vectors       int      `yaml:"vectors" json:"vectors"`
	// SkipProtected lets re-registrations over an integrity protected
	// channel through without a new challenge (TS 24.229 §5.4.1.2.2).
	SkipProtected bool `yaml:"skip_protected" json:"skip_protected"`
}

// ISC configures application server routing.
type ISC struct {
	Enabled bool     `yaml:"enabled" json:"enabled"`
	Timeout Duration `yaml:"timeout" json:"timeout"` // AS no-response before default handling
}

// Charging configures Ro.
type Charging struct {
	Enabled     bool     `yaml:"enabled" json:"enabled"`
	OCSRealm    string   `yaml:"ocs_realm" json:"ocs_realm"`
	OCSHost     string   `yaml:"ocs_host" json:"ocs_host"`
	Scope       string   `yaml:"scope" json:"scope"`             // all | offnet
	FailPolicy  string   `yaml:"fail_policy" json:"fail_policy"` // continue | reject
	Interim     Duration `yaml:"interim" json:"interim"`
	ServiceID   uint32   `yaml:"service_id" json:"service_id"`
	RatingGroup uint32   `yaml:"rating_group" json:"rating_group"`
	// Offline sends accounting records (Rf, TS 32.299) to a CDF for every
	// answered call, charged online or not.
	Offline OfflineCharging `yaml:"offline" json:"offline"`
	// Messages debits each MESSAGE a subscriber sends (Ro event charging);
	// SMS over IP is often charged by the SMSC instead.
	Messages bool `yaml:"messages,omitempty" json:"messages"`
}

// OfflineCharging is Rf to a Charging Data Function.
type OfflineCharging struct {
	Enabled  bool     `yaml:"enabled" json:"enabled"`
	CDFRealm string   `yaml:"cdf_realm,omitempty" json:"cdf_realm"`
	CDFHost  string   `yaml:"cdf_host,omitempty" json:"cdf_host"`
	Interim  Duration `yaml:"interim,omitempty" json:"interim"`
	// Legs: orig (the caller's records, default) and/or term.
	Legs []string `yaml:"legs,omitempty" json:"legs"`
}

// HostEntry maps a host name to addresses ahead of DNS.
type HostEntry struct {
	Host      string   `yaml:"host" json:"host"`
	Addresses []string `yaml:"addresses" json:"addresses"`
}

// Routing holds trunks, rules and number handling.
type Routing struct {
	// IMSDirectory checks the operator's mobile routing directory
	// using the read-only accounts.sync database connection settings.
	IMSDirectory bool `yaml:"ims_directory,omitempty" json:"ims_directory"`
	// DirectoryReserved keeps an absent matching number local. DirectoryExempt skips the directory.
	DirectoryReserved string    `yaml:"directory_reserved,omitempty" json:"directory_reserved"`
	DirectoryExempt   string    `yaml:"directory_exempt,omitempty" json:"directory_exempt"`
	Trunks            []Trunk   `yaml:"trunks" json:"trunks"`
	Rules             []Rule    `yaml:"rules" json:"rules"`
	Voicemail         Voicemail `yaml:"voicemail" json:"voicemail"`
	// OnNet lists number prefixes (E.164 without '+') served by this network:
	// calls to them go to the terminating I-CSCF instead of the rules.
	OnNet []string `yaml:"on_net" json:"on_net"`
	// FallbackToRules sends calls the home network does not know (404/604
	// from the I-CSCF) through the routing rules.
	FallbackToRules bool `yaml:"fallback_to_rules" json:"fallback_to_rules"`
	// Hook asks a program over HTTP before the rules (docs/ROUTING.md).
	Hook RouteHook `yaml:"hook,omitempty" json:"hook"`
	// ENUM looks numbers that are not this network's up in DNS before the
	// rules (RFC 6116, TS 24.229 §5.4.3.2).
	ENUM ENUM `yaml:"enum,omitempty" json:"enum"`
	// TLSVerifyPeers checks the certificate of a TLS server that is neither
	// a trunk nor one of the network's own nodes, reached by name (another
	// network, an application server), against that name (RFC 5922). On
	// unless set to false.
	TLSVerifyPeers *bool `yaml:"tls_verify_peers,omitempty" json:"tls_verify_peers"`
}

// ENUM configures number lookups in DNS. A number with a SIP address
// there is called at that address (its network's own servers, found
// through DNS); one with number portability data (the pstn enumservice)
// goes through the rules with its routing number; any other number goes
// through the rules as before.
type ENUM struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	// Suffixes are the trees to look in, in order (default e164.arpa; a
	// private tree shared with peering partners otherwise).
	Suffixes []string `yaml:"suffixes,omitempty" json:"suffixes"`
	// Servers are DNS servers as host or host:port (default: the system's).
	Servers []string `yaml:"servers,omitempty" json:"servers"`
	Timeout Duration `yaml:"timeout,omitempty" json:"timeout"` // default 2s
}

// RouteHook is the routing webhook.
type RouteHook struct {
	URL     string   `yaml:"url,omitempty" json:"url"`
	Timeout Duration `yaml:"timeout,omitempty" json:"timeout"`
	// OnError: "rules" (default) falls back to the rules when the program
	// fails or is slow; "reject" refuses the call (503).
	OnError string `yaml:"on_error,omitempty" json:"on_error"`
	// Secret signs each request (X-Hyperion-Signature: HMAC-SHA256 of
	// "<timestamp>.<body>").
	Secret string `yaml:"secret,omitempty" json:"secret"`
}

// Trunk is a SIP interconnect (PSTN carrier, PBX, voicemail platform).
type Trunk struct {
	ID          string   `yaml:"id" json:"id"`
	Name        string   `yaml:"name" json:"name"`
	Enabled     bool     `yaml:"enabled" json:"enabled"`
	Address     string   `yaml:"address" json:"address"` // host[:port] or sip URI
	Transport   string   `yaml:"transport" json:"transport"`
	Listener    string   `yaml:"listener" json:"listener"` // S-CSCF listener to use
	Username    string   `yaml:"username" json:"username"`
	Password    string   `yaml:"password" json:"password"`
	AuthUser    string   `yaml:"auth_user" json:"auth_user"`
	Realm       string   `yaml:"realm" json:"realm"`
	Register    bool     `yaml:"register" json:"register"`
	RegExpires  int      `yaml:"register_expires" json:"register_expires"`
	FromDomain  string   `yaml:"from_domain" json:"from_domain"`
	CLIFormat   string   `yaml:"cli_format" json:"cli_format"`   // e164 | plus | national | asis
	DialFormat  string   `yaml:"dial_format" json:"dial_format"` // e164 | plus | national | asis
	Codecs      []string `yaml:"codecs" json:"codecs"`           // allowed audio codecs, in order (empty: any)
	AnchorMedia bool     `yaml:"anchor_media" json:"anchor_media"`
	// RequireMediaRelay makes anchoring mandatory for ordinary outbound
	// calls on a route containing this enabled trunk, including retries.
	RequireMediaRelay bool `yaml:"require_media_relay,omitempty" json:"require_media_relay,omitempty"`
	// Transcode: the carrier gets only Codecs, and the built-in relay
	// translates when the caller has none of them (AMR-WB phones to a G.711
	// carrier) instead of the call failing with 488.
	Transcode bool `yaml:"transcode,omitempty" json:"transcode"`
	// NumberPortability says how a ported number's routing number goes
	// to this carrier (RFC 4694): "parameters" writes it into the
	// Request-URI with npdi (sip:+4420…;npdi;rn=+4479…@carrier;user=phone),
	// "replace" dials the routing number instead of the number, and
	// empty (the default) sends the number alone.
	NumberPortability string `yaml:"number_portability,omitempty" json:"number_portability"`
	// EarlyMedia lets callers hear what the carrier sends before the
	// answer: its ringing, an announcement. Carriers ring with a 183 and
	// their own audio instead of a 180, and a VoLTE handset plays network
	// audio before the answer only when told it may (P-Early-Media, RFC
	// 5009): without this its user hears nothing while the call rings. On
	// unless set to false.
	EarlyMedia *bool `yaml:"early_media,omitempty" json:"early_media"`
	// EarlyRingback plays ringback to callers while the carrier's early
	// media is silent (a 183 with SDP and no audio); needs anchor_media.
	EarlyRingback bool     `yaml:"early_ringback,omitempty" json:"early_ringback"`
	MaxCalls      int      `yaml:"max_calls" json:"max_calls"`
	InboundIPs    []string `yaml:"inbound_ips" json:"inbound_ips"` // sources accepted as this trunk (IP, CIDR, or ip:port for a peer on a shared host)
	// DIDs map inbound numbers to subscribers' public identities when the
	// carrier delivers numbers outside the subscriber's own E.164.
	DIDs    []DIDMap `yaml:"dids" json:"dids"`
	PAI     bool     `yaml:"send_pai" json:"send_pai"`
	Privacy bool     `yaml:"honour_privacy" json:"honour_privacy"`
	// PrivacyMode is how a caller's wish to withhold their number (asked
	// by the handset, by their subscription or with the prefix dialled
	// before the number: 141) reaches this carrier:
	//   header     the number stays where the carrier takes it from, and
	//              Privacy: id tells the carrier to withhold it from the
	//              called party (what UK carriers take; the default);
	//   anonymous  From becomes Anonymous <sip:anonymous@anonymous.invalid>
	//              as well, and the number goes in P-Asserted-Identity
	//              only (with send_pai);
	//   off        nothing is passed on and the called party is shown the
	//              number: for a carrier that refuses the header.
	// honour_privacy: true, in configurations written before this, is
	// anonymous.
	PrivacyMode string `yaml:"privacy,omitempty" json:"privacy"`
	// TopologyHiding shows the carrier this node only (THIG, TS 24.229
	// §5.10.4): no internal Via, Record-Route or Contact reaches it.
	TopologyHiding bool       `yaml:"topology_hiding,omitempty" json:"topology_hiding"`
	OptionsPing    Duration   `yaml:"options_ping" json:"options_ping"`
	Headers        []HeaderOp `yaml:"headers" json:"headers"`
	// TLSVerify checks the carrier's certificate when the trunk is reached
	// over TLS. On unless set to false, which accepts any certificate: anyone
	// on the path can then read and change the calls' signalling and media
	// keys. For a lab, or a carrier whose certificate cannot be checked.
	TLSVerify *bool `yaml:"tls_verify,omitempty" json:"tls_verify"`
	// TLSServerName is the name the carrier's certificate must carry
	// (default: the host in address; for an address that is an IP, the IP).
	TLSServerName string `yaml:"tls_server_name,omitempty" json:"tls_server_name"`
	// TLSCA is a PEM file of the certificate authorities trusted for this
	// trunk (default: the system's).
	TLSCA string `yaml:"tls_ca,omitempty" json:"tls_ca"`
}

// DIDMap maps a DID to an IMPU.
type DIDMap struct {
	DID  string `yaml:"did" json:"did"`
	IMPU string `yaml:"impu" json:"impu"`
}

// HeaderOp manipulates a header on matching traffic.
type HeaderOp struct {
	Op    string `yaml:"op" json:"op"` // add | set | remove
	Name  string `yaml:"name" json:"name"`
	Value string `yaml:"value,omitempty" json:"value,omitempty"`
}

// Rule is one routing rule, evaluated in priority order for originating
// calls that are not on-net, and for traffic arriving from trunks.
type Rule struct {
	ID       string     `yaml:"id" json:"id"`
	Name     string     `yaml:"name" json:"name"`
	Enabled  bool       `yaml:"enabled" json:"enabled"`
	Priority int        `yaml:"priority" json:"priority"`
	Match    Match      `yaml:"match" json:"match"`
	Action   string     `yaml:"action" json:"action"` // route | reject | voicemail
	Trunks   []string   `yaml:"trunks" json:"trunks"` // failover order
	Code     int        `yaml:"code,omitempty" json:"code,omitempty"`
	Reason   string     `yaml:"reason,omitempty" json:"reason,omitempty"`
	Rewrite  *Rewrite   `yaml:"rewrite,omitempty" json:"rewrite,omitempty"`
	Headers  []HeaderOp `yaml:"headers,omitempty" json:"headers,omitempty"`
	Charge   *bool      `yaml:"charge,omitempty" json:"charge,omitempty"`
	// Record records the calls the rule routes (media.recording).
	Record bool `yaml:"record,omitempty" json:"record,omitempty"`
}

// Match selects requests for a rule. Empty fields match anything.
type Match struct {
	Direction string   `yaml:"direction" json:"direction"` // originating | inbound
	Methods   []string `yaml:"methods" json:"methods"`
	Number    string   `yaml:"number" json:"number"` // regex on the normalised dialled number (E.164 without +)
	// RoutingNumber is a regex on the number's routing number (E.164
	// without '+'), known when the number has been ported (RFC 4694: from
	// the request, or from ENUM). A rule with it matches ported numbers
	// only.
	RoutingNumber string   `yaml:"routing_number,omitempty" json:"routing_number,omitempty"`
	Prefixes      []string `yaml:"prefixes" json:"prefixes"` // prefix match on the same
	From          string   `yaml:"from" json:"from"`         // regex on caller identity
	Source        []string `yaml:"source" json:"source"`     // CIDR of the sender
	Trunk         string   `yaml:"trunk" json:"trunk"`       // inbound trunk id
	Emergency     *bool    `yaml:"emergency,omitempty" json:"emergency,omitempty"`
	Days          []string `yaml:"days" json:"days"`   // mon..sun
	Hours         string   `yaml:"hours" json:"hours"` // "08:00-18:00"
}

// Rewrite changes the dialled number.
type Rewrite struct {
	Pattern     string `yaml:"pattern" json:"pattern"`
	Replacement string `yaml:"replacement" json:"replacement"`
}

// Voicemail configures diversion to a voicemail platform.
type Voicemail struct {
	Enabled  bool     `yaml:"enabled" json:"enabled"`
	URI      string   `yaml:"uri" json:"uri"` // sip:vm@platform
	On       []string `yaml:"on" json:"on"`   // busy, no-answer, unavailable
	NoAnswer Duration `yaml:"no_answer" json:"no_answer"`
	Trunk    string   `yaml:"trunk" json:"trunk"` // reach the platform through a trunk
}

// Media configures media anchoring.
type Media struct {
	Builtin   BuiltinMedia `yaml:"builtin" json:"builtin"`
	RTPEngine RTPEngine    `yaml:"rtpengine" json:"rtpengine"`
	Recording Recording    `yaml:"recording" json:"recording"`
	Policy    MediaPolicy  `yaml:"policy,omitempty" json:"policy"` // media_policy.go
}

// Recording records calls the built-in relay anchors: every call (All),
// calls matching routing rules with record set, and SIP accounts with
// record set; a live call can also be recorded from the console. Each
// recording is a stereo WAV (caller left, callee right). Recording calls
// needs a lawful basis and, usually, telling the parties.
type Recording struct {
	// Enabled: switching it off ends the recordings that are running.
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Dir     string `yaml:"dir,omitempty" json:"dir"` // default <data.dir>/recordings
	// All: every call. Switching it off ends the recordings that have no other
	// reason. A node that takes a call over goes by its own All.
	All bool `yaml:"all,omitempty" json:"all"`
	// Rate is the WAV's sample rate: 8000, 16000 (default, keeps wideband
	// calls wideband) or 48000.
	Rate int `yaml:"rate,omitempty" json:"rate"`
	// RetentionDays removes recordings after this many days, also while
	// recording is off (0 keeps them).
	RetentionDays int `yaml:"retention_days,omitempty" json:"retention_days"`
}

// RecordingDir is where recordings go ("" when recording is off).
func (c *Config) RecordingDir() string {
	if !c.Media.Recording.Enabled {
		return ""
	}
	return c.RecordingStore()
}

// RecordingStore is where recordings are, also those from before recording was
// switched off.
func (c *Config) RecordingStore() string {
	if c.Media.Recording.Dir != "" {
		return c.Media.Recording.Dir
	}
	return c.Data.Dir + "/recordings"
}

// BuiltinMedia is the in-process RTP relay (the rtpengine replacement).
type BuiltinMedia struct {
	Address   string `yaml:"address" json:"address"`     // default interface: bind address
	Advertise string `yaml:"advertise" json:"advertise"` // address written into SDP (relay behind NAT)
	// Interfaces are extra named addresses: "access" faces handsets (P-CSCF
	// side), "core" the other network elements, "external" SIP trunks.
	// A name that is not defined uses the default address.
	Interfaces []MediaInterface `yaml:"interfaces,omitempty" json:"interfaces"`
	PortMin    int              `yaml:"port_min" json:"port_min"`
	PortMax    int              `yaml:"port_max" json:"port_max"`
	// DSCP marks the media the relay sends (46 is expedited forwarding,
	// the usual mark for voice), so routers and a traffic shaper on this
	// host can give it priority. 0 leaves packets unmarked.
	DSCP int `yaml:"dscp,omitempty" json:"dscp"`
	// Timeout is how long media may stop (no RTP or RTCP either way) before
	// TimeoutAction; HoldTimeout applies to calls on hold.
	Timeout     Duration `yaml:"timeout" json:"timeout"`
	HoldTimeout Duration `yaml:"hold_timeout" json:"hold_timeout"`
	// TimeoutAction: end (BYE to both parties, like rtpengine with
	// Kamailio's dialog module) or release (free the relay ports only).
	TimeoutAction string `yaml:"timeout_action" json:"timeout_action"`
	// CodecDirs are searched for the codec libraries (AMR, AMR-WB, G.729,
	// Opus) before the system's library paths.
	CodecDirs []string `yaml:"codec_dirs,omitempty" json:"codec_dirs"`
	// AMRWBRate is the bit rate Hyperion's own AMR-WB encoder uses (what
	// it speaks to handsets: announcements, voicemail, and calls it
	// translates from another codec) when the handset allows every mode:
	// 6600, 8850, 12650, 14250, 15850, 18250, 19850, 23050 or 23850.
	// Default 12650, the VoLTE default. Higher rates sound clearer and
	// need the bearer to carry them: the encoder never exceeds what the
	// handset says it can receive (b=AS; 41 allows 23850), and 23050
	// leaves a 41 kbit/s bearer a little room for RTCP.
	AMRWBRate int `yaml:"amr_wb_rate,omitempty" json:"amr_wb_rate"`
	// CodecPlugins are codec plug-ins (shared libraries implementing
	// internal/media/codec/hyperion_codec.h, absolute paths): a licensed
	// EVS implementation, used for EVS in all its modes. Read at start.
	CodecPlugins []string `yaml:"codec_plugins,omitempty" json:"codec_plugins"`
	// HoldAudio is played to a party put on hold by a phone or handset
	// this node serves: a WAV file or a tone ("tone:425"); empty for none.
	// HoldRepeat is how many times (default 1, like a hold intro);
	// HoldLoop plays it until the call is taken off hold.
	HoldAudio  string `yaml:"hold_audio,omitempty" json:"hold_audio"`
	HoldRepeat int    `yaml:"hold_repeat,omitempty" json:"hold_repeat"`
	HoldLoop   bool   `yaml:"hold_loop,omitempty" json:"hold_loop"`
	// Ringback is what callers hear while a carrier's early media is
	// silent: a tone name (ringback, ringback-us) or a WAV file, looped.
	Ringback string `yaml:"ringback,omitempty" json:"ringback"`
	// SRTPSuites are offered to phones that use SRTP, in order of
	// preference (default: the RFC 4568 suites, then AES-GCM and AES-256).
	SRTPSuites []string `yaml:"srtp_suites,omitempty" json:"srtp_suites"`
	// KernelInterfaces turns on in-kernel forwarding (eBPF, Linux 6.6+,
	// running as root) on these interfaces (Ethernet, or tun devices and IP
	// tunnels such as a packet core's ogstun): plain RTP streams reached
	// through them are forwarded by the kernel once both parties are
	// known, in IPv4 or IPv6 and between the two. Empty keeps every packet
	// in Hyperion.
	KernelInterfaces []string `yaml:"kernel_interfaces,omitempty" json:"kernel_interfaces"`
	// CodecFallback keeps a call from failing for want of a codec. A desk
	// phone offers G.722 and G.711, a VoLTE handset takes AMR-WB and AMR,
	// and each can only refuse the other's call (488). When an offer is
	// about to reach a phone with none of the codecs its kind takes, the
	// relay adds them and translates if the phone picks one; an offer
	// that has such a codec passes as it came. This is narrower than
	// transcode on the P-CSCF or the accounts, which adds every codec to
	// every offer. Needs the function's media on the built-in relay. On
	// unless set to false.
	CodecFallback *bool `yaml:"codec_fallback,omitempty" json:"codec_fallback"`
}

// SRTPSuiteNames are the SRTP crypto suites the built-in relay speaks
// (media.SRTPSuites).
var SRTPSuiteNames = []string{"AEAD_AES_256_GCM", "AEAD_AES_128_GCM", "AES_256_CM_HMAC_SHA1_80", "AES_256_CM_HMAC_SHA1_32",
	"AES_192_CM_HMAC_SHA1_80", "AES_192_CM_HMAC_SHA1_32", "AES_CM_128_HMAC_SHA1_80", "AES_CM_128_HMAC_SHA1_32"}

// MediaInterface is one named relay address.
type MediaInterface struct {
	Name      string `yaml:"name" json:"name"`
	Address   string `yaml:"address" json:"address"`
	Advertise string `yaml:"advertise,omitempty" json:"advertise"`
	// PortMin and PortMax give the interface its own port range, for a
	// firewall that opens other ports on this address (zero: the
	// relay's port_min..port_max).
	PortMin int `yaml:"port_min,omitempty" json:"port_min,omitempty"`
	PortMax int `yaml:"port_max,omitempty" json:"port_max,omitempty"`
}

// RTPEngine is an external rtpengine controlled over the ng protocol.
type RTPEngine struct {
	Address string   `yaml:"address" json:"address"` // 127.0.0.1:2223
	Timeout Duration `yaml:"timeout" json:"timeout"`
	Flags   []string `yaml:"flags" json:"flags"`
}

// Timers are the SIP timers.
type Timers struct {
	T1 Duration `yaml:"t1" json:"t1"`
	T2 Duration `yaml:"t2" json:"t2"`
	T4 Duration `yaml:"t4" json:"t4"`
	// NoResponse is how long any request waits for a first response
	// (Kamailio fr_timer). 32s leaves room for paging an idle handset.
	NoResponse Duration `yaml:"no_response" json:"no_response"`
	// Ringing is how long an INVITE may ring after a provisional response
	// (Timer C, Kamailio fr_inv_timer).
	Ringing Duration `yaml:"ringing" json:"ringing"`
	// Linger keeps finished transactions to absorb retransmissions
	// (Kamailio wt_timer). The default is RFC 3261's 64*T1 (32s); a
	// shorter time saves memory at very high rates but lets a request
	// retransmitted after it ran (its response lost) run again.
	Linger Duration `yaml:"linger" json:"linger"`
}

// HTTP configures the console and API.
type HTTP struct {
	Listen string `yaml:"listen" json:"listen"`
	// TLSCert and TLSKey serve the console and API over HTTPS (PEM files).
	TLSCert string `yaml:"tls_cert,omitempty" json:"tls_cert"`
	TLSKey  string `yaml:"tls_key,omitempty" json:"tls_key"`
	// MetricsListen are further addresses that serve only /metrics (the
	// Prometheus text format), /healthz and /readyz, with no sign-in: for
	// a monitoring host that reaches this node on its own network, while
	// the console stays on loopback. Keep them behind the firewall.
	MetricsListen []string `yaml:"metrics_listen,omitempty" json:"metrics_listen"`
}

// SIPGuard limits what one source address may send (flood protection, as
// Kamailio's pike with htable bans) and refuses scanning tools. This
// node's own addresses, trunks' inbound addresses and Trusted networks
// (other nodes of the network, which carry many users' traffic from one
// address) are never limited.
//
// Trusted networks are also part of the IMS core (proxy.Engine.FromCore):
// the functions believe the routing markers and identity headers (such as
// P-Asserted-Identity and P-Served-User) that they send. List only the
// network's own edge and core nodes there, never a carrier, a PBX or a
// customer network: those are trunks or accounts.
type SIPGuard struct {
	// (see Overload for what servers tell each other about load)
	Enabled     *bool    `yaml:"enabled,omitempty" json:"enabled"`
	Rate        float64  `yaml:"rate" json:"rate"`   // requests per second per address
	Burst       int      `yaml:"burst" json:"burst"` // requests at once
	Ban         Duration `yaml:"ban" json:"ban"`     // how long a flooding address is ignored
	Trusted     []string `yaml:"trusted,omitempty" json:"trusted"`
	BlockAgents []string `yaml:"block_user_agents,omitempty" json:"block_user_agents"`
	// Strikes is how many offences by one address within StrikeWindow ban
	// it, at any pace: a request it was challenged for and never answered
	// counts one (a phone that answers is forgiven them), a wrong password
	// two. 10 within ten minutes unless set: a scanner's tenth request, a
	// fourth wrong password. A negative number turns the count off.
	Strikes      int      `yaml:"strikes,omitempty" json:"strikes"`
	StrikeWindow Duration `yaml:"strike_window,omitempty" json:"strike_window"`
	// MaxBan is the longest ban: an address that earns another ban is
	// away for twice as long as the last time, up to this (a day unless
	// set), and is remembered that long after its ban ends.
	MaxBan Duration `yaml:"max_ban,omitempty" json:"max_ban"`
	// IPv6Prefix is how many leading bits of an IPv6 source address the
	// guard counts as one sender (64 when 0): a handset on the IMS APN,
	// like any host on a LAN, has a /64 and can send from any address in
	// it. 128 limits every address apart, for a network that puts many
	// SIP accounts in one /64 (an office LAN), at the cost of letting a
	// host with a /64 step around its limit and its ban. It is left 0
	// rather than filled in, so that a configuration file written by this
	// version still loads in an earlier one.
	IPv6Prefix int `yaml:"ipv6_prefix,omitempty" json:"ipv6_prefix"`
}

// DefaultScanners are User-Agents of SIP scanning tools.
var DefaultScanners = []string{"friendly-scanner", "sipvicious", "sip-scan", "sipcli", "vaxsipuseragent", "pplsip", "iwar", "sundayddr", "smap"}

// Trace configures the live SIP trace and HEP export.
type Trace struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Buffer  int    `yaml:"buffer" json:"buffer"`
	HEP     string `yaml:"hep" json:"hep"` // host:port of a Homer collector (HEPv3)
	HEPID   uint32 `yaml:"hep_id" json:"hep_id"`
	// SMSBodies keeps the bodies of SMS over IP messages in traces and HEP
	// copies. Off by default: the text and numbers of people's messages
	// are withheld (the SIP headers stay).
	SMSBodies bool `yaml:"sms_bodies" json:"sms_bodies"`
}

// Log configures logging.
type Log struct {
	Level  string `yaml:"level" json:"level"`
	Format string `yaml:"format" json:"format"`
}

// Performance tunes the runtime.
type Performance struct {
	// GOGC is how far the heap may grow between collections, in percent of
	// what is live (default 1000). -1 collects only when the heap reaches
	// memory_limit_mb: the lowest latency, on a server with memory to spare
	// (Kamailio likewise sets aside its shared memory up front).
	GOGC int `yaml:"gogc" json:"gogc"`
	// MemLimitMB is the soft memory limit the collector keeps to (default
	// 2048).
	MemLimitMB int `yaml:"memory_limit_mb" json:"memory_limit_mb"`
	UDPWorkers int `yaml:"udp_workers" json:"udp_workers"`
	// StreamIdle is how long a TCP, TLS or WebSocket connection may carry
	// nothing before it is closed (default 1h: a phone's connection is its
	// registration's flow, kept up by its keepalives).
	StreamIdle Duration `yaml:"stream_idle,omitempty" json:"stream_idle"`
	// MaxStreams and MaxStreamsPerSource bound the stream connections that
	// others open to this node, in all and from one address (an IPv6 /64
	// counting as one); defaults 65536 and 256. The network's own nodes
	// (sip_guard.trusted, the cluster) are not limited.
	MaxStreams          int `yaml:"max_streams,omitempty" json:"max_streams"`
	MaxStreamsPerSource int `yaml:"max_streams_per_source,omitempty" json:"max_streams_per_source"`
	// StreamFirstMessage is how long a connection another node or a phone
	// opens may go without a complete SIP message before it is closed
	// (default 30s). Keepalives (an RFC 5626 double CRLF) start it again.
	StreamFirstMessage Duration `yaml:"stream_first_message,omitempty" json:"stream_first_message"`
}

// DataDir is where state lives.
type DataDir struct {
	Dir              string   `yaml:"dir" json:"dir"`
	SnapshotEvery    Duration `yaml:"snapshot_every" json:"snapshot_every"`
	CDRRetentionDays int      `yaml:"cdr_retention_days" json:"cdr_retention_days"`
}

// Security configures console access.
type Security struct {
	AdminUser     string `yaml:"admin_user" json:"admin_user"`
	AdminPassword string `yaml:"admin_password" json:"-"`
	// PasswordHash replaces AdminPassword once the console has stored it.
	PasswordHash string `yaml:"admin_password_hash,omitempty" json:"-"`
	// APIKeys let programs (provisioning, billing) use the API with
	// "Authorization: Bearer <key>". Only a hash of each key is kept.
	APIKeys []APIKey `yaml:"api_keys,omitempty" json:"-"`
}

// APIKey is one program's access to the API.
type APIKey struct {
	Name string `yaml:"name" json:"name"`
	Hash string `yaml:"hash" json:"-"` // SHA-256 of the key, hex
	// Scopes: read (status, registrations, calls, CDRs, events; no
	// configuration, credentials or content), accounts (SIP accounts),
	// services (subscribers' services, voicemail and faxes), content
	// (recordings, voicemail and faxes), trace (SIP traces), admin
	// (everything).
	Scopes  []string  `yaml:"scopes" json:"scopes"`
	Created time.Time `yaml:"created" json:"created"`
}

// APIScopes are the scopes an API key may have.
var APIScopes = []string{"read", "accounts", "services", "content", "trace", "admin"}

// ---------------------------------------------------------------- defaults

// Default returns a configuration for a single all-in-one node on loopback.
func Default() *Config {
	c := &Config{}
	c.Node = NodeInfo{Name: "hyperion-ims", Site: "lab"}
	c.IMS = IMS{Domain: "ims.mnc070.mcc999.3gppnetwork.org", MCC: "999", MNC: "70", CountryCode: "44", NationalPrefix: "0", InternationalPrefix: "00"}
	c.Listeners = []Listener{
		{Name: "pcscf-udp", Proto: "udp", Address: "127.0.0.1:5060"},
		{Name: "pcscf-tcp", Proto: "tcp", Address: "127.0.0.1:5060"},
		{Name: "icscf-udp", Proto: "udp", Address: "127.0.0.1:4060"},
		{Name: "scscf-udp", Proto: "udp", Address: "127.0.0.1:6060"},
	}
	c.ApplyDefaults()
	c.PCSCF.Enabled, c.ICSCF.Enabled, c.SCSCF.Enabled = true, true, true
	c.PCSCF.Listeners = []string{"pcscf-udp", "pcscf-tcp"}
	c.ICSCF.Listeners = []string{"icscf-udp"}
	c.SCSCF.Listeners = []string{"scscf-udp"}
	return c
}

// ApplyDefaults fills unset values.
func (c *Config) ApplyDefaults() {
	dom := c.IMS.Domain
	if c.Node.Name == "" {
		c.Node.Name = "hyperion-ims"
	}
	if c.IMS.CountryCode == "" {
		c.IMS.CountryCode = "44"
	}
	if c.IMS.NationalPrefix == "" {
		c.IMS.NationalPrefix = "0"
	}
	if c.IMS.InternationalPrefix == "" {
		c.IMS.InternationalPrefix = "00"
	}
	setID := func(id *DiameterIdentity, role string) {
		if id.OriginHost == "" && dom != "" {
			id.OriginHost = role + "." + dom
		}
		if id.OriginRealm == "" {
			id.OriginRealm = dom
		}
	}
	setID(&c.PCSCF.Diameter, "pcscf")
	setID(&c.ICSCF.Diameter, "icscf")
	setID(&c.SCSCF.Diameter, "scscf")
	if c.Diameter.WatchdogInterval.Duration == 0 {
		c.Diameter.WatchdogInterval = D(30 * time.Second)
	}
	if c.Diameter.RequestTimeout.Duration == 0 {
		c.Diameter.RequestTimeout = D(4 * time.Second)
	}
	if c.ICSCF.HSSRealm == "" {
		c.ICSCF.HSSRealm = dom
	}
	if c.SCSCF.HSSRealm == "" {
		c.SCSCF.HSSRealm = dom
	}
	if c.SCSCF.Name == "" && dom != "" {
		c.SCSCF.Name = "sip:scscf." + dom + ":6060"
	}
	if c.PCSCF.Rx.PCRFRealm == "" {
		c.PCSCF.Rx.PCRFRealm = dom
	}
	if c.PCSCF.VisitedNetworkID == "" {
		c.PCSCF.VisitedNetworkID = dom
	}

	if c.SCSCF.Registration == (RegTimes{}) {
		c.SCSCF.Registration = RegTimes{Min: 60, Max: 600000, Default: 3600}
	}
	if c.SCSCF.MaxContacts == 0 {
		c.SCSCF.MaxContacts = 5
	}
	if c.SCSCF.Auth.DefaultScheme == "" {
		c.SCSCF.Auth.DefaultScheme = "Digest-AKAv1-MD5"
	}
	if c.SCSCF.Auth.NonceTTL.Duration == 0 {
		c.SCSCF.Auth.NonceTTL = D(60 * time.Second)
	}
	if c.SCSCF.Auth.Vectors == 0 {
		c.SCSCF.Auth.Vectors = 1
	}
	if c.SCSCF.ISC.Timeout.Duration == 0 {
		c.SCSCF.ISC.Timeout = D(4 * time.Second)
	}
	if len(c.SCSCF.AssertedServices) == 0 {
		c.SCSCF.AssertedServices = []string{"urn:urn-7:3gpp-service.ims.icsi.mmtel"}
	}
	if c.SCSCF.Charging.Scope == "" {
		c.SCSCF.Charging.Scope = "offnet"
	}
	if c.SCSCF.Charging.FailPolicy == "" {
		c.SCSCF.Charging.FailPolicy = "continue"
	}
	if c.SCSCF.Charging.Interim.Duration == 0 {
		c.SCSCF.Charging.Interim = D(60 * time.Second)
	}
	if c.SCSCF.Charging.OCSRealm == "" {
		c.SCSCF.Charging.OCSRealm = dom
	}
	if c.PCSCF.IPsec.PortC == 0 {
		c.PCSCF.IPsec.PortC = 5100
	}
	if c.PCSCF.IPsec.PortS == 0 {
		c.PCSCF.IPsec.PortS = 5101
	}
	if len(c.PCSCF.IPsec.Integrity) == 0 {
		c.PCSCF.IPsec.Integrity = []string{"hmac-sha-1-96", "hmac-md5-96"}
	}
	if len(c.PCSCF.IPsec.Encryption) == 0 {
		c.PCSCF.IPsec.Encryption = []string{"null", "aes-cbc", "des-ede3-cbc"}
	}
	if c.PCSCF.IPsec.SPIMin == 0 {
		c.PCSCF.IPsec.SPIMin = 4096
	}
	if c.PCSCF.IPsec.SPIMax == 0 {
		c.PCSCF.IPsec.SPIMax = 0x7fffffff
	}
	if c.PCSCF.Media == "" {
		c.PCSCF.Media = "none"
	}
	if c.PCSCF.Unprotected == "" {
		c.PCSCF.Unprotected = "reject"
	}
	if len(c.PCSCF.Headers.StripFromUE) == 0 {
		c.PCSCF.Headers.StripFromUE = []string{"P-Asserted-Identity", "P-Charging-Vector", "P-Charging-Function-Addresses", "P-Served-User"}
	}
	defaultOn(&c.SIPGuard.Enabled)
	defaultOn(&c.Media.Builtin.CodecFallback)
	defaultOn(&c.SCSCF.PCSCFRestoration)
	defaultOn(&c.PCSCF.Rx.ChargingID)
	if c.SIPGuard.Rate == 0 {
		c.SIPGuard.Rate = 50
	}
	if c.SIPGuard.Burst == 0 {
		c.SIPGuard.Burst = 200
	}
	if c.SIPGuard.Ban.Duration == 0 {
		c.SIPGuard.Ban = D(10 * time.Minute)
	}
	if c.SIPGuard.BlockAgents == nil {
		c.SIPGuard.BlockAgents = append([]string(nil), DefaultScanners...)
	}
	if c.SIPGuard.Strikes == 0 {
		c.SIPGuard.Strikes = 10
	}
	if c.SIPGuard.StrikeWindow.Duration == 0 {
		c.SIPGuard.StrikeWindow = D(10 * time.Minute)
	}
	if c.SIPGuard.MaxBan.Duration == 0 {
		c.SIPGuard.MaxBan = D(24 * time.Hour)
	}
	if len(c.Emergency.Numbers) == 0 {
		c.Emergency.Numbers = []string{"999", "112", "911"}
	}
	if c.Emergency.CallbackWindow.Duration == 0 {
		c.Emergency.CallbackWindow = D(30 * time.Minute)
	}
	if len(c.PCSCF.Emergency.Numbers) == 0 {
		c.PCSCF.Emergency.Numbers = []string{"112", "999", "911"}
	}
	if c.SCSCF.Media == "" {
		c.SCSCF.Media = "none"
	}

	if len(c.Routing.Voicemail.On) == 0 {
		c.Routing.Voicemail.On = []string{"busy", "no-answer", "unavailable"}
	}
	if c.Routing.Voicemail.NoAnswer.Duration == 0 {
		c.Routing.Voicemail.NoAnswer = D(25 * time.Second)
	}
	if c.Media.Builtin.PortMin == 0 {
		c.Media.Builtin.PortMin = 30000
	}
	if c.Media.Builtin.PortMax == 0 {
		c.Media.Builtin.PortMax = 39999
	}
	if c.Media.Builtin.Timeout.Duration == 0 {
		c.Media.Builtin.Timeout = D(60 * time.Second)
	}
	if c.Media.Builtin.HoldTimeout.Duration == 0 {
		c.Media.Builtin.HoldTimeout = D(time.Hour)
	}
	if c.Media.Builtin.TimeoutAction == "" {
		c.Media.Builtin.TimeoutAction = "end"
	}
	if c.Media.RTPEngine.Timeout.Duration == 0 {
		c.Media.RTPEngine.Timeout = D(1 * time.Second)
	}
	if c.Timers.T1.Duration == 0 {
		c.Timers.T1 = D(500 * time.Millisecond)
	}
	if c.Timers.T2.Duration == 0 {
		c.Timers.T2 = D(4 * time.Second)
	}
	if c.Timers.T4.Duration == 0 {
		c.Timers.T4 = D(5 * time.Second)
	}
	if c.Timers.NoResponse.Duration == 0 {
		c.Timers.NoResponse = D(32 * time.Second)
	}
	if c.Timers.Ringing.Duration == 0 {
		c.Timers.Ringing = D(180 * time.Second)
	}
	if c.Timers.Linger.Duration == 0 {
		// RFC 3261 §17 (Timers D, J) and RFC 6026 (L, M): 64*T1. Shorter
		// lets a retransmitted request whose response was lost run twice
		// (a MESSAGE delivered twice, say).
		c.Timers.Linger = D(64 * c.Timers.T1.Duration)
	}
	if c.HTTP.Listen == "" {
		c.HTTP.Listen = "127.0.0.1:19080"
	}
	if c.Trace.Buffer == 0 {
		c.Trace.Buffer = 2000
	}
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
	if c.Log.Format == "" {
		c.Log.Format = "text"
	}
	if c.Performance.GOGC == 0 {
		c.Performance.GOGC = 1000 // the memory limit below keeps the heap bounded
	}
	if c.Performance.MemLimitMB == 0 {
		c.Performance.MemLimitMB = 2048 // soft limit: the GC works harder near it
	}
	if c.Data.Dir == "" {
		c.Data.Dir = "./data"
	}
	if c.Data.SnapshotEvery.Duration == 0 {
		c.Data.SnapshotEvery = D(30 * time.Second)
	}
	if c.Data.CDRRetentionDays == 0 {
		c.Data.CDRRetentionDays = 90
	}
	if c.Security.AdminUser == "" {
		c.Security.AdminUser = "admin"
	}
	for i := range c.Routing.Trunks {
		t := &c.Routing.Trunks[i]
		if t.Transport == "" {
			t.Transport = "udp"
		}
		if t.CLIFormat == "" {
			t.CLIFormat = "e164"
		}
		if t.DialFormat == "" {
			t.DialFormat = "e164"
		}
		if t.RegExpires == 0 {
			t.RegExpires = 3600
		}
		defaultOn(&t.EarlyMedia)
		if t.PrivacyMode == "" {
			t.PrivacyMode = "header"
			if t.Privacy {
				t.PrivacyMode = "anonymous"
			}
		}
	}
	for i := range c.Routing.Rules {
		if c.Routing.Rules[i].Action == "" {
			c.Routing.Rules[i].Action = "route"
		}
	}
	sort.SliceStable(c.Routing.Rules, func(i, j int) bool { return c.Routing.Rules[i].Priority < c.Routing.Rules[j].Priority })
	c.applyTASDefaults()
	c.applySMSDefaults()
	c.applyAccountsDefaults()
	c.applyClusterDefaults()
	c.applyTURNDefaults()
	if off := &c.SCSCF.Charging.Offline; off.Enabled {
		if off.CDFRealm == "" {
			off.CDFRealm = c.IMS.Domain
		}
		if off.Interim.Duration == 0 {
			off.Interim = D(5 * time.Minute)
		}
		if len(off.Legs) == 0 {
			off.Legs = []string{"orig"}
		}
	}
	if c.Routing.Hook.URL != "" && c.Routing.Hook.Timeout.Duration == 0 {
		c.Routing.Hook.Timeout = D(500 * time.Millisecond)
	}
}

// RederiveDomain moves values that were derived from the old IMS domain
// (realms, Diameter identities, the S-CSCF name) to the new one. Values an
// operator set explicitly are left alone.
func (c *Config) RederiveDomain(old string) {
	nw := c.IMS.Domain
	if old == "" || nw == "" || strings.EqualFold(old, nw) {
		return
	}
	swap := func(v *string, oldVal, newVal string) {
		if strings.EqualFold(*v, oldVal) {
			*v = newVal
		}
	}
	for _, f := range []struct {
		id   *DiameterIdentity
		role string
	}{{&c.PCSCF.Diameter, "pcscf"}, {&c.ICSCF.Diameter, "icscf"}, {&c.SCSCF.Diameter, "scscf"}} {
		swap(&f.id.OriginHost, f.role+"."+old, f.role+"."+nw)
		swap(&f.id.OriginRealm, old, nw)
	}
	for _, v := range []*string{&c.ICSCF.HSSRealm, &c.SCSCF.HSSRealm, &c.PCSCF.Rx.PCRFRealm, &c.SCSCF.Charging.OCSRealm, &c.PCSCF.VisitedNetworkID} {
		swap(v, old, nw)
	}
	swap(&c.SCSCF.Name, "sip:scscf."+old+":6060", "sip:scscf."+nw+":6060")
}

// ---------------------------------------------------------------- validation

// Problems lists every validation failure.
type Problems []string

func (p Problems) Error() string { return strings.Join(p, "; ") }

var idRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)

// Validate checks the configuration as a whole.
func (c *Config) Validate() error {
	if SMSPrivacyRequired() && c.Trace.SMSBodies {
		return errors.New("trace.sms_bodies conflicts with the process SMS privacy policy")
	}
	var p Problems
	add := func(format string, a ...any) { p = append(p, fmt.Sprintf(format, a...)) }
	for k, n := range map[string]int64{"handlers": c.Admission.Handlers, "server_transactions": c.Admission.Server, "client_transactions": c.Admission.Client} {
		if n < 0 || n > 100000000 {
			add("admission.%s must be between 0 and 100000000", k)
		}
	}
	for k, n := range map[string]int64{"per_source_handlers": c.Admission.PerSourceHandlers, "per_source_server_transactions": c.Admission.PerSourceServer} {
		if n < -1 || n > 100000000 {
			add("admission.%s must be -1 (no limit) or between 0 and 100000000", k)
		}
	}
	if n := c.SCSCF.MaxLateAcks; n < 0 || n > 1000000 {
		add("scscf.max_late_acks must be between 0 and 1000000")
	}
	if n := c.Admission.RetryAfterMaxSeconds; n < 0 || n > 300 {
		add("admission.retry_after_max_seconds must be between 0 and 300")
	}
	// The admission shares use it whether or not the guard is on.
	if p := c.SIPGuard.IPv6Prefix; p != 0 && (p < 48 || p > 128) {
		add("sip_guard.ipv6_prefix must be between 48 and 128")
	}
	if c.IMS.Domain == "" {
		add("ims.domain is required")
	}
	if d := c.Media.Builtin.DSCP; d < 0 || d > 63 {
		add("media.builtin.dscp must be between 0 and 63")
	}
	if r := c.Media.Builtin.AMRWBRate; r != 0 && !slices.Contains([]int{6600, 8850, 12650, 14250, 15850, 18250, 19850, 23050, 23850}, r) {
		add("media.builtin.amr_wb_rate must be one of AMR-WB's rates: 6600, 8850, 12650, 14250, 15850, 18250, 19850, 23050 or 23850")
	}
	for _, m := range c.HTTP.MetricsListen {
		if _, err := netip.ParseAddrPort(m); err != nil || m == c.HTTP.Listen {
			add("http.metrics_listen: %q must be address:port, and not the console's", m)
		}
	}
	for _, p := range c.IMS.AllowedSubscribers {
		if strings.TrimSpace(p) == "" || strings.ContainsAny(strings.TrimSpace(p), " \t,") {
			add("ims.allowed_subscribers: %q is not a valid pattern (one identity pattern per entry)", p)
		}
	}
	names := map[string]Listener{}
	for _, l := range c.Listeners {
		if !idRe.MatchString(l.Name) {
			add("listener name %q is invalid", l.Name)
		}
		if _, dup := names[l.Name]; dup {
			add("listener %q is defined twice", l.Name)
		}
		names[l.Name] = l
		switch strings.ToLower(l.Proto) {
		case "udp", "tcp", "ws", "sctp":
		case "tls", "wss":
			if l.TLSCert == "" || l.TLSKey == "" {
				add("listener %s: %s needs tls_cert and tls_key", l.Name, l.Proto)
			}
		default:
			add("listener %s: unknown protocol %q", l.Name, l.Proto)
		}
		ap, err := netip.ParseAddrPort(l.Address)
		if err != nil {
			add("listener %s: address %q must be ip:port", l.Name, l.Address)
		}
		if l.DialFromPort {
			if p := strings.ToLower(l.Proto); p != "tcp" && p != "tls" {
				add("listener %s: dial_from_port is for tcp and tls listeners", l.Name)
			} else if err == nil && ap.Addr().IsUnspecified() {
				add("listener %s: dial_from_port needs the listener's own address, not %s", l.Name, ap.Addr())
			}
		}
	}
	used := map[string]string{}
	checkRefs := func(role string, enabled bool, refs []string) {
		if !enabled {
			return
		}
		if len(refs) == 0 {
			add("%s is enabled but has no listeners", role)
		}
		for _, r := range refs {
			if _, ok := names[r]; !ok {
				add("%s uses unknown listener %q", role, r)
			}
			if other, ok := used[r]; ok && other != role {
				add("listener %q is used by both %s and %s", r, other, role)
			}
			used[r] = role
		}
	}
	checkRefs("P-CSCF", c.PCSCF.Enabled, c.PCSCF.Listeners)
	checkRefs("I-CSCF", c.ICSCF.Enabled, c.ICSCF.Listeners)
	checkRefs("S-CSCF", c.SCSCF.Enabled, c.SCSCF.Listeners)
	checkRefs("TAS", c.TAS.Enabled, c.TAS.Listeners)
	checkRefs("SIP accounts", c.Accounts.Enabled, c.Accounts.Listeners)
	checkRefs("SMS server", c.SMS.Enabled, c.SMS.Listeners)
	if !c.PCSCF.Enabled && !c.ICSCF.Enabled && !c.SCSCF.Enabled && !c.TAS.Enabled && !c.Accounts.Enabled && !c.SMS.Enabled {
		add("enable at least one of the P-CSCF, I-CSCF, S-CSCF, TAS and SMS server")
	}
	if c.SCSCF.Enabled && !strings.HasPrefix(c.SCSCF.Name, "sip:") {
		add("scscf.name must be a sip: URI such as sip:scscf.%s:6060", c.IMS.Domain)
	}
	for _, pr := range c.Diameter.Peers {
		if pr.Host == "" {
			add("every Diameter peer needs a host (its Origin-Host)")
		}
		if pr.Address != "" {
			if _, err := netip.ParseAddrPort(pr.Address); err != nil {
				add("Diameter peer %s: address %q must be ip:port", pr.Host, pr.Address)
			}
		}
		if t := strings.ToLower(pr.Transport); t != "" && t != "tcp" && t != "sctp" {
			add("Diameter peer %s: transport must be tcp or sctp", pr.Host)
		}
	}
	if v := c.PCSCF.Unprotected; v != "" && v != "allow" && v != "reject" {
		add("pcscf.unprotected %q: use reject or allow", v)
	}
	if c.PCSCF.IPsec.Enabled {
		if c.PCSCF.IPsec.PortC == c.PCSCF.IPsec.PortS {
			add("ipsec port_c and port_s must differ")
		}
		seen := map[netip.Addr]bool{}
		for i, a := range c.PCSCF.IPsec.Sides() {
			if a.PortCAlt < 0 || a.PortCAlt > 65535 || a.PortCAlt != 0 && (a.PortCAlt == a.PortC || a.PortCAlt == a.PortS) {
				add("ipsec addresses[%d]: port_c_alt must be a separate protected client port", i)
			}
			if len(c.PCSCF.IPsec.Addresses) == 0 {
				break
			}
			ip, err := netip.ParseAddr(a.Address)
			switch {
			case err != nil || ip.IsUnspecified():
				add("ipsec addresses[%d]: %q must be one IP address", i, a.Address)
			case seen[ip.Unmap()]:
				add("ipsec addresses[%d]: %s is listed twice", i, a.Address)
			}
			seen[ip.Unmap()] = true
			if a.PortC == a.PortS || a.PortC <= 0 || a.PortS <= 0 || a.PortC > 65535 || a.PortS > 65535 {
				add("ipsec addresses[%d]: port_c and port_s must be two different ports", i)
			}
			if a.SPIMax != 0 && a.SPIMax <= a.SPIMin+1 {
				add("ipsec addresses[%d]: spi_max must be above spi_min", i)
			}
		}
		// SPI ranges must not overlap: an SPI names one SA on the host.
		sides := c.PCSCF.IPsec.Sides()
		for i := range sides {
			for j := i + 1; j < len(sides); j++ {
				a, b := sides[i], sides[j]
				if a.SPIMax != 0 && b.SPIMax != 0 && a.SPIMin <= b.SPIMax && b.SPIMin <= a.SPIMax {
					add("ipsec addresses[%d] and [%d]: SPI ranges overlap", i, j)
				}
			}
		}
	}
	trunks := map[string]bool{}
	for _, t := range c.Routing.Trunks {
		if !idRe.MatchString(t.ID) {
			add("trunk id %q is invalid", t.ID)
		}
		if trunks[t.ID] {
			add("trunk %q is defined twice", t.ID)
		}
		trunks[t.ID] = true
		if t.Address == "" {
			add("trunk %s needs an address", t.ID)
		}
		for _, c := range t.InboundIPs {
			if _, err := netip.ParseAddrPort(c); err == nil {
				continue // one address and port: a peer on a shared host
			}
			if _, err := netip.ParsePrefix(cidr(c)); err != nil {
				add("trunk %s: inbound address %q is not an IP, CIDR or ip:port", t.ID, c)
			}
		}
		for _, f := range []string{t.CLIFormat, t.DialFormat} {
			switch f {
			case "e164", "plus", "national", "asis":
			default:
				add("trunk %s: number format %q must be e164, plus, national or asis", t.ID, f)
			}
		}
		switch t.PrivacyMode {
		case "", "header", "anonymous", "off":
		default:
			add("trunk %s: privacy %q must be header, anonymous or off", t.ID, t.PrivacyMode)
		}
	}
	ruleIDs := map[string]bool{}
	for _, r := range c.Routing.Rules {
		if !idRe.MatchString(r.ID) {
			add("rule id %q is invalid", r.ID)
		}
		if ruleIDs[r.ID] {
			add("rule %q is defined twice", r.ID)
		}
		ruleIDs[r.ID] = true
		switch r.Action {
		case "route":
			if len(r.Trunks) == 0 {
				add("rule %s routes but names no trunk", r.ID)
			}
		case "reject":
			if r.Code < 400 || r.Code > 699 {
				add("rule %s rejects with code %d; use 400-699", r.ID, r.Code)
			}
		case "voicemail", "onnet":
		default:
			add("rule %s: unknown action %q", r.ID, r.Action)
		}
		for _, tr := range r.Trunks {
			if !trunks[tr] {
				add("rule %s uses unknown trunk %q", r.ID, tr)
			}
		}
		for _, re := range []string{r.Match.Number, r.Match.From, r.Match.RoutingNumber} {
			if re != "" {
				if _, err := regexp.Compile(re); err != nil {
					add("rule %s: bad pattern %q: %v", r.ID, re, err)
				}
			}
		}
		if r.Rewrite != nil {
			if _, err := regexp.Compile(r.Rewrite.Pattern); err != nil {
				add("rule %s: bad rewrite pattern: %v", r.ID, err)
			}
		}
		if r.Match.Hours != "" && !hoursRe.MatchString(r.Match.Hours) {
			add("rule %s: hours must look like 08:00-18:00", r.ID)
		}
		for _, s := range r.Match.Source {
			if _, err := netip.ParsePrefix(cidr(s)); err != nil {
				add("rule %s: source %q is not an IP or CIDR", r.ID, s)
			}
		}
	}
	if c.Routing.Voicemail.Enabled && c.Routing.Voicemail.URI == "" {
		add("voicemail is enabled without a platform URI")
	}
	if c.Timers.NoResponse.Duration < 2*time.Second {
		add("timers.no_response below 2s will drop calls to idle handsets during paging")
	}
	if c.Performance.GOGC < -1 {
		add("performance.gogc must be a percentage, or -1 to collect only at memory_limit_mb")
	}
	if c.Performance.GOGC == -1 && c.Performance.MemLimitMB < 256 {
		add("performance.gogc -1 needs memory_limit_mb (at least 256): the collector runs only at that limit")
	}
	c.validateMedia(add)
	c.validateMediaPolicy(add)
	c.validateTAS(add)
	c.validateSMS(add)
	c.validateAccounts(add)
	c.validateSCSCF(add)
	for _, name := range c.Accounts.CarrierIngressListeners {
		found := false
		for _, retail := range c.Accounts.Listeners {
			if retail == name {
				found = true
				break
			}
		}
		if _, ok := c.ListenerByName(name); !ok || !found || !c.SCSCF.Enabled || !c.Accounts.Enabled {
			add("accounts.carrier_ingress_listeners %q requires a Home Voice listener and active S-CSCF", name)
		}
	}
	if c.Routing.IMSDirectory && c.Accounts.Sync.DSN == "" {
		add("routing.ims_directory requires accounts.sync.dsn")
	}
	for key, pattern := range map[string]string{"directory_reserved": c.Routing.DirectoryReserved, "directory_exempt": c.Routing.DirectoryExempt} {
		if _, err := regexp.Compile(pattern); err != nil {
			add("routing.%s: %v", key, err)
		}
	}
	c.validateCluster(add)
	c.validateTURN(add)
	c.validateDiameter(add)
	c.validateTransport(add)
	if h := c.Routing.Hook; h.URL != "" {
		if !strings.HasPrefix(h.URL, "http://") && !strings.HasPrefix(h.URL, "https://") {
			add("routing.hook.url %q: an http:// or https:// URL", h.URL)
		}
		if h.OnError != "" && h.OnError != "rules" && h.OnError != "reject" {
			add("routing.hook.on_error: rules or reject")
		}
		if h.Timeout.Duration > 5*time.Second {
			add("routing.hook.timeout above 5s would leave callers waiting")
		}
	}
	if c.PCSCF.Rx.Mixed() && (!c.PCSCF.OwnAddresses || c.PCSCF.NAT) {
		add("pcscf.rx: mixed requires own_addresses with nat disabled")
	}
	if c.PCSCF.Rx.N5Recovery && (!c.PCSCF.Enabled || c.Data.Dir == "") {
		add("pcscf.rx.n5_recovery requires an enabled P-CSCF and a private data.dir")
	}
	if _, err := c.PCSCF.Rx.AccessPools(); err != nil {
		add("%v", err)
	}
	if len(p) > 0 {
		return p
	}
	return nil
}

func (c *Config) validateMedia(add func(string, ...any)) {
	b := c.Media.Builtin
	for _, use := range []struct{ fn, media string }{{"pcscf", c.PCSCF.Media}, {"scscf", c.SCSCF.Media}} {
		switch use.media {
		case "none", "":
		case "builtin":
			if b.Address == "" {
				add("%s.media is builtin but media.builtin.address is empty (the relay's address)", use.fn)
			}
		case "rtpengine":
			if c.Media.RTPEngine.Address == "" {
				add("%s.media is rtpengine but media.rtpengine.address is empty", use.fn)
			}
		default:
			add("%s.media must be none, builtin or rtpengine", use.fn)
		}
	}
	checkAddr := func(what, addr, adv string) {
		a, err := netip.ParseAddr(addr)
		if err != nil {
			add("%s: %q is not an IP address", what, addr)
			return
		}
		if adv != "" {
			if _, err := netip.ParseAddr(adv); err != nil {
				add("%s: advertise %q is not an IP address", what, adv)
			}
		} else if a.IsUnspecified() {
			add("%s listens on every address: set advertise to the address handsets and peers should send media to", what)
		}
	}
	if b.Address != "" {
		checkAddr("media.builtin", b.Address, b.Advertise)
	}
	seen := map[string]bool{}
	for _, f := range b.Interfaces {
		if !idRe.MatchString(f.Name) {
			add("media.builtin.interfaces: name %q is invalid", f.Name)
		}
		if seen[f.Name] {
			add("media.builtin.interfaces: %q is defined twice", f.Name)
		}
		seen[f.Name] = true
		checkAddr("media interface "+f.Name, f.Address, f.Advertise)
		if f.PortMin != 0 || f.PortMax != 0 {
			if f.PortMin < 1024 || f.PortMax > 65535 || f.PortMax-f.PortMin < 3 {
				add("media interface %s: ports must lie between 1024 and 65535 with room for at least two calls", f.Name)
			}
		}
	}
	if len(b.Interfaces) > 0 && b.Address == "" {
		add("media.builtin.interfaces need media.builtin.address as the default interface")
	}
	if b.PortMin < 1024 || b.PortMax > 65535 || b.PortMax-b.PortMin < 3 {
		add("media.builtin ports must lie between 1024 and 65535 with room for at least two calls")
	}
	if b.TimeoutAction != "end" && b.TimeoutAction != "release" {
		add("media.builtin.timeout_action must be end or release")
	}
	if g := c.SIPGuard; On(g.Enabled) {
		if g.Rate < 0 || g.Burst < 1 {
			add("sip_guard: rate must be 0 or more and burst at least 1")
		}
		for _, p := range g.Trusted {
			if _, err := ParsePrefix(p); err != nil {
				add("sip_guard.trusted: %q is not an address or CIDR", p)
			}
		}
	}
	if (c.HTTP.TLSCert == "") != (c.HTTP.TLSKey == "") {
		add("http: give both tls_cert and tls_key, or neither")
	}
	if b.HoldRepeat < 0 || b.HoldRepeat > 100 {
		add("media.builtin.hold_repeat must be between 1 and 100")
	}
	for _, s := range b.SRTPSuites {
		if !slices.Contains(SRTPSuiteNames, s) {
			add("media.builtin.srtp_suites: unknown suite %q (supported: %s)", s, strings.Join(SRTPSuiteNames, ", "))
		}
	}
	for _, p := range b.CodecPlugins {
		if !strings.HasPrefix(p, "/") {
			add("media.builtin.codec_plugins: %q must be an absolute path", p)
		}
	}
	if c.PCSCF.Transcode && c.PCSCF.Media != "builtin" {
		add("pcscf.transcode needs pcscf.media: builtin (the relay translates)")
	}
	for _, t := range c.Routing.Trunks {
		if t.RequireMediaRelay && (!t.AnchorMedia || (c.SCSCF.Media != "builtin" && c.SCSCF.Media != "rtpengine")) {
			add("trunk %s: require_media_relay needs anchor_media and scscf.media set to builtin or rtpengine", t.ID)
		}
		if !t.Transcode {
			continue
		}
		switch {
		case !t.AnchorMedia || c.SCSCF.Media != "builtin":
			add("trunk %s: transcode needs anchor_media and scscf.media: builtin", t.ID)
		case len(t.Codecs) == 0:
			add("trunk %s: transcode needs the codecs the carrier accepts (codecs)", t.ID)
		}
	}
	if b.Timeout.Duration > 0 && b.Timeout.Duration < 10*time.Second {
		add("media.builtin.timeout below 10s ends calls during short silences")
	}
}

var hoursRe = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-4]):[0-5]\d$`)

func cidr(s string) string {
	if strings.Contains(s, "/") {
		return s
	}
	if strings.Contains(s, ":") {
		return s + "/128"
	}
	return s + "/32"
}

// CIDR normalises an address or prefix string.
func CIDR(s string) string { return cidr(s) }

// ---------------------------------------------------------------- IO

// Load reads a YAML file, applying defaults.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse decodes YAML and applies defaults.
// Unknown keys are refused: a misspelt setting must not be silently
// ignored on a production node. Settings that earlier versions wrote and
// that no longer exist are dropped instead, so an upgrade keeps starting
// (the next save from the console leaves them out).
func Parse(b []byte) (*Config, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) > 0 {
		dropped := false
		for _, path := range retiredKeys {
			dropped = dropKey(doc.Content[0], path) || dropped
		}
		if dropped {
			out, err := yaml.Marshal(&doc)
			if err != nil {
				return nil, err
			}
			b = out
		}
	}
	c := &Config{}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	c.ApplyDefaults()
	return c, nil
}

// retiredKeys are settings of earlier versions.
var retiredKeys = [][]string{
	{"pcscf", "trusted_peers"}, {"pcscf", "registration"}, {"pcscf", "rx", "failure_policy"}, {"icscf", "unknown_user"},
}

// dropKey removes one nested key from a YAML mapping and reports whether it
// was there.
func dropKey(n *yaml.Node, path []string) bool {
	if n == nil || n.Kind != yaml.MappingNode || len(path) == 0 {
		return false
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value != path[0] {
			continue
		}
		if len(path) == 1 {
			n.Content = append(n.Content[:i], n.Content[i+2:]...)
			return true
		}
		return dropKey(n.Content[i+1], path[1:])
	}
	return false
}

// Marshal encodes YAML.
func (c *Config) Marshal() ([]byte, error) { return yaml.Marshal(c) }

// Clone deep-copies through YAML.
func (c *Config) Clone() *Config {
	b, _ := yaml.Marshal(c)
	out := &Config{}
	_ = yaml.Unmarshal(b, out)
	out.Security = c.Security
	return out
}

// Redacted returns a copy without the console password, for history files.
func (c *Config) Redacted() *Config {
	out := c.Clone()
	out.Security.AdminPassword, out.Security.PasswordHash = "", ""
	return out
}

// ListenerByName finds a listener definition.
func (c *Config) ListenerByName(name string) (Listener, bool) {
	for _, l := range c.Listeners {
		if l.Name == name {
			return l, true
		}
	}
	return Listener{}, false
}

// Trunk finds a trunk by id.
func (c *Config) Trunk(id string) *Trunk {
	for i := range c.Routing.Trunks {
		if c.Routing.Trunks[i].ID == id {
			return &c.Routing.Trunks[i]
		}
	}
	return nil
}

// IsHomeDomain reports whether host is the home domain or an extra domain.
func (c *Config) IsHomeDomain(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == strings.ToLower(c.IMS.Domain) {
		return true
	}
	for _, d := range c.IMS.ExtraDomains {
		if host == strings.ToLower(d) {
			return true
		}
	}
	return false
}

// ErrNotFound is returned by lookups.
var ErrNotFound = errors.New("not found")

// ParsePrefix reads an address or CIDR ("10.0.0.1", "10.0.0.0/8").
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Admission bounds local SIP memory and work independently of peer
// overload negotiation. Values exclude the additional class reserves.
type Admission struct {
	Handlers int64 `yaml:"handlers,omitempty" json:"handlers"`
	Server   int64 `yaml:"server_transactions,omitempty" json:"server_transactions"`
	Client   int64 `yaml:"client_transactions,omitempty" json:"client_transactions"`
	// PerSourceHandlers and PerSourceServer are the most of the handlers
	// and server_transactions one sender may hold at once (an IPv4
	// address, or an IPv6 prefix of sip_guard.ipv6_prefix bits), so that
	// one sender cannot take them from everyone else: a sixteenth of each
	// when 0, at least 64 handlers and 1024 server transactions. -1 turns
	// the limit off. The senders the flood guard trusts (this node, the
	// other nodes of the network, trunks, sip_guard.trusted) have no limit.
	PerSourceHandlers int64 `yaml:"per_source_handlers,omitempty" json:"per_source_handlers"`
	PerSourceServer   int64 `yaml:"per_source_server_transactions,omitempty" json:"per_source_server_transactions"`
	// RetryAfterMaxSeconds spreads ordinary SIP retries after a local
	// capacity refusal over 1..N seconds. Zero omits Retry-After.
	RetryAfterMaxSeconds int `yaml:"retry_after_max_seconds,omitempty" json:"retry_after_max_seconds,omitempty"`
	// ProtectEdgeSessions adds small, independent reserves for known mobile
	// renewals and releases at the P-CSCF. The existing source caps still apply.
	ProtectEdgeSessions bool `yaml:"protect_edge_sessions,omitempty" json:"protect_edge_sessions,omitempty"`
}

// Overload is SIP overload control between servers (RFC 7339, the
// loss-rate algorithm): a server that cannot keep up tells the servers
// sending to it what share of their requests to hold back.
type Overload struct {
	// Control makes this node take part: requests it forwards say so, a
	// next hop that asks for less gets less (the share it names is
	// refused here with 503; requests inside calls and emergency calls
	// always go), and this node asks in turn when MaxActive is passed.
	Control bool `yaml:"control" json:"control"`
	// MaxActive is how many requests in hand, over all functions, make
	// this node ask the servers it trusts (sip_guard: other nodes,
	// carriers; never handsets) for less. 0: it never asks.
	MaxActive int `yaml:"max_active,omitempty" json:"max_active"`
	// Validity is how long each request for less stands (default 2s).
	Validity Duration `yaml:"validity,omitempty" json:"validity"`
}
