package config

import (
	"net"
	"net/netip"
	"strings"
	"time"
)

// TURN relays media for WebRTC clients that cannot reach the media relay
// directly (UDP blocked, strict firewalls): RFC 8656 over UDP, TCP and TLS.
type TURN struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	// Listen takes UDP and TCP (0.0.0.0:3478); TLSListen TLS (0.0.0.0:5349,
	// or :443 to get through almost any firewall) with TLSCert and TLSKey.
	Listen    string `yaml:"listen" json:"listen"`
	TLSListen string `yaml:"tls_listen,omitempty" json:"tls_listen"`
	TLSCert   string `yaml:"tls_cert,omitempty" json:"tls_cert"`
	TLSKey    string `yaml:"tls_key,omitempty" json:"tls_key"`
	// Relay is the address relayed media uses (default: the media relay's
	// address); Advertise the address clients are told (behind 1:1 NAT).
	Relay     string `yaml:"relay,omitempty" json:"relay"`
	Advertise string `yaml:"advertise,omitempty" json:"advertise"`
	PortMin   int    `yaml:"port_min" json:"port_min"`
	PortMax   int    `yaml:"port_max" json:"port_max"`
	Realm     string `yaml:"realm" json:"realm"`
	// Secret (or SecretFile) issues time-limited credentials (the TURN REST
	// scheme: user "<expiry>:<name>", password base64(HMAC-SHA1(secret,
	// user))), which /api/v1/turn/credentials hands out; Users are fixed.
	Secret     string     `yaml:"secret,omitempty" json:"secret"`
	SecretFile string     `yaml:"secret_file,omitempty" json:"secret_file"`
	Users      []TURNUser `yaml:"users,omitempty" json:"users"`
	// CredentialTTL is how long issued credentials last (12 hours).
	CredentialTTL Duration `yaml:"credential_ttl" json:"credential_ttl"`
	// AllowedPeers may be relayed to although private (CIDRs); the media
	// relay's and the application server's addresses always are.
	AllowedPeers []string `yaml:"allowed_peers,omitempty" json:"allowed_peers"`
	// MaxAllocations in all, MaxPerUser per user; MaxLifetime caps one.
	MaxAllocations int      `yaml:"max_allocations" json:"max_allocations"`
	MaxPerUser     int      `yaml:"max_per_user" json:"max_per_user"`
	MaxLifetime    Duration `yaml:"max_lifetime" json:"max_lifetime"`
}

// TURNUser is a fixed TURN user.
type TURNUser struct {
	Username string `yaml:"username" json:"username"`
	Password string `yaml:"password" json:"password"`
}

func (c *Config) applyTURNDefaults() {
	t := &c.TURN
	if t.Listen == "" {
		t.Listen = "0.0.0.0:3478"
	}
	if t.Relay == "" {
		t.Relay = c.Media.Builtin.Address
	}
	if t.PortMin == 0 {
		t.PortMin = 49160
	}
	if t.PortMax == 0 {
		t.PortMax = 49999
	}
	if t.Realm == "" {
		t.Realm = c.IMS.Domain
	}
	if t.CredentialTTL.Duration == 0 {
		t.CredentialTTL = D(12 * time.Hour)
	}
	if t.MaxAllocations == 0 {
		t.MaxAllocations = 10000
	}
	if t.MaxPerUser == 0 {
		t.MaxPerUser = 20
	}
	if t.MaxLifetime.Duration == 0 {
		t.MaxLifetime = D(time.Hour)
	}
}

func (c *Config) validateTURN(add func(string, ...any)) {
	t := c.TURN
	if !t.Enabled {
		return
	}
	if _, _, err := net.SplitHostPort(t.Listen); err != nil {
		add("turn.listen must be host:port")
	}
	if t.TLSListen != "" {
		if _, _, err := net.SplitHostPort(t.TLSListen); err != nil {
			add("turn.tls_listen must be host:port")
		}
		if t.TLSCert == "" || t.TLSKey == "" {
			add("turn.tls_listen needs tls_cert and tls_key")
		}
	}
	if a, err := netip.ParseAddr(t.Relay); err != nil || a.IsUnspecified() {
		add("turn.relay must be the IP address relayed media uses")
	}
	if t.Advertise != "" {
		if _, err := netip.ParseAddr(t.Advertise); err != nil {
			add("turn.advertise must be an IP address")
		}
	}
	if t.PortMin < 1024 || t.PortMax > 65535 || t.PortMax < t.PortMin {
		add("turn ports must lie between 1024 and 65535")
	}
	if t.Secret == "" && t.SecretFile == "" && len(t.Users) == 0 {
		add("turn needs a secret (time-limited credentials) or users")
	}
	for _, p := range t.AllowedPeers {
		if _, err := netip.ParsePrefix(strings.TrimSpace(p)); err != nil {
			add("turn.allowed_peers: %q is not a CIDR", p)
		}
	}
}
