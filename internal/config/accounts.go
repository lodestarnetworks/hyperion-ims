package config

import (
	"net/netip"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/pg"
)

// Accounts serves SIP accounts that are not IMS subscribers: desk phones,
// ATAs and softphones registering with a username and password (SIP
// Digest), as a home or business voice service does. Their calls are
// handed to this node's S-CSCF, so routing rules, trunks, the application
// server and charging apply to them as to mobiles.
type Accounts struct {
	// CarrierIngressListeners share a retail socket with the S-CSCF. Only
	// configured trunk peers take the carrier route on these listeners.
	CarrierIngressListeners []string `yaml:"carrier_ingress_listeners,omitempty" json:"carrier_ingress_listeners"`
	Enabled                 bool     `yaml:"enabled" json:"enabled"`
	Listeners               []string `yaml:"listeners" json:"listeners"`
	Aliases                 []string `yaml:"aliases" json:"aliases"`
	// Domain is the SIP domain phones are configured with
	// (voice.example.com). Requests for other domains are refused.
	Domain string `yaml:"domain" json:"domain"`
	// Realm is the digest realm; keep the old one to keep stored hashes.
	Realm string `yaml:"realm" json:"realm"`
	// SCSCF receives the accounts' calls (default: this node's S-CSCF).
	SCSCF string `yaml:"scscf" json:"scscf"`
	// Name is where the S-CSCF sends calls for accounts (default: the
	// first listener).
	Name         string   `yaml:"name" json:"name"`
	Registration RegTimes `yaml:"registration" json:"registration"`
	MaxContacts  int      `yaml:"max_contacts" json:"max_contacts"`
	// BlockRatedForwarding disables call transfers and external diversion for
	// accounts flagged as rated by this site's directory.
	BlockRatedForwarding bool `yaml:"block_rated_forwarding,omitempty" json:"block_rated_forwarding,omitempty"`
	// BindingSnapshotInterval is the coalescing interval after the first
	// mutation. A longer interval reduces checkpoint traffic at the cost
	// of a longer recovery window. Graceful stop always flushes.
	BindingSnapshotInterval Duration `yaml:"binding_snapshot_interval,omitempty" json:"binding_snapshot_interval,omitempty"`
	// Keepalive refreshes NAT bindings of phones registered over UDP from
	// behind NAT (0 turns it off).
	Keepalive Duration `yaml:"keepalive" json:"keepalive"`
	// Media anchors phones' media at the built-in relay (none or builtin);
	// MediaInterface is the relay interface facing the phones.
	Media          string `yaml:"media" json:"media"`
	MediaInterface string `yaml:"media_interface,omitempty" json:"media_interface"`
	Transcode      bool   `yaml:"transcode,omitempty" json:"transcode"`
	// SRTP (needs media builtin): auto terminates SRTP (SDES) from phones
	// that use it and offers it to phones registered over TLS or seen
	// using it; always offers it to every phone; off leaves SRTP alone.
	SRTP string `yaml:"srtp,omitempty" json:"srtp"`
	// EarlyRingback plays ringback to a phone while the far end's early
	// media is silent (needs media builtin; default on).
	EarlyRingback *bool `yaml:"early_ringback,omitempty" json:"early_ringback"`
	// Sync keeps the accounts in step with a PostgreSQL table.
	Sync AccountSync `yaml:"sync,omitempty" json:"sync"`
	// Trusted lists sources (IP, CIDR, or ip:port for one peer on a
	// shared host) whose requests for an account's number ring its phones
	// without a challenge: an application server beside the node calling
	// a subscriber back, as FreeSWITCH does through Kamailio's registrar.
	Trusted []string `yaml:"trusted,omitempty" json:"trusted,omitempty"`
	// Subscriptions bounds the subscription dialogs relayed.
	Subscriptions AccountSubscriptions `yaml:"subscriptions,omitempty" json:"subscriptions"`
}

// AccountSync reads the accounts from a PostgreSQL table every interval:
// Home Voice's voice_subscriber, the table Kamailio's auth_db reads.
// Columns are taken by name: username, and ha1 or password, are needed;
// number, name, enabled, pstn and max_contacts are used when present.
type AccountSync struct {
	// When positive, require a complete successful directory poll within
	// this interval before ordinary off-network calls by synced accounts.
	MaxAge Duration `yaml:"max_age,omitempty" json:"max_age,omitempty"`
	// DSN: postgres://user@host:5432/db?sslmode=require, or
	// "host=/var/run/postgresql dbname=scscf user=hyperion". The password
	// goes in Password or PasswordFile, not in the DSN.
	DSN          string   `yaml:"dsn,omitempty" json:"dsn"`
	Password     string   `yaml:"password,omitempty" json:"password"`
	PasswordFile string   `yaml:"password_file,omitempty" json:"password_file"`
	Query        string   `yaml:"query,omitempty" json:"query"`
	Interval     Duration `yaml:"interval,omitempty" json:"interval"`
}

// AccountSubscriptions bounds the subscription dialogs the accounts
// function relays, and keeps a record of while they last: its phones'
// own (message waiting, a busy lamp's dialog state, a transfer's REFER)
// and the network's towards them.
type AccountSubscriptions struct {
	// Max is how many are kept in all: a new one beyond it is refused
	// (503) until some end. 0: 16384.
	Max int `yaml:"max,omitempty" json:"max,omitempty"`
	// PerAccount is how many an account's phones keep, and apart from
	// those how many the network keeps towards them. At the limit a new
	// one takes the place of the one ending soonest that no 2xx has
	// accepted yet. When a 2xx accepted them all, a new one of the
	// phones' takes the place of their own ending soonest, and one
	// towards them is refused (503). 0: 64.
	PerAccount int `yaml:"per_account,omitempty" json:"per_account,omitempty"`
}

// The bounds of accounts.subscriptions when it says nothing.
const (
	DefaultAccountSubscriptions           = 1 << 14
	DefaultAccountSubscriptionsPerAccount = 64
)

// Limits are the bounds in effect.
func (s AccountSubscriptions) Limits() (total, perAccount int) {
	total, perAccount = s.Max, s.PerAccount
	if total <= 0 {
		total = DefaultAccountSubscriptions
	}
	if perAccount <= 0 {
		perAccount = DefaultAccountSubscriptionsPerAccount
	}
	return total, perAccount
}

func (c *Config) applyAccountsDefaults() {
	a := &c.Accounts
	if a.Realm == "" {
		a.Realm = a.Domain
	}
	if a.SCSCF == "" && c.SCSCF.Enabled {
		a.SCSCF = c.SCSCF.Name
	}
	if a.Name == "" {
		a.Name = c.listenerURI(a.Listeners)
	}
	if a.Registration == (RegTimes{}) {
		a.Registration = RegTimes{Min: 60, Max: 7200, Default: 600}
	}
	if a.MaxContacts == 0 {
		a.MaxContacts = 5
	}
	if a.BindingSnapshotInterval.Duration == 0 {
		a.BindingSnapshotInterval = D(500 * time.Millisecond)
	}
	if a.Keepalive.Duration == 0 {
		a.Keepalive = D(25 * time.Second)
	}
	if a.Media == "" {
		a.Media = "none"
	}
	if a.SRTP == "" {
		a.SRTP = "auto"
	}
	defaultOn(&a.EarlyRingback)
	if a.Sync.DSN != "" {
		if a.Sync.Query == "" {
			a.Sync.Query = "SELECT * FROM voice_subscriber"
		}
		if a.Sync.Interval.Duration == 0 {
			a.Sync.Interval = D(time.Minute)
		}
	}
}

// listenerURI is sip:host:port of the first usable listener.
func (c *Config) listenerURI(names []string) string {
	for _, name := range names {
		if l, ok := c.ListenerByName(name); ok {
			if ap, err := netip.ParseAddrPort(l.Address); err == nil {
				host := ap.Addr().String()
				if l.Advertise != "" {
					host = l.Advertise
				}
				if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
					host = "[" + host + "]"
				}
				return "sip:" + host + ":" + itoa(int(ap.Port()))
			}
		}
	}
	return ""
}

func (c *Config) validateAccounts(add func(string, ...any)) {
	a := c.Accounts
	if !a.Enabled {
		return
	}
	if d := a.BindingSnapshotInterval.Duration; d != 0 && (d < 100*time.Millisecond || d > time.Minute) {
		add("accounts.binding_snapshot_interval must be between 100ms and 1m")
	}
	if a.Domain == "" {
		add("accounts.domain is required (the SIP domain phones are configured with)")
	}
	if a.Realm == "" {
		add("accounts.realm is required")
	}
	if !strings.HasPrefix(a.SCSCF, "sip:") {
		add("accounts.scscf must be the sip: URI of the S-CSCF handling the accounts' calls")
	}
	if !c.SCSCF.Enabled {
		add("accounts need this node's S-CSCF (it routes their calls and finds them for incoming calls)")
	}
	switch a.Media {
	case "none", "builtin":
	default:
		add("accounts.media must be none or builtin")
	}
	if a.Media == "builtin" && c.Media.Builtin.Address == "" {
		add("accounts.media is builtin but media.builtin.address is empty")
	}
	if a.Transcode && a.Media != "builtin" {
		add("accounts.transcode needs accounts.media: builtin")
	}
	switch a.SRTP {
	case "auto", "always", "off":
	default:
		add("accounts.srtp must be auto, always or off")
	}
	if s := a.Sync; s.MaxAge.Duration != 0 && (s.DSN == "" || s.MaxAge.Duration < s.Interval.Duration || !c.TAS.Enabled || c.TAS.Attach != "all") {
		add("accounts.sync.max_age needs a directory, at least one polling interval and TAS attached to all subscribers")
	}
	if s := a.Sync; s.DSN != "" {
		pc, err := pg.ParseDSN(s.DSN)
		switch {
		case err != nil:
			add("accounts.sync.dsn: %v", err)
		case pc.Password != "":
			add("accounts.sync.dsn: put the password in accounts.sync.password or password_file, not in the DSN")
		}
		q := strings.ToUpper(strings.TrimSpace(s.Query))
		if !strings.HasPrefix(q, "SELECT") && !strings.HasPrefix(q, "WITH") && !strings.HasPrefix(q, "TABLE") {
			add("accounts.sync.query must be a SELECT")
		}
		if s.Interval.Duration < 5*time.Second {
			add("accounts.sync.interval must be at least 5s")
		}
	}
	for _, t := range a.Trusted {
		if _, err := netip.ParseAddrPort(t); err == nil {
			continue
		}
		if _, err := netip.ParsePrefix(cidr(t)); err != nil {
			add("accounts.trusted: %q is not an IP, CIDR or ip:port", t)
		}
	}
	r := a.Registration
	if r.Min <= 0 || r.Max < r.Min || r.Default < r.Min || r.Default > r.Max {
		add("accounts.registration: need 0 < min_expires <= default_expires <= max_expires")
	}
	if s := a.Subscriptions; s.Max < 0 || s.PerAccount < 0 {
		add("accounts.subscriptions: max and per_account must not be negative (0 is the default)")
	}
}
