package config

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// SMS is the SMS application server (SMSC-AS) for SMS over IP (TS 24.341):
// handsets send their messages to it inside SIP MESSAGE requests, it
// acknowledges them once a route has taken them, and it delivers messages
// to handsets, waiting for them to register when they are away.
type SMS struct {
	Enabled   bool     `yaml:"enabled" json:"enabled"`
	Listeners []string `yaml:"listeners" json:"listeners"`
	Aliases   []string `yaml:"aliases" json:"aliases"`
	// Name is the address S-CSCFs send SMS to (the iFC ServerName), such
	// as sip:smsc.ims.example.org:5070. Default: the first listener.
	Name string `yaml:"name" json:"name"`
	// Attach decides which subscribers use it: "all" (this node's S-CSCF
	// sends every subscriber's SMS and registrations here, no HSS change)
	// or "hss" (an iFC in each profile names it, as for any S-CSCF).
	Attach string `yaml:"attach" json:"attach"`
	// SCSCF receives the messages sent to handsets. Default: this node's
	// S-CSCF.
	SCSCF string `yaml:"scscf" json:"scscf"`
	// Trusted lists the addresses (or prefixes) allowed to send requests
	// here: the S-CSCFs. Default: this node's own addresses and loopback.
	Trusted []string `yaml:"trusted" json:"trusted"`
	// Domain fills {domain} in the URIs below. Empty: ims.domain.
	Domain string `yaml:"domain" json:"domain"`
	// HandsetURI addresses a MESSAGE to a handset: {number} is its number
	// without '+', {domain} the domain. Default sip:+{number}@{domain}.
	HandsetURI string `yaml:"handset_uri" json:"handset_uri"`
	// FromURI is the From of acknowledgements and status reports. Default
	// sip:smsc@{domain}.
	FromURI string `yaml:"from_uri" json:"from_uri"`
	// SenderURI is the From of a delivered message: {from} is the sender.
	// Default sip:{from}@{domain}.
	SenderURI string `yaml:"sender_uri" json:"sender_uri"`
	// ServiceCentre is the service centre number put in the RP-DATA of
	// delivered messages (+447700900000). Default: the sender's number.
	ServiceCentre string `yaml:"service_centre" json:"service_centre"`
	// Server is the Server (and User-Agent) header of every request the
	// server sends, which an iFC can exclude so the messages it sends do
	// not come back to it. Default "Hyperion SMSC".
	Server string `yaml:"server" json:"server"`
	// Routes decide what happens to each message a handset sends, in
	// order; the first that matches takes it. A message no route takes is
	// refused. Default: emergency numbers refused, the rest delivered.
	Routes []SMSRoute `yaml:"routes" json:"routes"`
	// Queue keeps messages for delivery to handsets.
	Queue SMSQueue `yaml:"queue" json:"queue"`
	// HTTP serves the API for sending messages and, with Dispatch, the
	// endpoints a durable SMS service uses.
	HTTP SMSHTTP `yaml:"http" json:"http"`
	// Dispatch takes delivery requests from a durable SMS service that
	// keeps its own queue and retries, as a kamailio-smsc deployment's
	// does: the same endpoints, request bodies and result callbacks.
	Dispatch SMSDispatch `yaml:"dispatch" json:"dispatch"`
	// SpecialFrom is a regular expression for the senders (numbers
	// without '+') that may send what otherwise only the network sends a
	// handset: (U)SIM and handset data download (OTA), silent (Type 0)
	// messages, message waiting indications and WAP push. Empty (default):
	// no subscriber may; such a message is refused before the routes that
	// decode messages. A raw route takes it as it came, for its service to
	// judge.
	SpecialFrom string `yaml:"special_from,omitempty" json:"special_from"`
}

// SMSRoute is one rule for messages from handsets.
type SMSRoute struct {
	Name string `yaml:"name" json:"name"`
	// To and From are regular expressions for the destination and the
	// sender (numbers without '+'). Empty matches any. The destination is
	// as the handset sent it: a number written nationally ("07...") or
	// with the international prefix ("0044...") is matched so, and a
	// route for a number covers each form (field to_e164 has the number
	// in international form).
	To   string `yaml:"to" json:"to"`
	From string `yaml:"from" json:"from"`
	// Action is deliver (queue the message for a handset of this
	// network), webhook (hand it to a service over HTTP), reject (refuse
	// it with an RP-ERROR) or drop (no answer at all: the handset gives up
	// after its timers).
	Action string `yaml:"action" json:"action"`
	// Cause is the RP-Cause of reject (default 21, transfer rejected), and
	// for webhook the cause sent when the service answers 4xx (default 0:
	// no answer, the handset tries again).
	Cause int `yaml:"cause" json:"cause"`
	// SinglePart, TextOnly and MaxLength narrow the match: no
	// concatenated parts; plain text only (GSM 7-bit or UCS-2, protocol
	// identifier 0); at most this many characters.
	SinglePart bool `yaml:"single_part" json:"single_part"`
	TextOnly   bool `yaml:"text_only" json:"text_only"`
	MaxLength  int  `yaml:"max_length" json:"max_length"`
	// Raw matches on the sender alone, before the message is decoded, and
	// can pass the relay message as it came (field rpdu_hex).
	Raw bool `yaml:"raw" json:"raw"`

	// URL receives the message (webhook) as a form or JSON POST.
	URL string `yaml:"url" json:"url"`
	// TokenFile holds the token sent as Authorization: a bare token goes
	// as "Bearer <token>", a value with its scheme ("Basic ...") as it is.
	TokenFile string `yaml:"token_file" json:"token_file"`
	// Format is form (default) or json.
	Format string `yaml:"format" json:"format"`
	// Fields lists what is sent, in order, as "name" or "name=source":
	// from, to, to_e164, text, text_b64, sip_call_id, cseq, rp_reference,
	// tp_reference, dcs, pid, multipart_reference, multipart_parts,
	// multipart_part, rpdu_hex, tpdu_hex, status_report, served.
	Fields []string `yaml:"fields" json:"fields"`
	// AckCodes are the HTTP statuses after which the message counts as
	// taken and the handset is told so. Default 200.
	AckCodes []int    `yaml:"ack_codes" json:"ack_codes"`
	Timeout  Duration `yaml:"timeout" json:"timeout"`
}

// SMSQueue configures delivery to handsets.
type SMSQueue struct {
	// Retry is the time before each further attempt; the last repeats.
	// A handset registering or freeing memory is tried at once.
	Retry []Duration `yaml:"retry" json:"retry"`
	// Validity is how long a message is kept when its sender set none.
	Validity Duration `yaml:"validity" json:"validity"`
	// MaxParts caps the parts of one message sent through the API.
	MaxParts int `yaml:"max_parts" json:"max_parts"`
	// KeyFile holds a 32-byte key (raw or hex) that seals queued messages
	// on disk (AES-256-GCM).
	KeyFile string `yaml:"key_file" json:"key_file"`
	// ReportTimeout is how long to wait for a handset's RP-ACK once it
	// has taken the MESSAGE.
	ReportTimeout Duration `yaml:"report_timeout" json:"report_timeout"`
	// The settings below are left out of a saved file while unset (zero
	// stands for the default), so that earlier versions still load it.

	// OffNet is what becomes of a handset's message for a number the
	// network knows to be another network's (routing.on_net, or the
	// routing directory): refuse (the default: an RP-ERROR with cause 1 at
	// once, as the server cannot hand messages to other networks) or
	// queue (tried here until it expires, as earlier versions did; only
	// for an on_net list that misses some of the network's numbers).
	OffNet string `yaml:"off_net,omitempty" json:"off_net"`
	// MaxSending is how many handsets the queue sends to at once (default
	// 100, negative for no limit); the rest wait their turn. A handset
	// that has taken its message and has yet to report on it, or has not
	// answered within a few seconds, is waited for without holding up the
	// others, up to ten times as many as this.
	MaxSending int `yaml:"max_sending,omitempty" json:"max_sending"`
	// MaxValidity caps the validity period a handset asks for (default 7
	// days, or validity when that is longer).
	MaxValidity Duration `yaml:"max_validity,omitempty" json:"max_validity"`
	// MaxMessages, MaxPerSender and MaxPerDestination cap the messages
	// waiting: in all (default 50000), from one handset (500) and for one
	// handset (1000); negative for no limit. A message past a cap is
	// refused (RP-Cause 42, congestion; 503 from the API), and a full
	// queue raises the event sms.queue_full. Messages from the API count
	// towards the first and the last; the network's own notices (a
	// voicemail waiting) towards the first only, so that what others send
	// a handset cannot keep them out.
	MaxMessages       int `yaml:"max_messages,omitempty" json:"max_messages"`
	MaxPerSender      int `yaml:"max_per_sender,omitempty" json:"max_per_sender"`
	MaxPerDestination int `yaml:"max_per_destination,omitempty" json:"max_per_destination"`
	// SenderRate is how many messages a minute one handset may give the
	// queue, in bursts of up to as many (default 120; negative for no
	// limit). Past it a message is refused with RP-Cause 42.
	SenderRate int `yaml:"sender_rate,omitempty" json:"sender_rate"`
}

// MaxValidityOrDefault is the longest a message may wait: max_validity, or
// by default 7 days or validity when that is longer.
func (q SMSQueue) MaxValidityOrDefault() time.Duration {
	if q.MaxValidity.Duration != 0 {
		return q.MaxValidity.Duration
	}
	return max(7*24*time.Hour, q.Validity.Duration)
}

// SMSHTTP is the server's HTTP listener.
type SMSHTTP struct {
	// Listen is the address, such as 127.0.0.1:8090. Empty: none.
	Listen string `yaml:"listen" json:"listen"`
	// TokenFile holds the token of the message API (POST /v1/messages),
	// as for routes. Empty: the API is off.
	TokenFile string `yaml:"token_file" json:"token_file"`
}

// SMSDispatch is the delivery interface of a durable SMS service.
type SMSDispatch struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	// TokenFile holds the token the service sends (as for routes).
	TokenFile string `yaml:"token_file" json:"token_file"`
	// Destinations is the expression numbers must match for
	// /internal/durable-mt, PDUDestinations for /internal/durable-mt-pdu
	// (empty: that endpoint is off).
	Destinations    string `yaml:"destinations" json:"destinations"`
	PDUDestinations string `yaml:"pdu_destinations" json:"pdu_destinations"`
	// ResultURL receives each attempt's SIP outcome and the handset's
	// RP-ACK or RP-ERROR; ResultTokenFile holds the token sent.
	ResultURL       string `yaml:"result_url" json:"result_url"`
	ResultTokenFile string `yaml:"result_token_file" json:"result_token_file"`
	// Credential is the one-shot endpoint for messages that must never be
	// resent (/internal/credential-mt).
	Credential SMSCredential `yaml:"credential" json:"credential"`
}

// SMSCredential sends fixed-format messages once, from a service number.
type SMSCredential struct {
	TokenFile    string `yaml:"token_file" json:"token_file"`
	From         string `yaml:"from" json:"from"`
	Destinations string `yaml:"destinations" json:"destinations"`
	// Pattern is the expression a message must match.
	Pattern string `yaml:"pattern" json:"pattern"`
	// Readiness is the text GET /internal/credential-mt/readiness answers.
	Readiness string `yaml:"readiness" json:"readiness"`
}

// SMSFields are the values a webhook route can send.
var SMSFields = []string{"from", "to", "to_e164", "text", "text_b64", "sip_call_id", "cseq", "rp_reference", "tp_reference", "dcs", "pid",
	"multipart_reference", "multipart_parts", "multipart_part", "rpdu_hex", "tpdu_hex", "status_report", "served"}

// SMSFormFields is what a form webhook sends when no fields are given:
// the durable-mo request of kamailio-smsc deployments.
var SMSFormFields = []string{"from", "to", "text_b64", "sip_call_id", "rp_reference", "tp_reference", "dcs", "pid",
	"multipart_reference", "multipart_parts", "multipart_part"}

func (c *Config) applySMSDefaults() {
	s := &c.SMS
	// Defaults that follow other sections are settled once the server is
	// on (Default() runs this before the CSCFs are enabled).
	if s.Attach == "" && s.Enabled {
		s.Attach = "hss"
		if c.SCSCF.Enabled {
			s.Attach = "all"
		}
	}
	if s.Name == "" {
		for _, name := range s.Listeners {
			if l, ok := c.ListenerByName(name); ok {
				if ap, err := netip.ParseAddrPort(l.Address); err == nil {
					host := ap.Addr().String()
					if l.Advertise != "" {
						host = l.Advertise
					}
					if ap.Addr().Is6() && !strings.HasPrefix(host, "[") {
						host = "[" + host + "]"
					}
					s.Name = "sip:" + host + ":" + itoa(int(ap.Port()))
					break
				}
			}
		}
	}
	if s.SCSCF == "" && c.SCSCF.Enabled {
		s.SCSCF = c.SCSCF.Name
	}
	if s.HandsetURI == "" {
		s.HandsetURI = "sip:+{number}@{domain}"
	}
	if s.FromURI == "" {
		s.FromURI = "sip:smsc@{domain}"
	}
	if s.SenderURI == "" {
		s.SenderURI = "sip:{from}@{domain}"
	}
	if s.Server == "" {
		s.Server = "Hyperion SMSC"
	}
	if len(s.Routes) == 0 {
		s.Routes = []SMSRoute{
			{Name: "emergency", To: "^(999|112|911)$", Action: "reject"},
			{Name: "deliver", Action: "deliver"},
		}
	}
	for i := range s.Routes {
		r := &s.Routes[i]
		if r.Name == "" {
			r.Name = "route" + itoa(i+1)
		}
		if r.Action == "reject" && r.Cause == 0 {
			r.Cause = 21
		}
		if r.Action == "webhook" {
			if r.Format == "" {
				r.Format = "form"
			}
			if len(r.AckCodes) == 0 {
				r.AckCodes = []int{200}
			}
			if r.Timeout.Duration == 0 {
				r.Timeout = D(3 * time.Second)
			}
		}
	}
	q := &s.Queue
	if len(q.Retry) == 0 {
		q.Retry = []Duration{D(30 * time.Second), D(2 * time.Minute), D(10 * time.Minute), D(30 * time.Minute), D(time.Hour), D(4 * time.Hour)}
	}
	if q.Validity.Duration == 0 {
		q.Validity = D(72 * time.Hour)
	}
	if q.MaxParts == 0 {
		q.MaxParts = 10
	}
	if q.ReportTimeout.Duration == 0 {
		q.ReportTimeout = D(45 * time.Second)
	}
	// off_net, max_sending, max_validity, max_messages, max_per_sender,
	// max_per_destination and sender_rate keep zero for their defaults,
	// which the SMS server applies, so that a saved file leaves them out.
	if s.Dispatch.Credential.From == "" {
		s.Dispatch.Credential.From = "150"
	}
}

func (c *Config) validateSMS(add func(string, ...any)) {
	s := c.SMS
	if !s.Enabled {
		return
	}
	if s.Attach != "all" && s.Attach != "hss" {
		add("sms.attach must be all or hss")
	}
	if s.Attach == "all" && !c.SCSCF.Enabled {
		add("sms.attach all needs this node's S-CSCF; with another S-CSCF use attach: hss and an iFC naming %s", s.Name)
	}
	if !strings.HasPrefix(s.Name, "sip:") {
		add("sms.name must be a sip: URI such as sip:smsc.%s:5070", c.IMS.Domain)
	}
	if !strings.HasPrefix(s.SCSCF, "sip:") {
		add("sms.scscf must be a sip: URI: the S-CSCF that delivers messages to handsets")
	}
	for _, t := range s.Trusted {
		if _, err := netip.ParsePrefix(t); err != nil {
			if _, err := netip.ParseAddr(t); err != nil {
				add("sms.trusted %q is not an address or prefix", t)
			}
		}
	}
	if !strings.Contains(s.HandsetURI, "{number}") {
		add("sms.handset_uri must contain {number}")
	}
	if s.ServiceCentre != "" && !regexp.MustCompile(`^\+?[0-9]{3,20}$`).MatchString(s.ServiceCentre) {
		add("sms.service_centre must be a number")
	}
	if s.SpecialFrom != "" {
		if _, err := regexp.Compile(s.SpecialFrom); err != nil {
			add("sms.special_from: bad expression %q: %v", s.SpecialFrom, err)
		}
	}
	known := map[string]bool{}
	for _, f := range SMSFields {
		known[f] = true
	}
	for i, r := range s.Routes {
		where := "sms.routes[" + itoa(i) + "] (" + r.Name + ")"
		for _, re := range []string{r.To, r.From} {
			if re != "" {
				if _, err := regexp.Compile(re); err != nil {
					add("%s: bad expression %q: %v", where, re, err)
				}
			}
		}
		switch r.Action {
		case "deliver", "drop":
		case "reject":
			if r.Cause < 1 || r.Cause > 127 {
				add("%s: cause must be an RP-Cause between 1 and 127", where)
			}
		case "webhook":
			if u, err := url.Parse(r.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				add("%s: url must be an http:// or https:// URL", where)
			}
			if r.Format != "form" && r.Format != "json" {
				add("%s: format must be form or json", where)
			}
			if r.Cause < 0 || r.Cause > 127 {
				add("%s: cause must be an RP-Cause between 1 and 127 (or 0)", where)
			}
			for _, f := range r.Fields {
				name, src, ok := strings.Cut(f, "=")
				if !ok {
					src = name
				}
				if name == "" || !known[src] {
					add("%s: unknown field %q (fields: %s)", where, f, strings.Join(SMSFields, ", "))
				}
			}
		default:
			add("%s: action must be deliver, webhook, reject or drop", where)
		}
		if r.Raw && (r.Action != "webhook" && r.Action != "drop" || r.To != "") {
			add("%s: a raw route matches on from alone and posts to a webhook (or drops)", where)
		}
	}
	for _, d := range s.Queue.Retry {
		if d.Duration < time.Second {
			add("sms.queue.retry: each wait must be at least a second")
			break
		}
	}
	if s.Queue.MaxParts < 1 || s.Queue.MaxParts > 255 {
		add("sms.queue.max_parts must be between 1 and 255")
	}
	if s.Queue.OffNet != "" && s.Queue.OffNet != "refuse" && s.Queue.OffNet != "queue" {
		add("sms.queue.off_net must be refuse or queue")
	}
	if s.Queue.MaxValidity.Duration != 0 && s.Queue.MaxValidity.Duration < s.Queue.Validity.Duration {
		add("sms.queue.max_validity must be at least sms.queue.validity")
	}
	if s.HTTP.Listen != "" {
		if _, err := netip.ParseAddrPort(s.HTTP.Listen); err != nil {
			add("sms.http.listen %q must be ip:port", s.HTTP.Listen)
		}
	}
	d := s.Dispatch
	if d.Enabled {
		if s.HTTP.Listen == "" {
			add("sms.dispatch needs sms.http.listen")
		}
		if d.TokenFile == "" {
			add("sms.dispatch.token_file is required: the bearer token the SMS service sends")
		}
		if d.Destinations == "" {
			add("sms.dispatch.destinations is required: the numbers messages may be sent to")
		}
		for _, re := range []string{d.Destinations, d.PDUDestinations, d.Credential.Destinations, d.Credential.Pattern} {
			if re != "" {
				if _, err := regexp.Compile(re); err != nil {
					add("sms.dispatch: bad expression %q: %v", re, err)
				}
			}
		}
		if u, err := url.Parse(d.ResultURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			add("sms.dispatch.result_url must be an http:// or https:// URL")
		}
		if d.Credential.TokenFile != "" && (d.Credential.Destinations == "" || d.Credential.Pattern == "") {
			add("sms.dispatch.credential needs destinations and pattern")
		}
	}
}
