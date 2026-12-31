package config

import (
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// TAS is the telephony application server: the MMTel AS of TS 24.173
// (supplementary services on the ISC interface) with its own media
// resource function for voicemail, announcements and programmable call
// flows, in place of a separate FreeSWITCH or Asterisk.
type TAS struct {
	Enabled   bool     `yaml:"enabled" json:"enabled"`
	Listeners []string `yaml:"listeners" json:"listeners"`
	Aliases   []string `yaml:"aliases" json:"aliases"`
	// Name is the AS address S-CSCFs send to (the iFC ServerName), such as
	// sip:tas.ims.example.org:7060. Default: the first listener.
	Name string `yaml:"name" json:"name"`
	// Attach decides which subscribers use it: "all" (Hyperion's S-CSCF
	// sends every subscriber's calls through it, no HSS change needed) or
	// "hss" (only subscribers whose HSS profile has an iFC naming it, as
	// with any other S-CSCF).
	Attach string `yaml:"attach" json:"attach"`
	// SCSCF receives the calls the TAS makes itself (an IVR connecting a
	// caller, a callback), as originating requests. Default: this node's
	// S-CSCF.
	SCSCF string `yaml:"scscf" json:"scscf"`

	Media     TASMedia        `yaml:"media" json:"media"`
	Voicemail TASVoicemail    `yaml:"voicemail" json:"voicemail"`
	Defaults  ServiceDefaults `yaml:"defaults" json:"defaults"`
	Numbers   []ServiceNumber `yaml:"numbers" json:"numbers"`
	// USSD answers USSD codes sent over IMS (USSI, TS 24.390). Supplementary
	// service codes (*21*number#, #21#, *#43# ...) work without entries.
	USSD []USSDCode `yaml:"ussd" json:"ussd"`
	// PromptsDir holds recorded prompts (<id>.wav) used before speech.
	PromptsDir string `yaml:"prompts_dir" json:"prompts_dir"`
	TTS        TTS    `yaml:"tts" json:"tts"`
	// BuiltinVoice speaks voicemail and the other services with the
	// recordings built into Hyperion (British English) when there is no
	// recorded prompt or synthesiser. On by default; off gives tones.
	BuiltinVoice *bool `yaml:"builtin_voice" json:"builtin_voice"`

	// CLIRPrefix and CLIPPrefix are dialled before a number to withhold or
	// send the caller's number for one call ("141" and "1470" in the UK,
	// "*67" and "*82" in North America).
	CLIRPrefix string `yaml:"clir_prefix" json:"clir_prefix"`
	CLIPPrefix string `yaml:"clip_prefix" json:"clip_prefix"`
	// MaxDiversions stops forwarding loops (TS 24.604 §4.5.2.6.1).
	MaxDiversions int `yaml:"max_diversions" json:"max_diversions"`
	// DiversionHeader also adds the RFC 5806 Diversion header that SIP
	// trunks expect, beside History-Info.
	DiversionHeader *bool `yaml:"diversion_header" json:"diversion_header"`
	// NotifyForwarding tells the caller their call is being forwarded (181).
	NotifyForwarding *bool `yaml:"notify_forwarding" json:"notify_forwarding"`
	// WebhookTimeout bounds each call-control webhook request.
	WebhookTimeout Duration `yaml:"webhook_timeout" json:"webhook_timeout"`
	// Scripts configures the script application: programs that drive a
	// call over their standard input and output, among them FreeSWITCH
	// Lua scripts run unchanged by "hyperion-ims lua".
	Scripts Scripts `yaml:"scripts" json:"scripts"`
	// ConferenceFactory is the URI handsets send ad-hoc conferences to
	// (default sip:mmtel@conf-factory.<domain>, TS 24.605); ConferenceMax
	// caps the parties.
	ConferenceFactory string `yaml:"conference_factory,omitempty" json:"conference_factory"`
	ConferenceMax     int    `yaml:"conference_max" json:"conference_max"`
	// Transfer is network (the TAS carries out its subscribers' REFERs,
	// TS 24.629, whatever the other party supports) or off.
	Transfer string `yaml:"transfer" json:"transfer"`
	// TransferProof says whose REFERs the TAS carries out only with the
	// proof that the served user's own device sent them, which the
	// function the device reached gives: all (the default, also when
	// empty) or accounts. With accounts only Home Voice accounts need it
	// (from the accounts function), and an IMS subscriber's REFER is
	// carried out on its From tag, which the sender writes: the other
	// party of a call, or a carrier that passes REFER, can then transfer
	// the call in the subscriber's name, a new call charged to the
	// subscriber. That is insecure, and logged while it happens; do not
	// set it. A cluster whose other nodes run a version that gives no
	// proof yet needs no setting: a subscriber registered only through
	// such a node's P-CSCF has a REFER without the proof carried out as
	// before (counted and logged), until that node is upgraded.
	TransferProof string `yaml:"transfer_proof,omitempty" json:"transfer_proof,omitempty"`
	// Ringback plays network ringback as early media while the called
	// party rings without its own (TS 24.182).
	Ringback Ringback `yaml:"ringback" json:"ringback"`
	// Sh reaches the HSS (TS 29.328): identities for Ut when the user is
	// not registered at this node, and a copy of every subscriber's
	// services kept as repository data.
	Sh       TASSh            `yaml:"sh" json:"sh"`
	Diameter DiameterIdentity `yaml:"diameter" json:"diameter"`
	// Ut serves XCAP (TS 24.623) and GBA bootstrapping (TS 24.109) so
	// handsets change their own services.
	Ut Ut `yaml:"ut" json:"ut"`
	// LegacySources may send FreeSWITCH-style requests straight to the TAS
	// (vm-<number>, vmcheck-<number>, service numbers) while an existing
	// core is migrated: addresses or CIDRs.
	LegacySources []string `yaml:"legacy_sources,omitempty" json:"legacy_sources"`
	// Rating asks an external rating program before off-net calls
	// (prepaid), and cuts calls off when their allowance runs out.
	Rating Rating `yaml:"rating" json:"rating"`
	// CallCompletion calls a caller back when the subscriber they found
	// busy or unanswered is free (CCBS and CCNR, TS 24.642).
	CallCompletion CallCompletion `yaml:"call_completion" json:"call_completion"`
	// Fax receives faxes into subscribers' fax boxes (fax-only numbers,
	// and faxes reaching voicemail) and sends them from the console and
	// the API, over G.711 or T.38 (needs spandsp and libtiff).
	Fax TASFax `yaml:"fax" json:"fax"`
	// Tones names what subscribers can choose as their alerting tone (the
	// tone callers hear while their phone rings; services' cat, TS
	// 24.182): a WAV file, or one of the built-in tones.
	Tones map[string]string `yaml:"tones,omitempty" json:"tones"`
	// CNAM is where callers' names come from for subscribers with the
	// calling name service (TS 24.196).
	CNAM CNAM `yaml:"cnam,omitempty" json:"cnam"`
	// AOC is the tariff advice of charge is worked out from (TS 24.647).
	AOC AOC `yaml:"aoc,omitempty" json:"aoc"`
	// MCIDCode, dialled after a call, marks that call as malicious for a
	// subscriber with malicious call identification (TS 24.616). BT's
	// code is 1477.
	MCIDCode string `yaml:"mcid_code,omitempty" json:"mcid_code"`
}

// TASFax configures fax.
type TASFax struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	// T38 switches fax calls to T.38 (offering it once a fax call is
	// answered, and accepting it when offered); off keeps them on G.711.
	T38 *bool `yaml:"t38" json:"t38"`
	// ECM uses error correction mode.
	ECM *bool `yaml:"ecm" json:"ecm"`
	// Detect turns a call that voicemail answered into a fax when a fax
	// machine is heard (its calling tone).
	Detect *bool `yaml:"detect" json:"detect"`
	// Ident is the station identifier sent ("" uses the subscriber's
	// number); Header is printed at the top of each page sent.
	Ident  string `yaml:"ident" json:"ident"`
	Header string `yaml:"header" json:"header"`
	// Retries of a fax that could not be sent (busy, no answer, failed)
	// and the wait between them.
	Retries    int      `yaml:"retries" json:"retries"`
	RetryDelay Duration `yaml:"retry_delay" json:"retry_delay"`
	// RetentionDays removes faxes after this many days (0 keeps them).
	RetentionDays int `yaml:"retention_days" json:"retention_days"`
	// Email sends each received fax as a PDF to the address in the
	// subscriber's settings.
	Email FaxEmail `yaml:"email" json:"email"`
}

// FaxEmail is the mail server faxes are sent through.
type FaxEmail struct {
	// SMTP is host:port ("" turns email off). STARTTLS is used when the
	// server offers it.
	SMTP string `yaml:"smtp" json:"smtp"`
	From string `yaml:"from" json:"from"`
	// Username and Password (or PasswordFile) log in, when set.
	Username     string `yaml:"username" json:"username"`
	Password     string `yaml:"password,omitempty" json:"password"`
	PasswordFile string `yaml:"password_file,omitempty" json:"password_file"`
}

// CallCompletion configures completion of communications to busy
// subscriber (CCBS) and on no reply (CCNR) for on-net calls.
type CallCompletion struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	// Offer answers a call that failed busy or unanswered with a short
	// announcement offering the service ("press 5"). Without it callers
	// use *37# after the call, or the offer in the voicemail greeting.
	Offer *bool `yaml:"offer" json:"offer"`
	// Voicemail adds the offer to the voicemail greeting when a call was
	// forwarded there because the subscriber was busy or did not answer.
	Voicemail *bool `yaml:"voicemail" json:"voicemail"`
	// Digit accepts the offer (default 5).
	Digit string `yaml:"digit" json:"digit"`
	// BusyDuration and NoReplyDuration are how long a request waits for
	// the subscriber to become free (CCBS: 45 minutes, CCNR: 3 hours).
	BusyDuration    Duration `yaml:"busy_duration" json:"busy_duration"`
	NoReplyDuration Duration `yaml:"no_reply_duration" json:"no_reply_duration"`
	// RecallTimeout is how long the caller's phone rings for the recall.
	RecallTimeout Duration `yaml:"recall_timeout" json:"recall_timeout"`
	// MaxPerCaller and MaxPerCallee bound the queues (5 each).
	MaxPerCaller int `yaml:"max_per_caller" json:"max_per_caller"`
	MaxPerCallee int `yaml:"max_per_callee" json:"max_per_callee"`
}

// TASSh configures the Sh client.
type TASSh struct {
	Enabled       bool   `yaml:"enabled" json:"enabled"`
	HSSRealm      string `yaml:"hss_realm" json:"hss_realm"`
	HSSHost       string `yaml:"hss_host" json:"hss_host"`
	StoreServices bool   `yaml:"store_services" json:"store_services"`
}

// Ut is the XCAP server with its bootstrapping server function.
type Ut struct {
	// Listen is the HTTP address (empty: off), such as 0.0.0.0:8090.
	Listen string `yaml:"listen" json:"listen"`
	// TLSListen serves the certificate-authenticated NAF only. The BSF
	// remains on Listen, and the names need independent DNS provisioning.
	TLSListen string `yaml:"tls_listen,omitempty" json:"tls_listen,omitempty"`
	TLSCert   string `yaml:"tls_cert,omitempty" json:"tls_cert,omitempty"`
	TLSKey    string `yaml:"tls_key,omitempty" json:"tls_key,omitempty"`
	// BSFHost and NAFHost are the names handsets use: by default
	// bsf.mnc<MNC>.mcc<MCC>.pub.3gppnetwork.org and, for PLMN domains,
	// xcap.ims.mnc<MNC>.mcc<MCC>.pub.3gppnetwork.org.
	BSFHost     string   `yaml:"bsf_host" json:"bsf_host"`
	NAFHost     string   `yaml:"naf_host" json:"naf_host"`
	KeyLifetime Duration `yaml:"key_lifetime" json:"key_lifetime"`
	// TrustedProxies are the reverse proxies (addresses or CIDRs) that pass
	// handsets' requests on to Listen, such as a web server on this host
	// publishing the BSF and XCAP names on port 443. GBA bootstrapping is
	// limited per client address, and for a request from one of these the
	// client is the address the proxy gives in X-Forwarded-For, which it
	// must set or append. Empty: loopback addresses (a list replaces them).
	TrustedProxies []string `yaml:"trusted_proxies,omitempty" json:"trusted_proxies,omitempty"`
}

// Ringback is network early-media ringback.
type Ringback struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	For     string `yaml:"for" json:"for"`   // accounts (calls to SIP accounts) or all
	Tone    string `yaml:"tone" json:"tone"` // tone name (default ringback: UK 400+450 Hz)
}

// Rating is a prepaid rating program: called as
// <command> authorize <owner> <target> <call-id> (answering
// ALLOW<TAB>reservation<TAB>seconds or DENY<TAB>reason) and
// <command> complete <call-id> <seconds>.
type Rating struct {
	// Reserve a settlement slot before authorizing each rated call. Separate
	// limits keep a slow helper from exhausting the node or starving completions.
	// Changes to these limits or durability require a restart.
	MaxAuthorizing    int `yaml:"max_authorizing,omitempty" json:"max_authorizing"`       // default 16
	CompletionWorkers int `yaml:"completion_workers,omitempty" json:"completion_workers"` // default 8
	MaxOutstanding    int `yaml:"max_outstanding,omitempty" json:"max_outstanding"`       // default 65536
	// Requires idempotent complete(UUID, seconds) with exit 0 acknowledging
	// durable receipt. Retries reuse the original UUID and duration.
	DurableCompletion bool `yaml:"durable_completion,omitempty" json:"durable_completion"`
	// Journal the grant UUID before invoking the idempotent external helper.
	// Uncertain reservations hold their slot for offline reconciliation.
	TrackGrants bool `yaml:"track_grants,omitempty" json:"track_grants,omitempty"`

	Command []string `yaml:"command" json:"command"`
	// For is accounts (SIP accounts only, the default), flagged (the
	// accounts marked rated: prepaid ones beside others billed
	// elsewhere) or all.
	For string `yaml:"for" json:"for"`
	// PromptsDir holds <reason>.wav played when a call is refused.
	PromptsDir string `yaml:"prompts_dir" json:"prompts_dir"`
}

// TASMedia is where the application server's own media endpoints live.
type TASMedia struct {
	Address   string   `yaml:"address" json:"address"`
	Advertise string   `yaml:"advertise,omitempty" json:"advertise"`
	PortMin   int      `yaml:"port_min" json:"port_min"`
	PortMax   int      `yaml:"port_max" json:"port_max"`
	Codecs    []string `yaml:"codecs" json:"codecs"` // preference order (empty: wideband first)
	// NATLatch takes a party's media from another address than its SDP
	// gives while nothing comes from that one: for phones behind NAT that
	// send media to the application server directly (SIP accounts with
	// accounts.media none). Whoever reaches the media ports first can then
	// take such a party's stream, so it is off unless set.
	NATLatch bool `yaml:"nat_latch,omitempty" json:"nat_latch,omitempty"`
}

// Scripts configures what call scripts may use.
type Scripts struct {
	// Sounds is where relative file names are looked for, as FreeSWITCH's
	// sound_prefix: "digits/7.wav" is <sounds>/digits/<rate>/7.wav or
	// <sounds>/digits/7.wav.
	Sounds string `yaml:"sounds,omitempty" json:"sounds"`
	// Streams names directories of music (FreeSWITCH local_stream://name):
	// their WAV files play one after another, for ever. A subdirectory
	// named after the call's sample rate (8000, 16000) is preferred.
	Streams map[string]string `yaml:"streams,omitempty" json:"streams"`
	// Radio lists HTTPS MP3 stations scripts may play as shout:// streams.
	Radio []string `yaml:"radio,omitempty" json:"radio,omitempty"`
	// Allow lists the directories scripts may play files from. Empty
	// allows any file the server can read.
	Allow []string `yaml:"allow,omitempty" json:"allow"`
	// Map replaces the start of a file name a script plays: a script
	// that names a directory the server cannot read (its own, under
	// another user) is given the server's copy.
	Map map[string]string `yaml:"map,omitempty" json:"map"`
	// Grace is how long a script may keep running after its call ended
	// (to settle a charge, say) before it is stopped. Default 15s.
	Grace Duration `yaml:"grace,omitempty" json:"grace"`
	// MaxCall ends a script's call after this long. Default 4h.
	MaxCall Duration `yaml:"max_call,omitempty" json:"max_call"`
	// EventSocket stands in for FreeSWITCH's event socket for programs
	// that ask it to place calls ("originate ... &lua(script)"), such as a
	// wake-up call service. Only that command and a few status queries are
	// answered.
	EventSocket EventSocket `yaml:"event_socket,omitempty" json:"event_socket"`
	// MaxRunning is how many script processes may run at once; calls
	// beyond it are answered 503. 0: 64.
	MaxRunning int `yaml:"max_running,omitempty" json:"max_running,omitempty"`
	// Reserve keeps the last of those places for short scripts such as
	// balance lines and star codes: a number one of whose scripts has been
	// running for more than a minute (a music, radio or hold line) does not
	// get them. Calls to a subscriber's own line (incoming entries, such as
	// a business line) and calls placed through the event socket (alarm and
	// ring-back calls) may still use them. 0: an eighth of max_running;
	// -1: none.
	Reserve int `yaml:"reserve,omitempty" json:"reserve,omitempty"`
}

// defaultMaxScripts is how many script processes may run at once when
// tas.scripts.max_running is not set.
const defaultMaxScripts = 64

// Places are the script places in effect: MaxRunning, and how many of
// them Reserve keeps for short scripts.
func (s Scripts) Places() (total, reserve int) {
	total = s.MaxRunning
	if total <= 0 {
		total = defaultMaxScripts
	}
	switch {
	case s.Reserve < 0:
	case s.Reserve == 0:
		reserve = total / 8
	default:
		reserve = min(s.Reserve, total-1)
	}
	return total, reserve
}

// EventSocket is the FreeSWITCH event socket stand-in.
type EventSocket struct {
	Listen string `yaml:"listen,omitempty" json:"listen"` // "127.0.0.1:8021"; empty: off
	// PasswordFile holds the password clients send ("auth <password>"). A
	// FreeSWITCH event_socket.conf.xml is read for its password param.
	PasswordFile string `yaml:"password_file,omitempty" json:"password_file"`
	// Command runs the script an originate names: the program and its
	// first arguments, to which the script and its arguments are added.
	Command []string `yaml:"command,omitempty" json:"command"`
	// Vars are given to those scripts, as for a script number.
	Vars map[string]string `yaml:"vars,omitempty" json:"vars"`
	// CallerID and CallerName present the call when the originate does
	// not say.
	CallerID   string `yaml:"caller_id,omitempty" json:"caller_id"`
	CallerName string `yaml:"caller_name,omitempty" json:"caller_name"`
}

// TASVoicemail configures the voicemail service.
type TASVoicemail struct {
	Enabled     *bool    `yaml:"enabled" json:"enabled"`
	MaxMessage  Duration `yaml:"max_message" json:"max_message"`
	MaxMessages int      `yaml:"max_messages" json:"max_messages"`
	// MWI sends message waiting indications (TS 24.606, RFC 3842).
	MWI *bool `yaml:"mwi" json:"mwi"`
	// RetentionDays removes heard messages after this many days (0 keeps
	// them).
	RetentionDays int `yaml:"retention_days" json:"retention_days"`
	// Text sends a handset a text message when a voicemail is left for
	// it, through this node's SMS server (sms.enabled): for handsets that
	// show no message-waiting indication. Not sent to SIP accounts.
	Text VoicemailText `yaml:"text,omitempty" json:"text"`
}

// VoicemailText is the text message about a new voicemail.
type VoicemailText struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	// From is the sender shown: a number ("121") or a name of up to 11
	// letters and digits.
	From string `yaml:"from,omitempty" json:"from"`
	// Message may use {time} (when it was left, HH:MM), {caller} (who
	// left it, or "a withheld number") and {number} (the access number).
	Message string `yaml:"message,omitempty" json:"message"`
}

// ServiceDefaults are the services a subscriber has until set otherwise.
type ServiceDefaults struct {
	CallWaiting *bool `yaml:"call_waiting" json:"call_waiting"`
	// Voicemail forwards busy, unanswered and unreachable calls to the
	// subscriber's mailbox.
	Voicemail *bool    `yaml:"voicemail" json:"voicemail"`
	NoReply   Duration `yaml:"no_reply" json:"no_reply"` // no-reply timer before forwarding
}

// ServiceNumber is a number answered by an application.
type ServiceNumber struct {
	// Number is the dialled string ("1571", "123"), or a regular expression
	// written re:^1[0-9]{2}$.
	Number string `yaml:"number" json:"number"`
	Name   string `yaml:"name,omitempty" json:"name,omitempty"`
	// From limits the entry to callers whose number (digits, no '+')
	// matches this expression; entries are tried in order, so a number can
	// be answered differently for different callers.
	From string `yaml:"from,omitempty" json:"from,omitempty"`
	// App is voicemail, clock, last-caller, echo, digits, own-number,
	// announcement, tone, reject, webhook or script.
	App  string `yaml:"app" json:"app"`
	URL  string `yaml:"url,omitempty" json:"url,omitempty"`   // webhook
	Text string `yaml:"text,omitempty" json:"text,omitempty"` // announcement
	File string `yaml:"file,omitempty" json:"file,omitempty"` // announcement or tone file
	Tone string `yaml:"tone,omitempty" json:"tone,omitempty"` // tone name
	// Code is the SIP status a reject number answers with: a number, or
	// "$1" for what the number's expression captured (a test line that
	// answers *486 with 486).
	Code string `yaml:"code,omitempty" json:"code,omitempty"`
	// Command is the program a script number runs, with its arguments.
	// "{number}" is the dialled string and "{1}", "{2}" what the number's
	// expression captured.
	Command []string `yaml:"command,omitempty" json:"command,omitempty"`
	// Vars are the script's variables beside the standard ones. Values may
	// use {caller} (digits), {number}, {kind} (mobile or voice: a SIP
	// account), {access} (ipv4, ipv6), {uuid} and {kind:mobile=A,voice=B}.
	Vars map[string]string `yaml:"vars,omitempty" json:"vars,omitempty"`
	// Incoming makes the number a subscriber's own: the application takes
	// the calls made TO that subscriber (a welcome and queue before the
	// phones ring) instead of calls dialling a service. The application's
	// own call to the number rings the phones.
	Incoming bool `yaml:"incoming,omitempty" json:"incoming,omitempty"`
	// MaxRunning caps how many scripts this entry runs at once, within
	// tas.scripts.max_running: for a music or radio line that should not
	// fill the places the other numbers need. 0: no cap of its own.
	MaxRunning int `yaml:"max_running,omitempty" json:"max_running,omitempty"`
}

// USSDCode is a USSD string answered by a service.
type USSDCode struct {
	// Code is the string ("*#100#") or a regular expression (re:...).
	Code string `yaml:"code" json:"code"`
	Name string `yaml:"name,omitempty" json:"name,omitempty"`
	// App is my-number, subscriber-menu, voicemail-status, call-settings,
	// text, command (a local program printing the
	// answer) or webhook (a menu: {"text": ..., "end": true|false}).
	App     string   `yaml:"app" json:"app"`
	Text    string   `yaml:"text,omitempty" json:"text,omitempty"`
	URL     string   `yaml:"url,omitempty" json:"url,omitempty"`
	Command []string `yaml:"command,omitempty" json:"command,omitempty"`
}

// TTS is the speech synthesiser prompts fall back to: an HTTP service or a
// local command that writes a WAV file.
type TTS struct {
	// URL is called with GET, {text} and {voice} replaced (URL-escaped), or
	// with POST and Body. It must answer with a WAV file.
	URL    string `yaml:"url" json:"url"`
	Method string `yaml:"method,omitempty" json:"method"` // GET (default) or POST
	// Body is sent with POST as JSON, {text} and {voice} replaced by JSON
	// strings: {"text": {text}, "voice": {voice}}.
	Body string `yaml:"body,omitempty" json:"body"`
	// Command runs instead of URL: the program and its arguments, with
	// {text}, {voice} and {out} (the WAV file to write) replaced. No shell
	// is involved.
	Command []string `yaml:"command,omitempty" json:"command"`
	Voice   string   `yaml:"voice" json:"voice"`
	Timeout Duration `yaml:"timeout" json:"timeout"`
}

// TASApps lists the built-in applications.
var TASApps = []string{"voicemail", "clock", "last-caller", "echo", "digits", "own-number", "announcement", "tone", "reject", "webhook", "script"}

// On reports a switch that defaults to on once ApplyDefaults has run.
func On(b *bool) bool { return b != nil && *b }

func defaultOn(b **bool) {
	if *b == nil {
		v := true
		*b = &v
	}
}

func (c *Config) applyTASDefaults() {
	t := &c.TAS
	for _, b := range []**bool{&t.DiversionHeader, &t.NotifyForwarding, &t.Voicemail.Enabled, &t.Voicemail.MWI, &t.Defaults.CallWaiting, &t.Defaults.Voicemail, &t.BuiltinVoice} {
		defaultOn(b)
	}
	if t.Attach == "" {
		t.Attach = "all"
	}
	if t.Name == "" {
		for _, name := range t.Listeners {
			if l, ok := c.ListenerByName(name); ok {
				if ap, err := netip.ParseAddrPort(l.Address); err == nil {
					host := ap.Addr().String()
					if l.Advertise != "" {
						host = l.Advertise
					}
					if ap.Addr().Is6() && !strings.HasPrefix(host, "[") {
						host = "[" + host + "]"
					}
					t.Name = "sip:" + host + ":" + itoa(int(ap.Port()))
					break
				}
			}
		}
	}
	if t.SCSCF == "" && c.SCSCF.Enabled {
		t.SCSCF = c.SCSCF.Name
	}
	if t.Media.Address == "" {
		t.Media.Address = c.Media.Builtin.Address
	}
	if t.Media.Address == "" {
		for _, name := range t.Listeners {
			if l, ok := c.ListenerByName(name); ok {
				if ap, err := netip.ParseAddrPort(l.Address); err == nil {
					t.Media.Address = ap.Addr().String()
					break
				}
			}
		}
	}
	if t.Media.PortMin == 0 {
		t.Media.PortMin = 40000
	}
	if t.Media.PortMax == 0 {
		t.Media.PortMax = 40999
	}
	if t.Voicemail.MaxMessage.Duration == 0 {
		t.Voicemail.MaxMessage = D(3 * time.Minute)
	}
	if t.Voicemail.MaxMessages == 0 {
		t.Voicemail.MaxMessages = 100
	}
	if t.Defaults.NoReply.Duration == 0 {
		t.Defaults.NoReply = D(20 * time.Second)
	}
	if t.MaxDiversions == 0 {
		t.MaxDiversions = 5
	}
	if t.WebhookTimeout.Duration == 0 {
		t.WebhookTimeout = D(5 * time.Second)
	}
	if t.Voicemail.Text.From == "" {
		t.Voicemail.Text.From = "Voicemail"
	}
	if t.Voicemail.Text.Message == "" {
		t.Voicemail.Text.Message = "You have a new voicemail, left at {time} by {caller}. Call {number} to listen."
	}
	if t.Scripts.Grace.Duration == 0 {
		t.Scripts.Grace = D(15 * time.Second)
	}
	if t.Scripts.MaxCall.Duration == 0 {
		t.Scripts.MaxCall = D(4 * time.Hour)
	}
	if t.Diameter.OriginHost == "" && c.IMS.Domain != "" {
		t.Diameter.OriginHost = "tas." + c.IMS.Domain
	}
	if t.Diameter.OriginRealm == "" {
		t.Diameter.OriginRealm = c.IMS.Domain
	}
	if t.Sh.HSSRealm == "" {
		t.Sh.HSSRealm = c.IMS.Domain
	}
	if t.Ut.BSFHost == "" {
		mnc := c.IMS.MNC
		for len(mnc) < 3 && mnc != "" {
			mnc = "0" + mnc
		}
		t.Ut.BSFHost = "bsf.mnc" + mnc + ".mcc" + c.IMS.MCC + ".pub.3gppnetwork.org"
	}
	if t.Ut.NAFHost == "" {
		realm := c.IMS.Domain
		if strings.HasPrefix(realm, "ims.mnc") && strings.HasSuffix(realm, ".3gppnetwork.org") &&
			!strings.HasSuffix(realm, ".pub.3gppnetwork.org") {
			realm = strings.TrimSuffix(realm, ".3gppnetwork.org") + ".pub.3gppnetwork.org"
		}
		t.Ut.NAFHost = "xcap." + realm
	}
	if t.Ut.KeyLifetime.Duration == 0 {
		t.Ut.KeyLifetime = D(24 * time.Hour)
	}
	if t.ConferenceMax == 0 {
		t.ConferenceMax = 6
	}
	if t.Transfer == "" {
		t.Transfer = "network"
	}
	if t.Ringback.For == "" {
		t.Ringback.For = "accounts"
	}
	if t.Rating.MaxAuthorizing == 0 {
		t.Rating.MaxAuthorizing = 16
	}
	if t.Rating.CompletionWorkers == 0 {
		t.Rating.CompletionWorkers = 8
	}
	if t.Rating.MaxOutstanding == 0 {
		t.Rating.MaxOutstanding = 65536
	}
	if t.Rating.For == "" {
		t.Rating.For = "accounts"
	}
	if t.TTS.Timeout.Duration == 0 {
		t.TTS.Timeout = D(10 * time.Second)
	}
	fx := &t.Fax
	defaultOn(&fx.T38)
	defaultOn(&fx.ECM)
	defaultOn(&fx.Detect)
	if fx.Retries == 0 {
		fx.Retries = 2
	}
	if fx.RetryDelay.Duration == 0 {
		fx.RetryDelay = D(2 * time.Minute)
	}
	cc := &t.CallCompletion
	defaultOn(&cc.Offer)
	defaultOn(&cc.Voicemail)
	if cc.Digit == "" {
		cc.Digit = "5"
	}
	if cc.BusyDuration.Duration == 0 {
		cc.BusyDuration = D(45 * time.Minute)
	}
	if cc.NoReplyDuration.Duration == 0 {
		cc.NoReplyDuration = D(3 * time.Hour)
	}
	if cc.RecallTimeout.Duration == 0 {
		cc.RecallTimeout = D(20 * time.Second)
	}
	if cc.MaxPerCaller == 0 {
		cc.MaxPerCaller = 5
	}
	if cc.MaxPerCallee == 0 {
		cc.MaxPerCallee = 5
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

var dialRe = regexp.MustCompile(`^[0-9*#+]{1,32}$`)

// The values of tas.transfer_proof (TAS.TransferProof); empty is
// TransferProofAll.
const (
	TransferProofAll      = "all"
	TransferProofAccounts = "accounts"
)

func (c *Config) validateTAS(add func(string, ...any)) {
	t := c.TAS
	if !t.Enabled {
		return
	}
	switch t.TransferProof {
	case "", TransferProofAll, TransferProofAccounts:
	default:
		add("tas.transfer_proof must be all or accounts")
	}
	u := t.Ut
	if u.TLSListen != "" || u.TLSCert != "" || u.TLSKey != "" {
		if u.TLSListen == "" || u.TLSCert == "" || u.TLSKey == "" {
			add("tas.ut TLS requires tls_listen, tls_cert and tls_key")
		} else if _, _, err := net.SplitHostPort(u.TLSListen); err != nil || u.TLSListen == u.Listen {
			add("tas.ut.tls_listen must be a separate host:port")
		}
		if u.NAFHost == "" || strings.ContainsAny(u.NAFHost, ":/[]@*") || net.ParseIP(u.NAFHost) != nil {
			add("tas.ut.naf_host must be the NAF's DNS name for TLS")
		}
	}
	for _, p := range u.TrustedProxies {
		if pfx, err := ParsePrefix(p); err != nil {
			add("tas.ut.trusted_proxies: %q is not an address or CIDR", p)
		} else if pfx.Bits() == 0 {
			add("tas.ut.trusted_proxies: %q would let every client name its own address", p)
		}
	}
	if t.Attach != "all" && t.Attach != "hss" {
		add("tas.attach must be all or hss")
	}
	if t.Attach == "all" && !c.SCSCF.Enabled {
		add("tas.attach all needs this node's S-CSCF; with another S-CSCF use attach: hss and an iFC naming %s", t.Name)
	}
	if !strings.HasPrefix(t.Name, "sip:") {
		add("tas.name must be a sip: URI such as sip:tas.%s:7060", c.IMS.Domain)
	}
	if t.SCSCF != "" && !strings.HasPrefix(t.SCSCF, "sip:") {
		add("tas.scscf must be a sip: URI")
	}
	if _, err := netip.ParseAddr(t.Media.Address); err != nil {
		add("tas.media.address %q is not an IP address", t.Media.Address)
	} else if a, _ := netip.ParseAddr(t.Media.Address); a.IsUnspecified() && t.Media.Advertise == "" {
		add("tas.media listens on every address: set advertise to the address handsets should send media to")
	}
	if t.Media.Advertise != "" {
		if _, err := netip.ParseAddr(t.Media.Advertise); err != nil {
			add("tas.media.advertise %q is not an IP address", t.Media.Advertise)
		}
	}
	if t.Media.PortMin < 1024 || t.Media.PortMax > 65535 || t.Media.PortMax-t.Media.PortMin < 3 {
		add("tas.media ports must lie between 1024 and 65535 with room for at least two calls")
	}
	b := c.Media.Builtin
	if (c.PCSCF.Media == "builtin" || c.SCSCF.Media == "builtin") && t.Media.Address == b.Address &&
		t.Media.PortMin <= b.PortMax && b.PortMin <= t.Media.PortMax {
		add("tas.media ports %d-%d overlap the relay's %d-%d on the same address", t.Media.PortMin, t.Media.PortMax, b.PortMin, b.PortMax)
	}
	seen := map[string]bool{}
	for i, n := range t.Numbers {
		where := "tas.numbers[" + itoa(i) + "]"
		if re, ok := strings.CutPrefix(n.Number, "re:"); ok {
			if _, err := regexp.Compile(re); err != nil {
				add("%s: bad expression %q: %v", where, re, err)
			}
		} else if !dialRe.MatchString(n.Number) {
			add("%s: number %q must be digits, * # or +, or re:<expression>", where, n.Number)
		}
		key := n.Number
		if n.Incoming {
			key += " (incoming)"
		}
		if n.From != "" {
			key += " from " + n.From
			if _, err := regexp.Compile(n.From); err != nil {
				add("%s: bad from expression %q: %v", where, n.From, err)
			}
		}
		if seen[key] {
			add("%s: number %s is listed twice", where, key)
		}
		seen[key] = true
		if n.Incoming && strings.HasPrefix(n.Number, "re:") {
			add("%s: an incoming number is one subscriber's number, not an expression", where)
		}
		known := false
		for _, a := range TASApps {
			known = known || a == n.App
		}
		if !known {
			add("%s: app must be one of %s", where, strings.Join(TASApps, ", "))
		}
		switch n.App {
		case "webhook":
			if u, err := url.Parse(n.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				add("%s: webhook needs an http(s) url", where)
			}
		case "announcement":
			if n.Text == "" && n.File == "" && n.Tone == "" {
				add("%s: announcement needs text, file or tone", where)
			}
		case "script":
			if len(n.Command) == 0 || n.Command[0] == "" {
				add("%s: script needs a command", where)
			}
		case "reject":
			if code, err := strconv.Atoi(n.Code); n.Code != "" && !strings.Contains(n.Code, "$") && (err != nil || code < 400 || code > 699) {
				add("%s: reject code %q must be a SIP status from 400 to 699, or $1", where, n.Code)
			}
		case "voicemail":
			if !On(t.Voicemail.Enabled) {
				add("%s: voicemail access number while tas.voicemail is disabled", where)
			}
		}
		if n.MaxRunning < 0 || (n.MaxRunning > 0 && n.App != "script") {
			add("%s: max_running is how many scripts a script number runs at once (0: no cap of its own)", where)
		}
	}
	if s := t.Scripts; s.Reserve < -1 {
		add("tas.scripts.reserve must be -1 (none), 0 (an eighth of max_running) or a number of places")
	} else if total, _ := s.Places(); s.Reserve >= total {
		add("tas.scripts.reserve must be less than max_running (%d)", total)
	}
	if es := t.Scripts.EventSocket; es.Listen != "" {
		if ap, err := netip.ParseAddrPort(es.Listen); err != nil {
			add("tas.scripts.event_socket.listen %q is not address:port", es.Listen)
		} else if !ap.Addr().IsLoopback() {
			add("tas.scripts.event_socket.listen must be a loopback address: whoever reaches it can place calls")
		}
		if es.PasswordFile == "" {
			add("tas.scripts.event_socket needs a password_file")
		}
		if len(es.Command) == 0 {
			add("tas.scripts.event_socket needs the command that runs the scripts")
		}
	}
	if cc := t.CallCompletion; cc.Enabled {
		if len(cc.Digit) != 1 || !strings.Contains("0123456789*#", cc.Digit) {
			add("tas.call_completion.digit must be one key: 0-9, * or #")
		}
		if cc.BusyDuration.Duration < time.Minute || cc.BusyDuration.Duration > 24*time.Hour ||
			cc.NoReplyDuration.Duration < time.Minute || cc.NoReplyDuration.Duration > 24*time.Hour {
			add("tas.call_completion durations must be between 1 minute and 24 hours")
		}
		if cc.RecallTimeout.Duration < 5*time.Second || cc.RecallTimeout.Duration > 2*time.Minute {
			add("tas.call_completion.recall_timeout must be between 5 s and 2 minutes")
		}
	}
	if fx := t.Fax; fx.Enabled {
		if len(fx.Ident) > 20 {
			add("tas.fax.ident must be at most 20 characters")
		}
		if fx.Retries < 0 || fx.Retries > 10 {
			add("tas.fax.retries must be between 0 and 10")
		}
		if e := fx.Email; e.SMTP != "" {
			if _, _, err := net.SplitHostPort(e.SMTP); err != nil {
				add("tas.fax.email.smtp must be host:port")
			}
			if !strings.Contains(e.From, "@") {
				add("tas.fax.email.from must be an email address")
			}
		}
	}
	ussdRe := regexp.MustCompile(`^[0-9*#]{2,32}$`)
	for i, c := range t.USSD {
		where := "tas.ussd[" + itoa(i) + "]"
		if re, ok := strings.CutPrefix(c.Code, "re:"); ok {
			if _, err := regexp.Compile(re); err != nil {
				add("%s: bad expression %q: %v", where, re, err)
			}
		} else if !ussdRe.MatchString(c.Code) {
			add("%s: code %q must be digits, * and #, or re:<expression>", where, c.Code)
		}
		switch c.App {
		case "my-number", "subscriber-menu", "voicemail-status", "call-settings":
		case "text":
			if c.Text == "" {
				add("%s: text needs text", where)
			}
		case "command":
			if len(c.Command) == 0 {
				add("%s: command needs the program and its arguments", where)
			}
		case "webhook":
			if u, err := url.Parse(c.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				add("%s: webhook needs an http(s) url", where)
			}
		default:
			add("%s: app must be my-number, subscriber-menu, voicemail-status, call-settings, text, command or webhook", where)
		}
	}
	if t.TTS.URL != "" {
		if u, err := url.Parse(t.TTS.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			add("tas.tts.url must be an http(s) URL")
		} else if m := strings.ToUpper(t.TTS.Method); m != "" && m != "GET" && m != "POST" {
			add("tas.tts.method must be GET or POST")
		} else if m == "POST" && !strings.Contains(t.TTS.Body, "{text}") {
			add("tas.tts.body must contain {text} with POST")
		} else if m != "POST" && !strings.Contains(t.TTS.URL, "{text}") {
			add("tas.tts.url must contain {text} (or use method POST with a body)")
		}
	}
	if len(t.TTS.Command) > 0 && !strings.Contains(strings.Join(t.TTS.Command, " "), "{out}") {
		add("tas.tts.command must write to {out}")
	}
	for _, p := range []struct{ name, v string }{{"clir_prefix", t.CLIRPrefix}, {"clip_prefix", t.CLIPPrefix}} {
		if p.v != "" && !dialRe.MatchString(p.v) {
			add("tas.%s must be digits, * or #", p.name)
		}
	}
	if t.Rating.MaxAuthorizing < 1 || t.Rating.MaxAuthorizing > 1024 {
		add("tas.rating.max_authorizing must be between 1 and 1024")
	}
	if t.Rating.CompletionWorkers < 1 || t.Rating.CompletionWorkers > 1024 {
		add("tas.rating.completion_workers must be between 1 and 1024")
	}
	if t.Rating.MaxOutstanding < 1 || t.Rating.MaxOutstanding > 1000000 {
		add("tas.rating.max_outstanding must be between 1 and 1000000")
	}
	if t.Rating.TrackGrants && !t.Rating.DurableCompletion {
		add("tas.rating.track_grants requires durable_completion")
	}
	if (t.Rating.DurableCompletion || t.Rating.For == "flagged" || t.Rating.For == "all") && len(t.Rating.Command) == 0 {
		add("tas.rating.command is required for durable completion, flagged or all rating")
	}
	if t.Rating.For != "accounts" && t.Rating.For != "all" && t.Rating.For != "flagged" {
		add("tas.rating.for must be accounts, flagged or all")
	}
	if t.MaxDiversions < 1 || t.MaxDiversions > 20 {
		add("tas.max_diversions must be between 1 and 20")
	}
	if t.Defaults.NoReply.Duration < 5*time.Second || t.Defaults.NoReply.Duration > 180*time.Second {
		add("tas.defaults.no_reply must be between 5s and 180s")
	}
	if c.Routing.Voicemail.Enabled && On(t.Voicemail.Enabled) && t.Attach == "all" {
		add("routing.voicemail sends calls to an external voicemail platform while the TAS has its own; disable one of them")
	}
}

// CNAM is the source of callers' names.
type CNAM struct {
	// Names are fixed entries: number in E.164 without '+' to name.
	Names map[string]string `yaml:"names,omitempty" json:"names"`
	// URL is asked for other numbers: GET <url>?number=<E.164 without '+'>,
	// answering the name as text or as {"name": "..."}; anything but 200
	// means no name. Timeout defaults to a second.
	URL     string   `yaml:"url,omitempty" json:"url"`
	Timeout Duration `yaml:"timeout,omitempty" json:"timeout"`
}

// AOC is the tariff for advice of charge.
type AOC struct {
	Currency string `yaml:"currency,omitempty" json:"currency"` // ISO 4217 (default GBP)
	// Interval is how often the cost so far is sent during a call (30s).
	Interval Duration  `yaml:"interval,omitempty" json:"interval"`
	Rates    []AOCRate `yaml:"rates,omitempty" json:"rates"`
}

// AOCRate prices calls to numbers with a prefix (the longest match wins;
// an empty prefix matches every number).
type AOCRate struct {
	Prefix    string  `yaml:"prefix" json:"prefix"` // of the number in E.164 without '+'
	PerMinute float64 `yaml:"per_minute" json:"per_minute"`
	Setup     float64 `yaml:"setup,omitempty" json:"setup"`
}
