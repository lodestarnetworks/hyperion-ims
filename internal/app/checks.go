package app

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
)

// CodecInstallHint is how to add the codec libraries on Debian and Ubuntu.
const CodecInstallHint = "sudo apt install libopencore-amrnb0 libopencore-amrwb0 libvo-amrwbenc0 libbcg729-0 libopus0"

// Check is one item of the console's getting-started list: what works,
// and for what does not, what to do about it.
type Check struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status string `json:"status"` // ok | warn | fail | todo
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
}

// demoDomain is the example network of the default configuration.
const demoDomain = "ims.mnc070.mcc999.3gppnetwork.org"

// Checks walks a new operator from installation to the first call.
func (a *App) Checks() []Check {
	cfg := a.Env.Cfg()
	var out []Check
	add := func(c Check) { out = append(out, c) }

	if a.float != nil && a.float.permit != nil {
		add(a.float.permit.check())
	}
	if strings.EqualFold(cfg.IMS.Domain, demoDomain) {
		add(Check{ID: "network", Title: "Your network", Status: "warn", Detail: "Still the example network (MCC 999, MNC 70).",
			Hint: "Set your MCC, MNC and IMS domain under Network, or run: hyperion-ims setup"})
	} else {
		add(Check{ID: "network", Title: "Your network", Status: "ok", Detail: "IMS domain " + cfg.IMS.Domain})
	}

	nodes := a.DiameterNodes()
	peerWith := func(fn, app string) (string, bool) {
		n := nodes[fn]
		if n == nil {
			return "", false
		}
		for _, p := range n.Peers() {
			if p.State == "open" && slices.ContainsFunc(p.Applications, func(s string) bool { return strings.EqualFold(s, app) }) {
				return p.Host, true
			}
		}
		return "", false
	}
	if cfg.ICSCF.Enabled || cfg.SCSCF.Enabled {
		fn := "scscf"
		if !cfg.SCSCF.Enabled {
			fn = "icscf"
		}
		if host, ok := peerWith(fn, "Cx"); ok {
			add(Check{ID: "hss", Title: "HSS", Status: "ok", Detail: "Connected to " + host + " (Cx): subscribers, keys and service profiles come from it."})
		} else {
			add(Check{ID: "hss", Title: "HSS", Status: "fail", Detail: "No HSS connected over Cx.",
				Hint: fmt.Sprintf("Under Network → Diameter, give the HSS address and realm. The HSS must accept this node as %s in realm %s.", cfg.SCSCF.Diameter.OriginHost, cfg.SCSCF.Diameter.OriginRealm)})
		}
	}
	policy := cfg.PCSCF.Rx
	if cfg.PCSCF.Enabled && policy.Enabled && (strings.EqualFold(policy.Interface, "n5") || policy.Mixed()) {
		id := "pcrf"
		if policy.Mixed() {
			id = "pcf"
		}
		switch {
		case cfg.PCSCF.Rx.PCF == "" && cfg.PCSCF.Rx.BSF == "":
			add(Check{ID: id, Title: "PCF (VoNR QoS)", Status: "fail", Detail: "N5 is chosen but neither a PCF nor a BSF is set.",
				Hint: "Set pcscf.rx.pcf to the PCF's address (http://pcf:7777), or pcscf.rx.bsf to find each UE's PCF."})
		case cfg.PCSCF.Rx.NotifyURI == "" || cfg.PCSCF.Rx.NotifyListen == "":
			add(Check{ID: id, Title: "PCF (VoNR QoS)", Status: "warn", Detail: "N5 notifications have nowhere to arrive: lost bearers will not end calls.",
				Hint: "Set pcscf.rx.notify_listen (this node's HTTP/2 listener) and pcscf.rx.notify_uri (the address the PCF reaches it at)."})
		default:
			pcf := cfg.PCSCF.Rx.PCF
			if pcf == "" {
				pcf = "the PCF the BSF names for each UE"
			}
			add(Check{ID: id, Title: "PCF (VoNR QoS)", Status: "ok", Detail: "Calls ask " + pcf + " for QoS over N5 (TS 29.514)."})
		}
	}
	if cfg.PCSCF.Enabled && policy.Enabled && !strings.EqualFold(policy.Interface, "n5") {
		if host, ok := peerWith("pcscf", "Rx"); ok {
			add(Check{ID: "pcrf", Title: "PCRF (VoLTE QoS)", Status: "ok", Detail: "Connected to " + host + " (Rx): calls get a dedicated voice bearer."})
		} else {
			add(Check{ID: "pcrf", Title: "PCRF (VoLTE QoS)", Status: "warn", Detail: "No PCRF connected over Rx. Calls still work, on the default bearer.",
				Hint: "Add the PCRF as a Diameter peer with the Rx application (Hyperion HSS and PyHSS are PCRFs too), or switch QoS off under CSCFs → P-CSCF."})
		}
	}

	if cfg.PCSCF.Enabled {
		local := localAddrs()
		var addrs []string
		loopbackOnly, missing := true, ""
		a.mu.Lock()
		for _, name := range cfg.PCSCF.Listeners {
			ol := a.listeners[name]
			if ol == nil {
				continue
			}
			ap := ol.l.LocalAddr()
			addrs = append(addrs, strings.ToLower(ol.cfg.Proto)+" "+ap.String())
			ip := ap.Addr().Unmap()
			if !ip.IsLoopback() {
				loopbackOnly = false
			}
			if !ip.IsUnspecified() && !ip.IsLoopback() && !local[ip] { // all of 127/8 is local
				missing = ip.String()
			}
		}
		a.mu.Unlock()
		switch {
		case len(addrs) == 0:
			add(Check{ID: "pcscf", Title: "P-CSCF address", Status: "fail", Detail: "The P-CSCF has no listener.", Hint: "Give the P-CSCF a listener under Network → Listeners."})
		case missing != "":
			add(Check{ID: "pcscf", Title: "P-CSCF address", Status: "fail", Detail: missing + " is not an address of this machine.", Hint: "Use one of this machine's addresses for the P-CSCF listeners."})
		case loopbackOnly:
			add(Check{ID: "pcscf", Title: "P-CSCF address", Status: "warn", Detail: "The P-CSCF only listens on loopback (" + strings.Join(addrs, ", ") + "): phones cannot reach it.",
				Hint: "Listen on the address your packet core gives phones as their P-CSCF."})
		default:
			add(Check{ID: "pcscf", Title: "P-CSCF address", Status: "ok", Detail: "Phones reach the P-CSCF on " + strings.Join(addrs, ", ") + ".",
				Hint: "Your packet core must hand phones this address as their P-CSCF (Open5GS: smf.yaml, p-cscf)."})
		}

		switch cfg.PCSCF.Media {
		case "builtin":
			if r := a.relay.Load(); r != nil {
				add(Check{ID: "media", Title: "Media relay", Status: "ok", Detail: fmt.Sprintf("Built-in relay on %s, %d of %d port pairs free.",
					cfg.Media.Builtin.Address, r.FreePorts(), r.PortPairs())})
			} else {
				add(Check{ID: "media", Title: "Media relay", Status: "fail", Detail: "The built-in relay is not running.", Hint: "Set its address under Media & timers."})
			}
		case "rtpengine":
			if a.Env.Anchor("rtpengine") != nil {
				add(Check{ID: "media", Title: "Media relay", Status: "ok", Detail: "rtpengine at " + cfg.Media.RTPEngine.Address + "."})
			} else {
				add(Check{ID: "media", Title: "Media relay", Status: "fail", Detail: "rtpengine is not reachable.", Hint: "Or switch to the built-in relay: nothing else to install."})
			}
		default:
			add(Check{ID: "media", Title: "Media relay", Status: "warn", Detail: "Media is not anchored: phones send audio straight to each other.",
				Hint: "Most packet cores only let phones reach the IMS: turn on the built-in relay under CSCFs → P-CSCF."})
		}

		if cfg.PCSCF.Media == "builtin" {
			var names []string
			for _, c := range codec.Available() {
				names = append(names, c.Name)
			}
			missing := codec.Missing()
			if _, amr := missing["AMR"]; amr || missing["AMR-WB"] != "" {
				add(Check{ID: "codecs", Title: "Transcoding", Status: "warn", Detail: "Transcodes " + strings.Join(names, ", ") + ". Without AMR and AMR-WB, VoLTE phones cannot be transcoded to carriers that only take G.711.",
					Hint: "Install the codec libraries: " + CodecInstallHint})
			} else if cfg.Accounts.Enabled && !cfg.PCSCF.Transcode && !(cfg.Accounts.Media == "builtin" && cfg.Accounts.Transcode) &&
				!config.On(cfg.Media.Builtin.CodecFallback) {
				// Desk phones offer G.722 and G.711, handsets take AMR-WB
				// and AMR: with nothing set to translate, each refuses
				// the other's call.
				add(Check{ID: "codecs", Title: "Transcoding", Status: "warn", Detail: "Transcodes " + strings.Join(names, ", ") +
					", but not between SIP accounts' phones and handsets: they have no codec in common, and the called phone refuses the call (488).",
					Hint: "Set media.builtin.codec_fallback back to true (its default)."})
			} else {
				add(Check{ID: "codecs", Title: "Transcoding", Status: "ok", Detail: "Transcodes " + strings.Join(names, ", ") + "."})
			}
		}

		if a.edge != nil && a.Cluster != nil {
			members := a.Cluster.Members()
			add(a.edge.check(members))
			if r := a.edge.restart; r != nil {
				add(r.check(members))
			}
		}

		switch {
		case !cfg.PCSCF.IPsec.Enabled:
			add(Check{ID: "ipsec", Title: "IPsec", Status: "warn", Detail: "Off: phones that insist on IPsec (sec-agree) will not register.", Hint: "Turn it on under CSCFs → P-CSCF."})
		case a.IPsec == nil || a.IPsec.Disabled:
			add(Check{ID: "ipsec", Title: "IPsec", Status: "fail", Detail: "On, but this process cannot install security associations.",
				Hint: "Run Hyperion IMS as root, or with the CAP_NET_ADMIN capability (the systemd unit does)."})
		default:
			add(Check{ID: "ipsec", Title: "IPsec", Status: "ok", Detail: "Security associations are installed for each phone (TS 33.203)."})
		}
	}

	switch {
	case !cfg.TAS.Enabled:
		add(Check{ID: "tas", Title: "Telephony services", Status: "warn", Detail: "The application server is off: no voicemail, call forwarding, barring or caller ID privacy.",
			Hint: "Turn it on under Services (one switch serves every subscriber), or run: hyperion-ims setup"})
	case a.T == nil || a.T.Media() == nil:
		add(Check{ID: "tas", Title: "Telephony services", Status: "fail", Detail: "The application server has no media endpoints.",
			Hint: "Set tas.media.address to an address of this machine that phones (or the relay) can reach."})
	case !a.T.Voice.CanSpeak() && cfg.TAS.PromptsDir == "":
		who := "every subscriber"
		if cfg.TAS.Attach == "hss" {
			who = "subscribers whose HSS profile has an iFC naming " + cfg.TAS.Name
		}
		add(Check{ID: "tas", Title: "Telephony services", Status: "warn", Detail: "Voicemail, forwarding, barring, call waiting and privacy serve " + who + ", but prompts are only tones: there is no speech synthesiser.",
			Hint: "sudo apt install espeak-ng, then set tas.tts.command to [espeak-ng, -v, en-gb, -w, \"{out}\", \"{text}\"] (or point tas.tts.url at a TTS service, or record prompts into tas.prompts_dir)."})
	default:
		who := "every subscriber"
		if cfg.TAS.Attach == "hss" {
			who = "subscribers with an iFC naming " + cfg.TAS.Name
		}
		add(Check{ID: "tas", Title: "Telephony services", Status: "ok", Detail: "Voicemail, forwarding, barring, call waiting and privacy serve " + who + "."})
	}
	// Emergency calls from SIP accounts (Home Voice): a legal duty. Handsets
	// place theirs on another network.
	if cfg.Accounts.Enabled && cfg.SCSCF.Enabled {
		var ok []string
		for _, id := range cfg.Emergency.Trunks {
			if t := cfg.Trunk(id); t != nil && t.Enabled {
				ok = append(ok, t.Name)
			}
		}
		hasRules := false
		for _, r := range cfg.Routing.Rules {
			hasRules = hasRules || r.Enabled && r.Match.Emergency != nil && *r.Match.Emergency && r.Action == "route"
		}
		switch {
		case len(ok) > 0:
			add(Check{ID: "emergency", Title: "Emergency calls", Status: "ok", Detail: "SIP accounts' emergency calls (" + strings.Join(cfg.Emergency.Numbers, ", ") + ") go to " + strings.Join(ok, ", then ") + "."})
		case hasRules:
			add(Check{ID: "emergency", Title: "Emergency calls", Status: "ok", Detail: "SIP accounts' emergency calls follow the routing rules marked for emergency calls."})
		default:
			add(Check{ID: "emergency", Title: "Emergency calls", Status: "fail", Detail: "No emergency route for SIP accounts: calls to " + strings.Join(cfg.Emergency.Numbers, ", ") + " would fail.",
				Hint: "Set emergency.trunks to the trunks that carry emergency calls, in order."})
		}
	}

	if a.S != nil {
		if regs, _, _ := a.S.Reg.Counts(); regs > 0 {
			add(Check{ID: "register", Title: "First registration", Status: "ok", Detail: fmt.Sprintf("%d subscriber(s) registered.", regs)})
		} else {
			add(Check{ID: "register", Title: "First registration", Status: "todo", Detail: "No phone has registered yet.",
				Hint: "Switch on VoLTE on a phone whose SIM is in the HSS, and watch it in the SIP trace."})
		}
	}
	_, answeredNow := a.Calls.Count()
	answered := answeredNow > 0
	for _, c := range a.Calls.Recent(200, "") {
		if !c.Answered.IsZero() {
			answered = true
			break
		}
	}
	if answered {
		add(Check{ID: "call", Title: "First call", Status: "ok", Detail: "Calls are being answered."})
	} else {
		add(Check{ID: "call", Title: "First call", Status: "todo", Detail: "No call answered yet.", Hint: "Call between two registered phones; the Calls page shows each leg and its audio in both directions."})
	}
	if c, show := a.ackHealth(); show {
		add(c)
	}
	return out
}

func localAddrs() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out[ip.Unmap()] = true
			}
		}
	}
	return out
}
