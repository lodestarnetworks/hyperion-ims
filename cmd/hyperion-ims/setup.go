package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/app"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
)

// runSetup writes a working all-in-one configuration from a few answers:
// P-CSCF, I-CSCF, S-CSCF and the media relay on this machine, connected to
// an HSS. It asks for anything not given as a flag, unless -yes.
func runSetup(args []string) {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	path := fs.String("config", envOr("HIMS_CONFIG", "/etc/hyperion-ims/hyperion-ims.yaml"), "configuration file to write")
	mcc := fs.String("mcc", "", "mobile country code of your network, e.g. 001")
	mnc := fs.String("mnc", "", "mobile network code, e.g. 01")
	domain := fs.String("domain", "", "IMS domain (default ims.mncXXX.mccYYY.3gppnetwork.org)")
	ue := fs.String("ue-address", "", "address phones use for the P-CSCF (the one your packet core hands them)")
	coreAddr := fs.String("core-address", "", "address of the I-CSCF and S-CSCF (default: the P-CSCF address)")
	hss := fs.String("hss", "", "HSS Diameter address, host:port")
	hssRealm := fs.String("hss-realm", "", "HSS Diameter realm (default: the IMS domain)")
	imsiOnly := fs.Bool("open5gs-280-imsi-only", false, "Open5GS 2.8.0 HSS only: send the IMSI as Cx User-Name for local private identities")
	pcrf := fs.String("pcrf", "", "yes when the HSS is also the PCRF (Rx) for VoLTE QoS")
	chargingID := fs.Bool("rx-charging-id", true, "send the AF charging identifier on Rx (use -rx-charging-id=false with the Hyperion LTE gateway)")
	ipsec := fs.String("ipsec", "", "yes to protect phones with IPsec (most VoLTE phones expect it)")
	public := fs.String("public-address", "", "address written into SDP when this machine is behind NAT")
	ports := fs.String("media-ports", "", "media relay ports, e.g. 30000-39999")
	onNet := fs.String("on-net", "", "comma-separated local E.164 number prefixes, digits only")
	regEvent := fs.Bool("reg-event", false, "enable registration events and the P-CSCF subscription")
	cc := fs.String("country-code", "", "country calling code, e.g. 44")
	consoleAddr := fs.String("console", "", "console address, e.g. 127.0.0.1:19080")
	services := fs.String("services", "", "yes for the built-in telephony application server (voicemail, forwarding, barring, caller ID privacy, call waiting)")
	vmNumber := fs.String("voicemail-number", "", "short number for voicemail (subscribers can also call their own number)")
	role := fs.String("role", "", "all (everything on this machine), edge (P-CSCF and media near phones) or core (I-CSCF, S-CSCF and services)")
	coreICSCF := fs.String("core-icscf", "", "edge role: the core's I-CSCF, host:port (e.g. 192.0.2.2:4060)")
	edges := fs.String("edges", "", "core role: the edge P-CSCF addresses that send to this core, comma separated")
	yes := fs.Bool("yes", false, "take the defaults for anything not given, without asking")
	force := fs.Bool("force", false, "replace an existing configuration")
	install := fs.Bool("install", false, "also install and start the systemd service (as root)")
	_ = fs.Parse(args)

	if _, err := os.Stat(*path); err == nil && !*force {
		fmt.Fprintf(os.Stderr, "%s already exists; change it in the console, or run setup with -force to start again\n", *path)
		os.Exit(1)
	}
	q := newAsker(*yes)
	fmt.Println("Hyperion IMS setup. Press Enter to accept the value in brackets.")
	fmt.Println()
	*role = q.ask(*role, "Role of this machine: all (a complete IMS here), edge (P-CSCF and media near phones) or core (I-CSCF, S-CSCF, services)", "all",
		oneOf("all", "edge", "core"))
	isEdge, isCore := *role == "edge", *role == "core"
	if isEdge && *imsiOnly {
		fail(errors.New("-open5gs-280-imsi-only applies to nodes running the I-CSCF and S-CSCF"))
	}

	*mcc = q.ask(*mcc, "Mobile country code (MCC) of your network", "001", digits(3, 3))
	*mnc = q.ask(*mnc, "Mobile network code (MNC)", "01", digits(2, 3))
	if *domain == "" {
		*domain = q.ask("", "IMS domain", fmt.Sprintf("ims.mnc%03s.mcc%s.3gppnetwork.org", *mnc, *mcc), nil)
	}
	*cc = q.ask(*cc, "Country calling code for phone numbers", countryCode(*mcc), digits(1, 3))
	local := localIPs()
	defIP := ""
	if len(local) > 0 {
		defIP = local[0].String()
	}
	fmt.Printf("\nThis machine's addresses: %s\n", joinAddrs(local, 8))
	if isCore {
		*coreAddr = q.ask(*coreAddr, "Address of the I-CSCF and S-CSCF on this machine", defIP, isIP)
		*ue = *coreAddr
		*edges = q.ask(*edges, "Addresses of the edge P-CSCFs that send to this core (comma separated)", "", optional(isIPList))
	} else {
		*ue = q.ask(*ue, "Address phones use for the P-CSCF (your packet core hands it to them)", defIP, isIP)
	}
	if isEdge {
		*coreICSCF = q.ask(*coreICSCF, "The core's I-CSCF (host:port), where registrations go", "", isHostPort)
		*coreAddr = *ue
	} else if !isCore {
		*coreAddr = q.ask(*coreAddr, "Address of the I-CSCF and S-CSCF", *ue, isIP)
	}
	*hss = q.ask(*hss, "HSS (and PCRF) Diameter address (host:port)", "127.0.0.1:3868", isHostPort)
	*hssRealm = q.ask(*hssRealm, "HSS Diameter realm", *domain, nil)
	*pcrf = q.ask(*pcrf, "Is the HSS also your PCRF, for VoLTE call quality (yes/no)", "yes", yesNo)
	*ipsec = q.ask(*ipsec, "Protect phones with IPsec (yes/no)", "yes", yesNo)
	*public = q.ask(*public, "Public address for media if this machine is behind NAT (empty if not)", "", optional(isIP))
	*ports = q.ask(*ports, "Media relay ports", "30000-39999", isRange)
	*consoleAddr = q.ask(*consoleAddr, "Console address (127.0.0.1 keeps it on this machine)", "127.0.0.1:19080", isHostPort)
	if isEdge {
		*services = "no" // services run on the core
	}
	*services = q.ask(*services, "Voicemail, call forwarding, barring and caller ID privacy, built in (yes/no)", "yes", yesNo)
	if isYes(*services) {
		*vmNumber = q.ask(*vmNumber, "Short number for voicemail", defaultVoicemailNumber(*cc), optional(dialString))
	}

	c := config.Default()
	old := c.IMS.Domain
	c.IMS.Domain, c.IMS.MCC, c.IMS.MNC, c.IMS.CountryCode = *domain, *mcc, *mnc, *cc
	c.RederiveDomain(old)
	if *onNet != "" {
		prefixes, err := localPrefixes(*onNet)
		if err != nil {
			fail(err)
		}
		c.Routing.OnNet = prefixes
	}
	c.PCSCF.Subscribe, c.SCSCF.RegEvent = *regEvent && !isCore, *regEvent && !isEdge
	if h, err := os.Hostname(); err == nil {
		c.Node.Name = h
	}
	c.Node.Site = ""
	hp := func(ip string, port int) string { return net.JoinHostPort(ip, strconv.Itoa(port)) }
	c.Listeners = []config.Listener{
		{Name: "pcscf-udp", Proto: "udp", Address: hp(*ue, 5060), DSCP: 46},
		{Name: "pcscf-tcp", Proto: "tcp", Address: hp(*ue, 5060), DSCP: 46},
		{Name: "icscf-udp", Proto: "udp", Address: hp(*coreAddr, 4060)},
		{Name: "icscf-tcp", Proto: "tcp", Address: hp(*coreAddr, 4060)},
		{Name: "scscf-udp", Proto: "udp", Address: hp(*coreAddr, 6060)},
		{Name: "scscf-tcp", Proto: "tcp", Address: hp(*coreAddr, 6060)},
	}
	c.PCSCF.Listeners = []string{"pcscf-udp", "pcscf-tcp"}
	c.ICSCF.Listeners = []string{"icscf-udp", "icscf-tcp"}
	c.SCSCF.Listeners = []string{"scscf-udp", "scscf-tcp"}
	apps := []string{"Cx"}
	if isYes(*pcrf) {
		apps = append(apps, "Rx")
	}
	switch {
	case isEdge:
		// A P-CSCF and media relay near the phones; registrations go to
		// the core's I-CSCF, calls follow the core's Service-Route.
		c.Listeners = c.Listeners[:2]
		c.ICSCF.Enabled, c.SCSCF.Enabled = false, false
		c.ICSCF.Listeners, c.SCSCF.Listeners = nil, nil
		c.PCSCF.ICSCF = "sip:" + *coreICSCF
		apps = nil
		if isYes(*pcrf) {
			apps = []string{"Rx"}
		}
		if h, _, err := net.SplitHostPort(*coreICSCF); err == nil {
			c.SIPGuard.Trusted = append(c.SIPGuard.Trusted, h) // the core sends many phones' calls from one address
		}
	case isCore:
		// The I-CSCF, S-CSCF and services; phones reach it through edges.
		c.Listeners = c.Listeners[2:]
		c.PCSCF.Enabled, c.PCSCF.Listeners = false, nil
		for _, e := range strings.Split(*edges, ",") {
			if e = strings.TrimSpace(e); e != "" {
				c.SIPGuard.Trusted = append(c.SIPGuard.Trusted, e) // each edge carries many phones
			}
		}
	}
	c.Diameter.Peers = nil
	c.Diameter.Open5GS280IMSIOnly = *imsiOnly
	if len(apps) > 0 {
		c.Diameter.Peers = []config.DiameterPeer{{Host: "hss." + *hssRealm, Realm: *hssRealm, Address: *hss, Transport: "tcp", Applications: apps}}
	}
	c.ICSCF.HSSRealm, c.SCSCF.HSSRealm = *hssRealm, *hssRealm
	c.PCSCF.Rx.Enabled, c.PCSCF.Rx.PCRFRealm = isYes(*pcrf), *hssRealm
	c.PCSCF.Rx.ChargingID = chargingID
	c.PCSCF.IPsec.Enabled = isYes(*ipsec)
	// The built-in relay replaces rtpengine: media between phones and the
	// network is anchored at the P-CSCF, and towards carriers at the S-CSCF.
	c.PCSCF.Media, c.SCSCF.Media = "builtin", "builtin"
	c.PCSCF.Transcode = true // phones and peers with no codec in common still connect
	c.Media.Builtin.Address, c.Media.Builtin.Advertise = *ue, *public
	lo, hi, _ := strings.Cut(*ports, "-")
	c.Media.Builtin.PortMin, _ = strconv.Atoi(lo)
	c.Media.Builtin.PortMax, _ = strconv.Atoi(hi)
	if isYes(*services) {
		// The application server replaces FreeSWITCH or Asterisk: Hyperion's
		// S-CSCF sends every subscriber's calls through it.
		c.Listeners = append(c.Listeners, config.Listener{Name: "tas-udp", Proto: "udp", Address: hp(*coreAddr, 7060)},
			config.Listener{Name: "tas-tcp", Proto: "tcp", Address: hp(*coreAddr, 7060)})
		c.TAS.Enabled, c.TAS.Listeners, c.TAS.Attach = true, []string{"tas-udp", "tas-tcp"}, "all"
		c.TAS.Media.Address, c.TAS.Media.Advertise = *ue, *public
		if *vmNumber != "" {
			c.TAS.Numbers = append(c.TAS.Numbers, config.ServiceNumber{Number: *vmNumber, Name: "Voicemail", App: "voicemail"})
		}
		c.TAS.CLIRPrefix, c.TAS.CLIPPrefix = clirPrefixes(*cc)
		if tts := localSpeech(); tts != nil {
			c.TAS.TTS.Command = tts
		}
	}
	c.HTTP.Listen = *consoleAddr
	c.Data.Dir = "/var/lib/hyperion-ims"
	c.Security.AdminUser, c.Security.AdminPassword = "admin", ""
	c.ApplyDefaults()
	check := *c
	check.Security.AdminPassword = "set at start"
	if err := check.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, "\nThe answers do not make a valid configuration:")
		var p config.Problems
		if errors.As(err, &p) {
			for _, x := range p {
				fmt.Fprintln(os.Stderr, "  -", x)
			}
		}
		os.Exit(2)
	}

	// Write the configuration and, beside it, the console password.
	dir := filepath.Dir(*path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		fail(err)
	}
	b, err := c.Marshal()
	if err != nil {
		fail(err)
	}
	header := "# Hyperion IMS configuration, written by hyperion-ims setup. Managed by the console; manual edits are kept.\n"
	if err := os.WriteFile(*path, append([]byte(header), b...), 0o600); err != nil {
		fail(err)
	}
	envPath := filepath.Join(dir, "env")
	password := ""
	if _, err := os.Stat(envPath); err != nil || *force {
		raw := make([]byte, 15)
		_, _ = rand.Read(raw)
		password = strings.NewReplacer("+", "x", "/", "y", "=", "").Replace(base64.StdEncoding.EncodeToString(raw))
		if err := os.WriteFile(envPath, []byte("HIMS_ADMIN_PASSWORD="+password+"\n"), 0o600); err != nil {
			fail(err)
		}
	}
	_ = os.MkdirAll(c.Data.Dir, 0o750)

	fmt.Printf("\nHyperion IMS is configured in %s\n\n", *path)
	row := func(k, v string) { fmt.Printf("  %-16s %s\n", k, v) }
	row("IMS domain", *domain)
	sec := "IPsec on"
	if !isYes(*ipsec) {
		sec = "IPsec off"
	}
	row("Role", *role)
	if c.PCSCF.Enabled {
		row("P-CSCF", hp(*ue, 5060)+" (UDP and TCP), "+sec)
	}
	if isEdge {
		row("Core", "registrations go to the I-CSCF at "+*coreICSCF)
	}
	if c.SCSCF.Enabled {
		row("I-CSCF, S-CSCF", hp(*coreAddr, 4060)+", "+hp(*coreAddr, 6060))
	}
	if len(c.SIPGuard.Trusted) > 0 {
		row("Trusted nodes", strings.Join(c.SIPGuard.Trusted, ", ")+" (never rate limited)")
	}
	row("Media relay", *ue+", ports "+*ports+" (built in: no rtpengine needed)")
	var names []string
	for _, x := range codec.Available() {
		names = append(names, x.Name)
	}
	row("Transcoding", strings.Join(names, ", "))
	if missing := codec.Missing(); len(missing) > 0 {
		var m []string
		for name := range missing {
			m = append(m, name)
		}
		sort.Strings(m)
		row("", "Not available: "+strings.Join(m, ", ")+". Add them with: "+app.CodecInstallHint)
	}
	if c.TAS.Enabled {
		vm := "dial your own number"
		if *vmNumber != "" {
			vm = "dial " + *vmNumber + " or your own number"
		}
		row("Services", "voicemail ("+vm+"), forwarding, barring, caller ID privacy, call waiting: "+hp(*coreAddr, 7060))
		if len(c.TAS.TTS.Command) > 0 {
			row("", "Spoken prompts: "+c.TAS.TTS.Command[0])
		} else {
			row("", "Built-in British English prompts")
		}
	}
	reach := "reachable"
	if conn, err := net.DialTimeout("tcp", *hss, 2*time.Second); err != nil {
		reach = "NOT reachable yet (" + err.Error() + ")"
	} else {
		conn.Close()
	}
	row("HSS", *hss+", realm "+*hssRealm+": "+reach)
	if *imsiOnly {
		row("Cx User-Name", "local IMSI only (Open5GS 2.8.0 compatibility)")
	}
	if password != "" {
		row("Console", "http://"+*consoleAddr+"  user admin, password "+password+" (kept in "+envPath+")")
	} else {
		row("Console", "http://"+*consoleAddr+"  user admin, password in "+envPath)
	}
	ip, _ := netip.ParseAddr(*ue)
	if !ip.IsLoopback() && !containsAddr(local, ip) {
		fmt.Printf("\n  Note: %s is not an address of this machine yet.\n", *ue)
	}
	fmt.Println("\nNext:")
	fmt.Printf("  1. Give phones %s as their P-CSCF (Open5GS: smf.yaml, under p-cscf).\n", *ue)
	fmt.Printf("  2. Let phones reach this machine: SIP on 5060 (UDP and TCP)")
	if isYes(*ipsec) {
		fmt.Printf(", IPsec (ESP, and ports %d-%d)", c.PCSCF.IPsec.PortC, c.PCSCF.IPsec.PortS)
	}
	fmt.Printf(", media on UDP %s.\n", *ports)
	fmt.Printf("  3. In your HSS, allow this node's Diameter identities (%s, %s, %s; realm %s).\n",
		c.PCSCF.Diameter.OriginHost, c.ICSCF.Diameter.OriginHost, c.SCSCF.Diameter.OriginHost, c.SCSCF.Diameter.OriginRealm)
	if *install {
		if err := installService(*path); err != nil {
			fmt.Fprintln(os.Stderr, "\nCould not install the service:", err)
			os.Exit(1)
		}
		fmt.Println("  4. Started: systemctl status hyperion-ims")
	} else {
		fmt.Println("  4. Start it as a service: sudo hyperion-ims install -config", *path)
		fmt.Println("     (or in the foreground: hyperion-ims -config", *path+")")
	}
	fmt.Println("  5. Open the console: its Getting started list shows what is left.")
}

// runInstall installs and starts the systemd service for an existing
// configuration.
func runInstall(args []string) {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	path := fs.String("config", envOr("HIMS_CONFIG", "/etc/hyperion-ims/hyperion-ims.yaml"), "configuration file")
	_ = fs.Parse(args)
	abs, err := filepath.Abs(*path)
	if err != nil {
		fail(err)
	}
	cfg, err := config.Load(abs)
	if err != nil {
		fail(err)
	}
	if v := adminPassword(abs); v != "" {
		cfg.Security.AdminPassword = v
	}
	if err := cfg.Validate(); err != nil {
		fail(fmt.Errorf("the configuration is not valid; run hyperion-ims -check -config %s", abs))
	}
	if err := installService(abs); err != nil {
		fail(err)
	}
	fmt.Println("Hyperion IMS is running as a service: systemctl status hyperion-ims")
	fmt.Printf("Console: http://%s (user %s)\n", cfg.HTTP.Listen, cfg.Security.AdminUser)
}

// installService installs the systemd unit for this binary and starts it.
func installService(cfgPath string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	dir := filepath.Dir(cfgPath)
	unit := strings.NewReplacer("@EXE@", exe, "@CONFIG@", cfgPath, "@ENV@", filepath.Join(dir, "env"), "@DIR@", dir).Replace(unitTemplate)
	if err := os.WriteFile("/etc/systemd/system/hyperion-ims.service", []byte(unit), 0o644); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "--now", "hyperion-ims.service"}} {
		if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	return nil
}

const unitTemplate = `[Unit]
Description=Hyperion IMS (P-CSCF, I-CSCF, S-CSCF and media relay)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=-@ENV@
ExecStartPre=@EXE@ -config @CONFIG@ -check
ExecStart=@EXE@ -config @CONFIG@
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=2
TimeoutStopSec=15
LimitNOFILE=1048576
# The P-CSCF installs IPsec security associations (CAP_NET_ADMIN).
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=@DIR@ /var/lib/hyperion-ims
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
`

// ---------------------------------------------------------------- prompts

type asker struct {
	in          *bufio.Reader
	interactive bool
}

func newAsker(noQuestions bool) *asker {
	st, err := os.Stdin.Stat()
	tty := err == nil && st.Mode()&os.ModeCharDevice != 0
	return &asker{in: bufio.NewReader(os.Stdin), interactive: tty && !noQuestions}
}

// ask returns given when set, otherwise asks (or takes def). valid returns
// a reason when an answer is unusable.
func (q *asker) ask(given, question, def string, valid func(string) string) string {
	check := func(v string) string {
		if valid == nil {
			if strings.TrimSpace(v) == "" {
				return "an answer is needed"
			}
			return ""
		}
		return valid(v)
	}
	if given != "" {
		if why := check(given); why != "" {
			fmt.Fprintf(os.Stderr, "%s: %q: %s\n", question, given, why)
			os.Exit(2)
		}
		return given
	}
	if !q.interactive {
		if why := check(def); why != "" {
			fmt.Fprintf(os.Stderr, "%s: no default (%s); give it as a flag\n", question, why)
			os.Exit(2)
		}
		return def
	}
	for {
		if def != "" {
			fmt.Printf("%s [%s]: ", question, def)
		} else {
			fmt.Printf("%s: ", question)
		}
		line, err := q.in.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			line = def
		}
		if why := check(line); why != "" {
			fmt.Printf("  %s\n", why)
			if err != nil {
				os.Exit(2)
			}
			continue
		}
		return line
	}
}

func localPrefixes(input string) ([]string, error) {
	var out []string
	for _, prefix := range strings.Split(input, ",") {
		prefix = strings.TrimSpace(prefix)
		if digits(1, 15)(prefix) != "" || prefix[0] == '0' {
			return nil, fmt.Errorf("-on-net: expected E.164 prefixes without + or a leading zero, got %q", prefix)
		}
		out = append(out, prefix)
	}
	return out, nil
}

func digits(min, max int) func(string) string {
	return func(v string) string {
		if len(v) < min || len(v) > max || strings.Trim(v, "0123456789") != "" {
			return fmt.Sprintf("%d to %d digits", min, max)
		}
		return ""
	}
}

func dialString(v string) string {
	if len(v) < 2 || len(v) > 12 || strings.Trim(v, "0123456789*#") != "" {
		return "2 to 12 digits, * or #"
	}
	return ""
}

func isIP(v string) string {
	if _, err := netip.ParseAddr(v); err != nil {
		return "an IP address, such as 10.46.0.1"
	}
	return ""
}

func optional(f func(string) string) func(string) string {
	return func(v string) string {
		if v == "" {
			return ""
		}
		return f(v)
	}
}

func isHostPort(v string) string {
	if _, _, err := net.SplitHostPort(v); err != nil {
		return "host:port, such as 127.0.0.1:3868"
	}
	return ""
}

func isRange(v string) string {
	lo, hi, ok := strings.Cut(v, "-")
	a, err1 := strconv.Atoi(lo)
	b, err2 := strconv.Atoi(hi)
	if !ok || err1 != nil || err2 != nil || a < 1024 || b > 65535 || b-a < 3 {
		return "a range such as 30000-39999"
	}
	return ""
}

func oneOf(choices ...string) func(string) string {
	return func(v string) string {
		for _, c := range choices {
			if v == c {
				return ""
			}
		}
		return "one of " + strings.Join(choices, ", ")
	}
}

func isIPList(v string) string {
	for _, p := range strings.Split(v, ",") {
		if msg := isIP(strings.TrimSpace(p)); msg != "" {
			return msg
		}
	}
	return ""
}

func yesNo(v string) string {
	switch strings.ToLower(v) {
	case "yes", "y", "no", "n":
		return ""
	}
	return "yes or no"
}

func isYes(v string) bool { return strings.HasPrefix(strings.ToLower(v), "y") }

// countryCode guesses the calling code from the MCC (test networks: 44).
func countryCode(mcc string) string {
	known := map[string]string{"234": "44", "235": "44", "272": "353", "208": "33", "262": "49", "222": "39", "214": "34",
		"204": "31", "206": "32", "228": "41", "232": "43", "240": "46", "242": "47", "238": "45", "244": "358", "260": "48",
		"310": "1", "311": "1", "312": "1", "313": "1", "314": "1", "315": "1", "316": "1", "302": "1", "505": "61", "530": "64",
		"440": "81", "450": "82", "460": "86", "404": "91", "405": "91", "724": "55", "334": "52", "655": "27"}
	if cc, ok := known[mcc]; ok {
		return cc
	}
	return "44"
}

// localIPs lists this machine's usable addresses, IPv4 first.
func localIPs() []netip.Addr {
	var v4, v6 []netip.Addr
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
			continue
		}
		if ip.Is4() {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	return append(v4, v6...)
}

func joinAddrs(list []netip.Addr, max int) string {
	if len(list) == 0 {
		return "(none found)"
	}
	var s []string
	for i, a := range list {
		if i == max {
			s = append(s, fmt.Sprintf("and %d more", len(list)-max))
			break
		}
		s = append(s, a.String())
	}
	return strings.Join(s, ", ")
}

func containsAddr(list []netip.Addr, a netip.Addr) bool {
	for _, x := range list {
		if x == a {
			return true
		}
	}
	return false
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "hyperion-ims setup:", err)
	os.Exit(1)
}

// defaultVoicemailNumber is the usual voicemail short code of a country.
func defaultVoicemailNumber(cc string) string {
	switch cc {
	case "44":
		return "1571"
	case "1":
		return "*86"
	case "49":
		return "3311"
	}
	return "123"
}

// clirPrefixes are the dialled prefixes withholding and sending one's
// number for a call.
func clirPrefixes(cc string) (string, string) {
	switch cc {
	case "44":
		return "141", "1470"
	case "1":
		return "*67", "*82"
	}
	return "#31#", "*31#"
}

// localSpeech finds a speech synthesiser installed on this machine.
func localSpeech() []string {
	for _, p := range []string{"espeak-ng", "espeak"} {
		if path, err := exec.LookPath(p); err == nil {
			return []string{path, "-v", "en-gb", "-s", "150", "-w", "{out}", "{text}"}
		}
	}
	if path, err := exec.LookPath("pico2wave"); err == nil {
		return []string{path, "-l", "en-GB", "-w", "{out}", "{text}"}
	}
	return nil
}
