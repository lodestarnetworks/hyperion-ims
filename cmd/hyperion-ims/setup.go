package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
	coreAddr := fs.String("core-address", "", "address of the I-CSCF, S-CSCF and services, one phones cannot reach (default: the P-CSCF address, which then needs a firewall)")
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
		*coreAddr = q.ask(*coreAddr, "Address of the I-CSCF, S-CSCF and services (best one phones cannot reach)", *ue, isIP)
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
	exposed := coreExposure(c, *ue, *coreAddr)
	if exposed != "" {
		fmt.Printf("\n  Warning: %s\n", exposed)
	}
	fmt.Println("\nNext:")
	fmt.Printf("  1. Give phones %s as their P-CSCF (Open5GS: smf.yaml, under p-cscf).\n", *ue)
	fmt.Printf("  2. Let phones reach this machine: SIP on 5060 (UDP and TCP)")
	if isYes(*ipsec) {
		fmt.Printf(", IPsec (ESP, and ports %d-%d)", c.PCSCF.IPsec.PortC, c.PCSCF.IPsec.PortS)
	}
	fmt.Printf(", media on UDP %s, and nothing else.\n", *ports)
	if exposed != "" {
		fmt.Printf("     Block the I-CSCF, S-CSCF and services ports on %s from the phones' addresses.\n", *coreAddr)
	}
	fmt.Printf("  3. In your HSS, allow this node's Diameter identities (%s, %s, %s; realm %s).\n",
		c.PCSCF.Diameter.OriginHost, c.ICSCF.Diameter.OriginHost, c.SCSCF.Diameter.OriginHost, c.SCSCF.Diameter.OriginRealm)
	if *install {
		// setup's -force is for the configuration: replacing a unit that
		// install did not write takes install -force.
		abs, err := filepath.Abs(*path)
		if err == nil {
			err = installService(abs, c, false)
		}
		if err != nil {
			if !errors.Is(err, errUnitKept) {
				fmt.Fprintln(os.Stderr, "\nCould not install the service:", err)
			}
			os.Exit(1)
		}
		fmt.Println("  4. Started: systemctl status hyperion-ims")
	} else {
		fmt.Println("  4. Start it as a service: sudo hyperion-ims install -config", *path)
		fmt.Println("     (or in the foreground: hyperion-ims -config", *path+")")
	}
	fmt.Println("  5. Open the console: its Getting started list shows what is left.")
}

// coreExposure warns when the I-CSCF, S-CSCF or services listen where
// phones can reach them: on the address phones use for the P-CSCF, on every
// address, or on any address of this machine but loopback when the P-CSCF
// listens on every address. Linux takes a packet for any of its addresses
// on any interface (the weak host model, RFC 1122 3.3.4.2), so phones that
// reach the machine can reach all of its addresses. TS 24.229 puts the
// P-CSCF between phones and the rest of the IMS; a phone that sends to the
// S-CSCF directly skips its IPsec, identity assertion and header policing,
// so then only a firewall keeps it out.
func coreExposure(c *config.Config, ue, core string) string {
	var names, ports []string
	if c.ICSCF.Enabled {
		names, ports = append(names, "I-CSCF"), append(ports, "4060")
	}
	if c.SCSCF.Enabled {
		names, ports = append(names, "S-CSCF"), append(ports, "6060")
	}
	if c.TAS.Enabled {
		names, ports = append(names, "services"), append(ports, "7060")
	}
	if !c.PCSCF.Enabled || len(ports) == 0 {
		return ""
	}
	u, err := netip.ParseAddr(ue)
	if err != nil || u.IsLoopback() {
		return ""
	}
	k, err := netip.ParseAddr(core)
	if err != nil || k.IsLoopback() {
		return ""
	}
	firewall := fmt.Sprintf("Phones must reach only the P-CSCF: firewall ports %s (UDP and TCP) from the phones' addresses, or run setup again with ", englishList(ports))
	switch {
	case k.IsUnspecified() || k.Unmap() == u.Unmap():
		return fmt.Sprintf("the %s listen on %s, which phones can reach. %s-core-address set to an address phones cannot reach.",
			englishList(names), core, firewall)
	case u.IsUnspecified():
		return fmt.Sprintf("the P-CSCF listens on every address of this machine, so phones can reach its other addresses too, %s among them, where the %s listen. %s-ue-address set to the one address phones use.",
			core, englishList(names), firewall)
	}
	return ""
}

// englishList joins items as "a", "a and b" or "a, b and c".
func englishList(items []string) string {
	if len(items) < 2 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

// runInstall installs and starts the systemd service for an existing
// configuration.
func runInstall(args []string) {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	path := fs.String("config", envOr("HIMS_CONFIG", "/etc/hyperion-ims/hyperion-ims.yaml"), "configuration file")
	force := fs.Bool("force", false, "replace a hyperion-ims.service that install did not write, or that was changed since (yours is kept as hyperion-ims.service.old)")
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
	if err := installService(abs, cfg, *force); err != nil {
		if errors.Is(err, errUnitKept) {
			os.Exit(1) // installService has said why and what to do
		}
		fail(err)
	}
	fmt.Println("Hyperion IMS is running as a service: systemctl status hyperion-ims")
	fmt.Printf("Console: http://%s (user %s)\n", cfg.HTTP.Listen, cfg.Security.AdminUser)
}

// installService installs the systemd unit for this binary and starts it.
// A unit that install did not write, or that was changed since, is left as
// it is unless force: the new one is written beside it to compare.
func installService(cfgPath string, cfg *config.Config, force bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	ram := machineMemoryMB("/proc/meminfo", rootCgroupMemoryFiles("/proc/1/cgroup", "/sys/fs/cgroup")...)
	memHigh, memMax, warning := unitMemory(cfg.Performance.MemLimitMB, ram)
	if warning != "" {
		fmt.Fprintln(os.Stderr, "Warning:", warning)
	}
	in := unitInstaller{
		dirs:      systemUnitDirs,
		unit:      renderUnit(exe, cfgPath, memHigh, memMax),
		legacy:    legacyUnit(exe, cfgPath),
		force:     force,
		command:   exe + " install -force -config " + cfgPath,
		out:       os.Stdout,
		warn:      os.Stderr,
		systemctl: runSystemctl,
	}
	return in.install()
}

func runSystemctl(args ...string) error {
	if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return nil
}

// systemUnitDirs are the directories systemd loads system units from,
// highest priority first (systemd.unit(5)). install writes to the first; a
// unit there takes the place of one of the same name in the others.
var systemUnitDirs = []string{"/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}

const serviceUnitName = "hyperion-ims.service"

// errUnitKept reports that install left an existing unit in place, having
// told the operator how to compare it with the new one and apply that.
var errUnitKept = errors.New("an existing hyperion-ims.service was left in place")

// unitInstaller puts the unit in place and starts the service. Hosts often
// run the service under a unit of their own: another user, programs started
// through sudo, firewall rules that match that user. Replacing such a unit
// would break them at the next restart, so install replaces only a unit it
// wrote itself and nobody has changed since, unless told to with force.
// Drop-ins (hyperion-ims.service.d) are the operator's and never touched.
type unitInstaller struct {
	dirs      []string // systemUnitDirs
	unit      []byte   // the unit to install
	legacy    []byte   // what install wrote for the same paths before it marked its units
	force     bool     // replace a unit install did not write
	command   string   // install with -force, for the instructions
	out, warn io.Writer
	systemctl func(args ...string) error
}

type unitState int

const (
	unitAbsent  unitState = iota // no hyperion-ims.service in any unit directory
	unitCurrent                  // the unit this install writes is there already
	unitOurs                     // an earlier install wrote it, and it is unchanged since
	unitForeign                  // someone else wrote it, or changed it since
)

func (in *unitInstaller) install() error {
	path := filepath.Join(in.dirs[0], serviceUnitName)
	found, state, err := in.survey()
	if err != nil {
		return err
	}
	switch {
	case state == unitForeign && !in.force:
		return in.keep(found)
	case state == unitForeign && found == path:
		// Keep what -force replaces: a second name for the same file (or
		// link) stays when the new unit is renamed over the first.
		old := path + ".old"
		if err := os.Remove(old); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Link(path, old); err != nil {
			return err
		}
		fmt.Fprintf(in.out, "Replacing %s; the previous unit is kept as %s.\n", path, old)
	case state == unitForeign:
		fmt.Fprintf(in.out, "%s takes the place of %s, which stays as it is.\n", path, found)
	}
	if state != unitCurrent {
		if err := writeUnitFile(path, in.unit); err != nil {
			return err
		}
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "--now", serviceUnitName}} {
		if err := in.systemctl(args...); err != nil {
			return err
		}
	}
	if state == unitOurs || state == unitForeign {
		// enable --now starts a stopped service and leaves a running one be.
		// systemd puts a running unit's resource limits into force when it
		// reloads; its other settings wait for a restart.
		fmt.Fprintln(in.out, "If the service was already running, the unit's memory and task limits (MemoryHigh, MemoryMax, TasksMax) are already in force; its other settings take effect when it restarts. Check any drop-ins against the new unit first (systemctl cat hyperion-ims), then: systemctl restart hyperion-ims")
	}
	return nil
}

// survey finds the file that defines hyperion-ims.service now, and whose
// it is.
func (in *unitInstaller) survey() (string, unitState, error) {
	path := filepath.Join(in.dirs[0], serviceUnitName)
	fi, err := os.Lstat(path)
	switch {
	case err == nil && fi.Mode().IsRegular():
		b, err := os.ReadFile(path)
		switch {
		case err != nil:
			return "", 0, err
		case bytes.Equal(b, in.unit):
			return path, unitCurrent, nil
		case unitUnchanged(b) || bytes.Equal(b, in.legacy):
			return path, unitOurs, nil
		}
		return path, unitForeign, nil
	case err == nil:
		return path, unitForeign, nil // a link, such as a masked unit's, or stranger
	case !errors.Is(err, os.ErrNotExist):
		return "", 0, err
	}
	for _, dir := range in.dirs[1:] {
		p := filepath.Join(dir, serviceUnitName)
		if _, err := os.Lstat(p); err == nil {
			return p, unitForeign, nil
		}
	}
	return "", unitAbsent, nil
}

// keep leaves the unit that defines the service, and the service, as they
// are, writes the new unit beside it and says how to compare and apply it.
func (in *unitInstaller) keep(found string) error {
	path := filepath.Join(in.dirs[0], serviceUnitName)
	next := path + ".new"
	if err := writeUnitFile(next, in.unit); err != nil {
		return fmt.Errorf("%s was not written by hyperion-ims install, or was changed since, and is left as it is; writing the new unit beside it: %w", found, err)
	}
	w := in.warn
	if found == path {
		fmt.Fprintf(w, "%s was not written by hyperion-ims install, or was changed since.\n", found)
	} else {
		fmt.Fprintf(w, "%s defines the service and was not written by hyperion-ims install; a unit in %s would take its place.\n", found, in.dirs[0])
	}
	fmt.Fprintf(w, "install leaves it, and the running service, as they are. The unit this version would install is in %s. Compare them:\n", next)
	fmt.Fprintf(w, "  diff -u %s %s\n", found, next)
	fmt.Fprintln(w, "Then copy the settings you want into your unit, or into a drop-in (systemctl edit hyperion-ims), which install never touches.")
	if found == path {
		fmt.Fprintf(w, "Or replace your unit with the new one, keeping yours as %s.old:\n", path)
	} else {
		fmt.Fprintln(w, "Or install the new one in its place, leaving yours unused:")
	}
	fmt.Fprintf(w, "  sudo %s\n", in.command)
	return errUnitKept
}

// writeUnitFile puts b at path in one step, so that systemd never reads a
// half-written unit. A link at path is replaced, not followed.
func writeUnitFile(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+serviceUnitName+".*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // gone already once renamed
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(0o644)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// unitHeader begins every unit install writes, followed by the SHA-256 of
// the rest of the file: install replaces a unit only while the two still
// match, so that an operator's edits are never lost.
const unitHeader = "# Written by hyperion-ims install. sha256:"

// renderUnit is the unit for this executable and configuration.
func renderUnit(exe, cfgPath, memoryHigh, memoryMax string) []byte {
	dir := filepath.Dir(cfgPath)
	body := strings.NewReplacer("@EXE@", exe, "@CONFIG@", cfgPath, "@ENV@", filepath.Join(dir, "env"), "@DIR@", dir,
		"@MEMORY_HIGH@", memoryHigh, "@MEMORY_MAX@", memoryMax).Replace(unitTemplate)
	sum := sha256.Sum256([]byte(body))
	return []byte(unitHeader + hex.EncodeToString(sum[:]) + "\n" + body)
}

// unitUnchanged reports whether b is a unit install wrote, as it wrote it.
func unitUnchanged(b []byte) bool {
	first, rest, ok := bytes.Cut(b, []byte("\n"))
	if !ok {
		return false
	}
	sum, ok := bytes.CutPrefix(first, []byte(unitHeader))
	if !ok {
		return false
	}
	h := sha256.Sum256(rest)
	return string(sum) == hex.EncodeToString(h[:])
}

// legacyUnit is the unit earlier versions of install wrote, unmarked, for
// the same executable and configuration: install replaces it as its own.
func legacyUnit(exe, cfgPath string) []byte {
	dir := filepath.Dir(cfgPath)
	return []byte(strings.NewReplacer("@EXE@", exe, "@CONFIG@", cfgPath, "@ENV@", filepath.Join(dir, "env"), "@DIR@", dir).Replace(legacyUnitTemplate))
}

// unitMemory chooses the unit's MemoryHigh= and MemoryMax= for the soft
// memory limit limitMB (performance.memory_limit_mb) on a machine with
// ramMB of memory as systemd measures it (machineMemoryMB), 0 if unknown
// (systemd.resource-control(5)). A runaway must not take the whole
// machine, so the kernel reclaims memory from the service, slowing it,
// above 70% of the machine, and stops the service at 80%. Neither may come
// near the soft limit, though: the collector only works harder as the
// heap nears it, and the codecs' C memory, eBPF maps and the programs the
// service starts (scripts, speech, pdftoppm) come on top, so a healthy
// service would be slowed and then killed. warning says when the soft
// limit leaves too little of the machine for that.
func unitMemory(limitMB, ramMB int) (memHigh, memMax, warning string) {
	if limitMB <= 0 {
		limitMB = 2048 // the configuration's default
	}
	room := max(limitMB/4, 512)
	needHigh, needMax := limitMB+room, limitMB+2*room
	if ramMB <= 0 {
		return strconv.Itoa(needHigh) + "M", strconv.Itoa(needMax) + "M", ""
	}
	memHigh, memMax = "70%", "80%"
	if ramMB*70/100 < needHigh {
		memHigh = strconv.Itoa(needHigh) + "M"
	}
	if share := ramMB * 80 / 100; share < needMax {
		// Both absolute: systemd resolves a percentage against the memory
		// it measures, which may be more than ramMB, and 70% of that could
		// then come out above an absolute MemoryMax.
		memHigh, memMax = strconv.Itoa(needHigh)+"M", strconv.Itoa(needMax)+"M"
		// The largest soft limit that would fit in the share: 1.5 times
		// the limit from 2048 MiB up, the limit plus 1024 MiB below.
		fit := share * 2 / 3
		if fit < 2048 {
			fit = share - 1024
		}
		warning = fmt.Sprintf("performance.memory_limit_mb (%d MiB) is large for this machine (%d MiB): with room for the codecs and the programs "+
			"the service starts, the service may need %d MiB, more than 80%% of the machine. The unit allows that much, so that a healthy "+
			"service is not stopped, which leaves little for anything else on the machine.", limitMB, ramMB, needMax)
		if fit >= 256 {
			warning += fmt.Sprintf(" Lower memory_limit_mb to %d or less, or give the machine more memory.", fit)
		} else {
			warning += " Give the machine more memory."
		}
	}
	return memHigh, memMax, warning
}

// rootCgroupMemoryFiles are the files that may hold the memory limit of the
// root control group, in the control group file systems mounted at
// cgroupFS: memory.max under cgroup v2, memory.limit_in_bytes under v1. The
// first two are at the root of cgroupFS, the container's own in a container
// with its own cgroup namespace. systemd takes the root from PID 1's control
// group in pid1Cgroup (/proc/1/cgroup), less a trailing /init.scope
// (cg_get_root_path()): the "0::" line of the unified hierarchy, or the
// name=systemd line under v1. That root is further down in a container
// that shares the host's cgroup namespace, such as systemd in Docker with
// --cgroupns=host: the root of cgroupFS is then the host's, which has no
// limit, and the container's limit is on its own control group.
func rootCgroupMemoryFiles(pid1Cgroup, cgroupFS string) []string {
	files := []string{filepath.Join(cgroupFS, "memory.max"), filepath.Join(cgroupFS, "memory", "memory.limit_in_bytes")}
	b, err := os.ReadFile(pid1Cgroup)
	if err != nil {
		return files
	}
	add := func(f string) {
		if !slices.Contains(files, f) {
			files = append(files, f)
		}
	}
	for _, line := range strings.Split(string(b), "\n") {
		// hierarchy-ID:controller-list:cgroup-path (cgroups(7)); the path
		// may hold colons itself.
		id, rest, _ := strings.Cut(line, ":")
		controllers, path, ok := strings.Cut(rest, ":")
		unified := id == "0"
		if !ok || (!unified && !slices.Contains(strings.Split(controllers, ","), "name=systemd")) {
			continue
		}
		// A control group outside this process's cgroup namespace shows as
		// /../ (cgroup_namespaces(7)): systemd ignores the limit then, and
		// the path would lead out of cgroupFS.
		if !strings.HasPrefix(path, "/") || slices.Contains(strings.Split(path, "/"), "..") {
			continue
		}
		path = strings.TrimSuffix(path, "/init.scope")
		if unified {
			add(filepath.Join(cgroupFS, path, "memory.max"))
		}
		// In hybrid mode systemd takes the path from the unified hierarchy
		// and the limit from v1's memory controller.
		add(filepath.Join(cgroupFS, "memory", path, "memory.limit_in_bytes"))
	}
	return files
}

// machineMemoryMB is the memory in MiB that systemd measures MemoryHigh=
// and MemoryMax= given as percentages against (physical_memory()), or 0 if
// unknown: the machine's (MemTotal in the meminfo file) or, if less, the
// smallest memory limit in cgroupFiles (rootCgroupMemoryFiles). A container
// capped below the host's memory may show the host's in /proc/meminfo
// (without LXCFS), and shares of that would leave the service less than its
// soft limit. systemd reads only one of the files, but the smallest is
// safe: against more memory, the shares unitMemory gives come to more, and
// the sizes it gives in their place leave the soft limit its room.
func machineMemoryMB(meminfo string, cgroupFiles ...string) int {
	ram := memTotalMB(meminfo)
	if ram <= 0 {
		return 0
	}
	for _, f := range cgroupFiles {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		// "max" (v2), or a number past any machine (v1), for no limit.
		if v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64); err == nil && v>>20 > 0 && v>>20 < uint64(ram) {
			ram = int(v >> 20)
		}
	}
	return ram
}

// memTotalMB is MemTotal in the meminfo file in MiB, or 0 if unknown.
func memTotalMB(meminfo string) int {
	b, err := os.ReadFile(meminfo)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "MemTotal:"); ok {
			kb, err := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "kB")))
			if err != nil {
				return 0
			}
			return kb / 1024
		}
	}
	return 0
}

const unitTemplate = `# install replaces this file only while it is as install wrote it: after
# an edit here, install leaves it alone and writes its unit beside it as
# hyperion-ims.service.new. Make local changes in a drop-in instead
# (systemctl edit hyperion-ims), which install never touches.
[Unit]
Description=Hyperion IMS (P-CSCF, I-CSCF, S-CSCF and media relay)
After=network-online.target
Wants=network-online.target
# Keep restarting after repeated crashes instead of stopping for good.
StartLimitIntervalSec=0

[Service]
Type=simple
EnvironmentFile=-@ENV@
ExecStartPre=@EXE@ -config @CONFIG@ -check
ExecStart=@EXE@ -config @CONFIG@
ExecReload=/bin/kill -HUP $MAINPID
# A service that was killed could not give its floating addresses up. This
# removes them at once. Otherwise they stay on the interface for some seconds,
# beside the next node's. With the dash a failure here changes nothing.
ExecStopPost=-@EXE@ -config @CONFIG@ -release-floating
Restart=on-failure
RestartSec=2
# While it keeps failing, wait longer between attempts, up to 30 s
# (systemd 254 and later; older versions ignore these two lines).
RestartSteps=5
RestartMaxDelaySec=30
TimeoutStopSec=15
LimitNOFILE=1048576
# A runaway must not take the whole machine: above MemoryHigh the kernel
# reclaims memory from the service and slows it, at MemoryMax it stops it.
# Both leave room above performance.memory_limit_mb, where the collector
# starts working harder, for the codecs and the programs the service
# starts. install sets them from that limit and this machine's memory:
# after raising the limit, run install again.
MemoryHigh=@MEMORY_HIGH@
MemoryMax=@MEMORY_MAX@
TasksMax=16384
# CAP_NET_ADMIN installs IPsec security associations and attaches the eBPF
# media fast path, which also needs CAP_BPF. CAP_NET_RAW sends the failover
# ARP and neighbour advertisements. The service runs as root, and the files
# its configuration names may belong to other services and be private to
# them, such as FreeSWITCH's event socket password, tokens, or certificates
# an ACME client renews: root keeps its file capabilities, which only a
# unit that runs the service as its own user (User=) can drop.
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_BPF CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_CHOWN
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=@DIR@ /var/lib/hyperion-ims
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
UMask=0077
# Netlink and PF_KEY for IPsec, packet sockets for failover announcements.
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_KEY AF_PACKET
SystemCallArchitectures=native
# bpf loads the eBPF fast path. A refused call fails with EPERM rather than
# killing the service.
SystemCallFilter=@system-service bpf
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
`

// legacyUnitTemplate is the unit earlier versions of install wrote, before
// they marked their units. It is kept byte for byte, so that install still
// recognises such a unit, unchanged, as its own.
const legacyUnitTemplate = `[Unit]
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
