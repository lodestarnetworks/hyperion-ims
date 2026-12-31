package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

func TestCoreExposure(t *testing.T) {
	all := config.Default() // P-CSCF, I-CSCF and S-CSCF on one node
	services := config.Default()
	services.TAS.Enabled = true
	edge := config.Default()
	edge.ICSCF.Enabled, edge.SCSCF.Enabled = false, false
	edgeServices := config.Default()
	edgeServices.ICSCF.Enabled, edgeServices.SCSCF.Enabled, edgeServices.TAS.Enabled = false, false, true
	core := config.Default()
	core.PCSCF.Enabled = false
	for _, tc := range []struct {
		name     string
		c        *config.Config
		ue, core string
		want     string // "" for no warning, else a word the warning must contain
	}{
		{"shared address", all, "192.0.2.10", "192.0.2.10", "6060"},
		{"shared address with services", services, "192.0.2.10", "192.0.2.10", "7060"},
		{"every address", all, "192.0.2.10", "0.0.0.0", "6060"},
		{"every IPv6 address", all, "2001:db8::10", "::", "6060"},
		{"separate core address", services, "192.0.2.10", "198.51.100.10", ""},
		{"loopback lab", all, "127.0.0.1", "127.0.0.1", ""},
		{"edge role", edge, "192.0.2.10", "192.0.2.10", ""},
		{"edge with services", edgeServices, "192.0.2.10", "192.0.2.10", "7060"},
		{"core role", core, "192.0.2.10", "192.0.2.10", ""},
		// A P-CSCF on every address lets phones reach every address of the
		// machine, the core's among them.
		{"P-CSCF on every address", all, "0.0.0.0", "198.51.100.10", "6060"},
		{"P-CSCF on every address with services", services, "0.0.0.0", "198.51.100.10", "7060"},
		{"P-CSCF on every IPv6 address", all, "::", "2001:db8::10", "-ue-address"},
		{"P-CSCF on every address, core on loopback", services, "0.0.0.0", "127.0.0.1", ""},
		{"P-CSCF on every address, edge role", edge, "0.0.0.0", "198.51.100.10", ""},
	} {
		got := coreExposure(tc.c, tc.ue, tc.core)
		if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%s: got %q, want a warning containing %q", tc.name, got, tc.want)
		}
	}
	if got := coreExposure(all, "192.0.2.10", "192.0.2.10"); strings.Contains(got, "7060") {
		t.Errorf("warns about the services port with services off: %q", got)
	}
	if got := coreExposure(all, "0.0.0.0", "198.51.100.10"); !strings.Contains(got, "198.51.100.10") || !strings.Contains(got, "4060 and 6060") {
		t.Errorf("does not name the core address and ports: %q", got)
	}
}

// parseUnit reads a systemd unit file as systemd does (systemd.syntax(7)):
// comments, [Section] headers and Key=Value settings. Anything else fails
// the test, as would a section or key given twice: systemd would merge
// the sections and take the last value, or join them.
func parseUnit(t *testing.T, text string) map[string]map[string]string {
	t.Helper()
	unit := map[string]map[string]string{}
	var section map[string]string
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || line[0] == '#' || line[0] == ';':
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			name := line[1 : len(line)-1]
			if unit[name] != nil {
				t.Fatalf("line %d: [%s] twice", i+1, name)
			}
			section = map[string]string{}
			unit[name] = section
		case strings.HasSuffix(line, `\`):
			t.Fatalf("line %d: a continued line: %q", i+1, line)
		default:
			k, v, ok := strings.Cut(line, "=")
			k = strings.TrimSpace(k)
			if !ok || section == nil || k == "" {
				t.Fatalf("line %d: not a setting in a section: %q", i+1, line)
			}
			if _, twice := section[k]; twice {
				t.Fatalf("line %d: %s set twice", i+1, k)
			}
			section[k] = strings.TrimSpace(v)
		}
	}
	return unit
}

// The service file is the last line of defence when a bug is exploited:
// it should grant what the service needs and nothing more, and a crash
// loop must not leave the network without an IMS. It is read here as
// systemd reads it, setting by setting.
func TestUnitFile(t *testing.T) {
	exe, cfgPath := "/usr/local/bin/hyperion-ims", "/etc/hyperion-ims/hyperion-ims.yaml"
	memHigh, memMax, _ := unitMemory(2048, 16384)
	b := renderUnit(exe, cfgPath, memHigh, memMax)
	if m := regexp.MustCompile(`@[A-Z_]+@`).Find(b); m != nil {
		t.Fatalf("placeholder %s left in the unit", m)
	}
	if !unitUnchanged(b) {
		t.Fatal("the unit does not carry install's mark")
	}
	unit := parseUnit(t, string(b))
	if got := slices.Sorted(maps.Keys(unit)); !slices.Equal(got, []string{"Install", "Service", "Unit"}) {
		t.Fatalf("sections %v", got)
	}
	// systemd ignores a key it does not know, with only a line in the log:
	// a misspelt protection would be lost without anyone noticing.
	known := map[string][]string{
		"Unit": {"Description", "After", "Wants", "StartLimitIntervalSec"},
		"Service": {"Type", "EnvironmentFile", "ExecStartPre", "ExecStart", "ExecReload", "ExecStopPost", "Restart", "RestartSec", "RestartSteps",
			"RestartMaxDelaySec", "TimeoutStopSec", "LimitNOFILE", "MemoryHigh", "MemoryMax", "TasksMax", "CapabilityBoundingSet",
			"NoNewPrivileges", "ProtectSystem", "ReadWritePaths", "ProtectHome", "PrivateTmp", "PrivateDevices", "ProtectKernelTunables",
			"ProtectKernelModules", "ProtectKernelLogs", "ProtectControlGroups", "ProtectClock", "ProtectHostname", "RestrictNamespaces",
			"RestrictRealtime", "RestrictSUIDSGID", "LockPersonality", "UMask", "RestrictAddressFamilies", "SystemCallArchitectures",
			"SystemCallFilter", "SystemCallErrorNumber", "User", "Group", "AmbientCapabilities"},
		"Install": {"WantedBy"},
	}
	for name, keys := range unit {
		for k := range keys {
			if !slices.Contains(known[name], k) {
				t.Errorf("[%s] %s is not a setting this test knows", name, k)
			}
		}
	}
	for _, want := range []struct{ section, key, value string }{
		{"Unit", "StartLimitIntervalSec", "0"},
		{"Unit", "Wants", "network-online.target"},
		{"Service", "ExecStartPre", exe + " -config " + cfgPath + " -check"},
		{"Service", "ExecStart", exe + " -config " + cfgPath},
		// With the service's own privileges (no "+"), and without failing a
		// stop, not even with an executable that lacks the option ("-").
		{"Service", "ExecStopPost", "-" + exe + " -config " + cfgPath + " -release-floating"},
		{"Service", "EnvironmentFile", "-/etc/hyperion-ims/env"},
		{"Service", "Restart", "on-failure"},
		{"Service", "MemoryHigh", "70%"},
		{"Service", "MemoryMax", "80%"},
		{"Service", "TasksMax", "16384"},
		{"Service", "NoNewPrivileges", "yes"},
		{"Service", "ProtectSystem", "strict"},
		{"Service", "ProtectHome", "yes"},
		{"Service", "PrivateTmp", "yes"},
		{"Service", "PrivateDevices", "yes"},
		{"Service", "ProtectKernelModules", "yes"},
		{"Service", "ProtectKernelTunables", "yes"},
		{"Service", "RestrictNamespaces", "yes"},
		{"Service", "RestrictSUIDSGID", "yes"},
		{"Service", "UMask", "0077"},
		{"Service", "SystemCallArchitectures", "native"},
		{"Service", "SystemCallFilter", "@system-service bpf"},
		{"Service", "SystemCallErrorNumber", "EPERM"},
		{"Install", "WantedBy", "multi-user.target"},
	} {
		if got, ok := unit[want.section][want.key]; !ok || got != want.value {
			t.Errorf("[%s] %s=%q, want %q", want.section, want.key, got, want.value)
		}
	}
	fields := func(section, key string) []string {
		return slices.Sorted(slices.Values(strings.Fields(unit[section][key])))
	}
	// IPsec and the eBPF fast path, privileged ports, failover
	// announcements. While the service runs as root, root also keeps its
	// file capabilities: files the configuration names may belong to other
	// services and be private to them.
	caps := []string{"CAP_BPF", "CAP_NET_ADMIN", "CAP_NET_BIND_SERVICE", "CAP_NET_RAW"}
	if unit["Service"]["User"] == "" {
		caps = append(caps, "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER")
	}
	slices.Sort(caps)
	if got := fields("Service", "CapabilityBoundingSet"); !slices.Equal(got, caps) {
		t.Errorf("CapabilityBoundingSet %v, want %v", got, caps)
	}
	if got, want := fields("Service", "RestrictAddressFamilies"), []string{"AF_INET", "AF_INET6", "AF_KEY", "AF_NETLINK", "AF_PACKET", "AF_UNIX"}; !slices.Equal(got, want) {
		t.Errorf("RestrictAddressFamilies %v, want %v", got, want)
	}
	if got := fields("Service", "ReadWritePaths"); !slices.Contains(got, "/etc/hyperion-ims") || !slices.Contains(got, "/var/lib/hyperion-ims") {
		t.Errorf("ReadWritePaths %v: the configuration and data directories must stay writable", got)
	}

	// The mark covers every byte after it.
	for i := len(unitHeader) + 65; i < len(b); i += 97 {
		edited := slices.Clone(b)
		edited[i] ^= 1
		if unitUnchanged(edited) {
			t.Fatalf("a change at byte %d leaves the mark valid", i)
		}
	}
	if unitUnchanged(b[bytes.IndexByte(b, '\n')+1:]) {
		t.Fatal("a unit without the mark counts as install's")
	}
}

// legacyUnitTemplate must stay what earlier versions of install wrote:
// otherwise install takes their units for the operator's and stops
// replacing them.
func TestLegacyUnitTemplate(t *testing.T) {
	sum := sha256.Sum256([]byte(legacyUnitTemplate))
	if got := hex.EncodeToString(sum[:]); got != "7d0ac4eaf1ad524f50fac2b4aad3e04d0b7569afc89f056a35144f3e94135a1a" {
		t.Errorf("legacyUnitTemplate was changed (sha256 %s)", got)
	}
}

// The unit's memory limits keep a runaway from taking the machine without
// stopping a healthy service: the collector only works harder near
// performance.memory_limit_mb, so both limits leave room above it, and the
// kernel slows the service (MemoryHigh) before it stops it (MemoryMax).
func TestUnitMemory(t *testing.T) {
	mib := func(v string, ram int) int {
		if p, ok := strings.CutSuffix(v, "%"); ok {
			n, _ := strconv.Atoi(p)
			return ram * n / 100
		}
		n, err := strconv.Atoi(strings.TrimSuffix(v, "M"))
		if err != nil {
			t.Fatalf("limit %q", v)
		}
		return n
	}
	for _, tc := range []struct {
		limit, ram int
		high, max  string
		warn       string // a phrase the warning must contain, "" for none
	}{
		{2048, 16384, "70%", "80%", ""}, // the default on a roomy machine
		{6144, 16384, "70%", "80%", ""},
		{2048, 4096, "70%", "80%", ""},
		{2048, 2048, "2560M", "3072M", "to 614 or less"}, // the default on 2 GiB: 80% would stop it at 1.6 GiB
		{6144, 8192, "7680M", "9216M", "to 4368 or less"},
		// 70% would be enough but 80% not: both absolute, so that MemoryHigh
		// stays below MemoryMax whatever systemd measures.
		{6144, 11000, "7680M", "9216M", "to 5866 or less"},
		{2048, 3700, "2560M", "3072M", "to 1936 or less"},
		{256, 1024, "768M", "1280M", "more memory"},
		{2048, 0, "2560M", "3072M", ""}, // the machine's memory unknown
		{0, 16384, "70%", "80%", ""},    // unset: the configuration's default
	} {
		memHigh, memMax, warning := unitMemory(tc.limit, tc.ram)
		if memHigh != tc.high || memMax != tc.max {
			t.Errorf("limit %d MiB on %d MiB: MemoryHigh=%s MemoryMax=%s, want %s and %s", tc.limit, tc.ram, memHigh, memMax, tc.high, tc.max)
		}
		if tc.warn == "" && warning != "" || tc.warn != "" && !strings.Contains(warning, tc.warn) {
			t.Errorf("limit %d MiB on %d MiB: warning %q, want one containing %q", tc.limit, tc.ram, warning, tc.warn)
		}
		// The limit the warning suggests fits the machine.
		if m := regexp.MustCompile(`to (\d+) or less`).FindStringSubmatch(warning); m != nil {
			fit, _ := strconv.Atoi(m[1])
			if _, _, again := unitMemory(fit, tc.ram); again != "" {
				t.Errorf("the suggested %d MiB does not fit %d MiB: %q", fit, tc.ram, again)
			}
		}
	}
	for _, ram := range []int{0, 512, 1024, 2048, 3000, 3700, 4096, 8192, 11000, 16384, 65536} {
		for _, limit := range []int{256, 1024, 2048, 3000, 6144, 16384} {
			memHigh, memMax, _ := unitMemory(limit, ram)
			h, m := mib(memHigh, ram), mib(memMax, ram)
			if h < limit+512 || m < limit+1024 || h >= m {
				t.Errorf("limit %d MiB on %d MiB: MemoryHigh=%s (%d MiB) MemoryMax=%s (%d MiB)", limit, ram, memHigh, h, memMax, m)
			}
			// systemd may measure more memory than install did (a cap only
			// install sees): the pair must stay in order against that too.
			if h, m := mib(memHigh, 4*ram), mib(memMax, 4*ram); h >= m {
				t.Errorf("limit %d MiB on %d MiB, resolved against %d MiB: MemoryHigh=%s (%d MiB) MemoryMax=%s (%d MiB)", limit, ram, 4*ram, memHigh, h, memMax, m)
			}
		}
	}
}

// In a container whose memory is capped below the host's, /proc/meminfo
// may show the host's memory (without LXCFS), while systemd measures
// MemoryHigh= and MemoryMax= given as percentages against the cap, the
// root control group's memory limit. The unit's limits are chosen from the
// cap: memory_limit_mb 6144 in an 8 GiB container on a 64 GiB host must
// not be slowed or stopped at or below its soft limit.
func TestUnitMemoryCappedContainer(t *testing.T) {
	dir := t.TempDir()
	meminfo := filepath.Join(dir, "meminfo")
	if err := os.WriteFile(meminfo, []byte("MemTotal:       67108864 kB\nMemFree:        65000000 kB\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	v2, v1 := filepath.Join(dir, "memory.max"), filepath.Join(dir, "memory.limit_in_bytes")
	limits := func(v2Limit, v1Limit string) {
		t.Helper()
		for file, v := range map[string]string{v2: v2Limit, v1: v1Limit} {
			if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if v == "" {
				continue
			}
			if err := os.WriteFile(file, []byte(v+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name   string
		v2, v1 string // the files' contents, "" for no file
		ram    int
	}{
		{"cgroup v2 cap", "8589934592", "", 8192},
		{"cgroup v2 without a limit", "max", "", 65536},
		{"cgroup v1 cap", "", "8589934592", 8192},
		{"cgroup v1 without a limit", "", "9223372036854771712", 65536},
		{"no control group files", "", "", 65536},
		{"cap above the machine", "137438953472", "", 65536},
		{"the smallest cap read decides", "max", "8589934592", 8192},
		{"the smaller of two caps", "8589934592", "4294967296", 4096},
	} {
		limits(tc.v2, tc.v1)
		if got := machineMemoryMB(meminfo, v2, v1); got != tc.ram {
			t.Errorf("%s: %d MiB, want %d", tc.name, got, tc.ram)
		}
	}
	if got := machineMemoryMB(filepath.Join(dir, "missing"), v2, v1); got != 0 {
		t.Errorf("without meminfo: %d MiB, want 0 (unknown)", got)
	}

	const capMB, limit = 8192, 6144
	limits("8589934592", "")
	memHigh, memMax, warning := unitMemory(limit, machineMemoryMB(meminfo, v2, v1))
	inContainer := func(v string) int { // as systemd resolves it there
		if p, ok := strings.CutSuffix(v, "%"); ok {
			n, _ := strconv.Atoi(p)
			return capMB * n / 100
		}
		n, err := strconv.Atoi(strings.TrimSuffix(v, "M"))
		if err != nil {
			t.Fatalf("limit %q", v)
		}
		return n
	}
	if h, m := inContainer(memHigh), inContainer(memMax); h <= limit || m <= limit || h >= m {
		t.Errorf("MemoryHigh=%s (%d MiB) MemoryMax=%s (%d MiB) in the container, soft limit %d MiB", memHigh, h, memMax, m, limit)
	}
	if !strings.Contains(warning, "(8192 MiB)") {
		t.Errorf("warning %q, want one that the soft limit is large for the container's 8192 MiB", warning)
	}

	// systemd takes the root control group from PID 1's own in
	// /proc/1/cgroup, less a trailing /init.scope. In a container that
	// shares the host's cgroup namespace (systemd in Docker with
	// --cgroupns=host and the host's /sys/fs/cgroup), the root of
	// /sys/fs/cgroup is the host's, without a limit, and the cap is on the
	// container's own control group: install must find it there too.
	const scope, unlimited = "/system.slice/docker-x.scope", "9223372036854771712"
	resolve := func(v string, ram int) int { // as systemd resolves it on ram MiB
		if p, ok := strings.CutSuffix(v, "%"); ok {
			n, _ := strconv.Atoi(p)
			return ram * n / 100
		}
		n, err := strconv.Atoi(strings.TrimSuffix(v, "M"))
		if err != nil {
			t.Fatalf("limit %q", v)
		}
		return n
	}
	for _, tc := range []struct {
		name         string
		pid1         string            // /proc/1/cgroup, "" for none
		files        map[string]string // under /sys/fs/cgroup
		ram, systemd int               // the memory install and systemd take the machine to have
	}{
		{"host namespace, cgroup v2", "0::" + scope + "/init.scope\n",
			map[string]string{scope + "/memory.max": "8589934592", scope + "/init.scope/memory.max": "max"}, 8192, 8192},
		{"host namespace, cgroup v1", "12:memory:" + scope + "\n4:cpu,cpuacct:" + scope + "\n1:name=systemd:" + scope + "/init.scope\n",
			map[string]string{"memory/memory.limit_in_bytes": unlimited, "memory" + scope + "/memory.limit_in_bytes": "8589934592"}, 8192, 8192},
		{"host namespace, hybrid", "12:memory:" + scope + "\n1:name=systemd:" + scope + "/init.scope\n0::" + scope + "/init.scope\n",
			map[string]string{"memory/memory.limit_in_bytes": unlimited, "memory" + scope + "/memory.limit_in_bytes": "8589934592"}, 8192, 8192},
		{"host namespace, cap above the machine", "0::" + scope + "/init.scope\n",
			map[string]string{scope + "/memory.max": "137438953472"}, 65536, 65536},
		{"host namespace without a limit", "0::" + scope + "/init.scope\n",
			map[string]string{scope + "/memory.max": "max"}, 65536, 65536},
		{"a colon in the path", "0::/system.slice/x:y.scope/init.scope\n",
			map[string]string{"system.slice/x:y.scope/memory.max": "8589934592"}, 8192, 8192},
		{"own namespace", "0::/init.scope\n", map[string]string{"memory.max": "8589934592"}, 8192, 8192},
		{"plain host", "0::/init.scope\n", map[string]string{"init.scope/memory.max": "max", "system.slice/memory.max": "max"}, 65536, 65536},
		{"plain host, cgroup v1", "4:memory:/init.scope\n1:name=systemd:/init.scope\n",
			map[string]string{"memory/memory.limit_in_bytes": unlimited, "memory/init.scope/memory.limit_in_bytes": unlimited}, 65536, 65536},
		{"no /proc/1/cgroup", "", map[string]string{"memory.max": "8589934592"}, 8192, 8192},
		{"the smallest cap decides", "0::" + scope + "/init.scope\n",
			map[string]string{"memory.max": "4294967296", scope + "/memory.max": "8589934592"}, 4096, 8192},
		// systemd ignores a control group outside its cgroup namespace.
		{"outside the namespace", "0::/../x/init.scope\n", map[string]string{"../x/memory.max": "8589934592"}, 65536, 65536},
	} {
		root := t.TempDir()
		for name, v := range tc.files {
			p := filepath.Join(root, "cgroup", name)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(v+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		pid1 := filepath.Join(root, "pid1-cgroup")
		if tc.pid1 != "" {
			if err := os.WriteFile(pid1, []byte(tc.pid1), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		got := machineMemoryMB(meminfo, rootCgroupMemoryFiles(pid1, filepath.Join(root, "cgroup"))...)
		if got != tc.ram {
			t.Errorf("%s: %d MiB, want %d", tc.name, got, tc.ram)
		}
		memHigh, memMax, _ := unitMemory(limit, got)
		if h, m := resolve(memHigh, tc.systemd), resolve(memMax, tc.systemd); h <= limit || m <= limit || h >= m {
			t.Errorf("%s: MemoryHigh=%s (%d MiB) MemoryMax=%s (%d MiB) as systemd resolves them, soft limit %d MiB", tc.name, memHigh, h, memMax, m, limit)
		}
	}
}

// installRig runs the installer against unit directories in a temporary
// directory, recording systemctl instead of running it.
type installRig struct {
	in       *unitInstaller
	etc, lib string // the first unit directory and a later one
	dropIn   string
	calls    []string
	out      bytes.Buffer
}

const (
	rigExe    = "/usr/local/bin/hyperion-ims"
	rigConfig = "/etc/hyperion-ims/hyperion-ims.yaml"
)

func newInstallRig(t *testing.T, force bool) *installRig {
	t.Helper()
	root := t.TempDir()
	r := &installRig{etc: filepath.Join(root, "etc"), lib: filepath.Join(root, "lib")}
	r.dropIn = filepath.Join(r.etc, serviceUnitName+".d", "limits.conf")
	for _, d := range []string{r.lib, filepath.Dir(r.dropIn)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(r.dropIn, []byte("[Service]\nMemoryMax=8G\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.in = &unitInstaller{
		dirs:    []string{r.etc, r.lib},
		unit:    renderUnit(rigExe, rigConfig, "70%", "80%"),
		legacy:  legacyUnit(rigExe, rigConfig),
		force:   force,
		command: rigExe + " install -force -config " + rigConfig,
		out:     &r.out,
		warn:    &r.out,
		systemctl: func(args ...string) error {
			r.calls = append(r.calls, strings.Join(args, " "))
			return nil
		},
	}
	return r
}

func (r *installRig) path() string { return filepath.Join(r.etc, serviceUnitName) }

func (r *installRig) put(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func (r *installRig) read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (r *installRig) absent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s exists", filepath.Base(path))
	}
}

// installed checks that the new unit is in place and the service enabled.
func (r *installRig) installed(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("install: %v\n%s", err, r.out.String())
	}
	if got := r.read(t, r.path()); !bytes.Equal(got, r.in.unit) {
		t.Errorf("the unit is not the new one:\n%s", got)
	}
	if fi, err := os.Stat(r.path()); err == nil && fi.Mode().Perm() != 0o644 {
		t.Errorf("unit mode %v", fi.Mode().Perm())
	}
	if want := []string{"daemon-reload", "enable --now hyperion-ims.service"}; !slices.Equal(r.calls, want) {
		t.Errorf("systemctl %q, want %q", r.calls, want)
	}
	r.dropInKept(t)
}

// kept checks that install left the unit and the service alone and wrote
// the new unit beside it, saying how to compare and apply it.
func (r *installRig) kept(t *testing.T, err error, found string, was []byte) {
	t.Helper()
	if !errors.Is(err, errUnitKept) {
		t.Fatalf("install: %v, want errUnitKept\n%s", err, r.out.String())
	}
	if was != nil {
		if got := r.read(t, found); !bytes.Equal(got, was) {
			t.Errorf("%s was changed:\n%s", found, got)
		}
	}
	if got := r.read(t, r.path()+".new"); !bytes.Equal(got, r.in.unit) {
		t.Errorf("the new unit is not beside it:\n%s", got)
	}
	if len(r.calls) != 0 {
		t.Errorf("systemctl %q run for a unit install left alone", r.calls)
	}
	for _, want := range []string{"diff -u " + found + " " + r.path() + ".new", "systemctl edit hyperion-ims", r.in.command} {
		if !strings.Contains(r.out.String(), want) {
			t.Errorf("the instructions lack %q:\n%s", want, r.out.String())
		}
	}
	r.dropInKept(t)
}

func (r *installRig) dropInKept(t *testing.T) {
	t.Helper()
	if got := r.read(t, r.dropIn); string(got) != "[Service]\nMemoryMax=8G\n" {
		t.Errorf("the drop-in was changed: %q", got)
	}
}

// install replaces only a unit it wrote itself and nobody has changed:
// hosts that run the service under their own unit (another user, scripts
// through sudo, firewall rules matching that user) keep it.
func TestInstallUnit(t *testing.T) {
	own := []byte("[Unit]\nDescription=Hyperion IMS, as this site runs it\n\n[Service]\nUser=ims\nExecStart=" + rigExe + " -config " + rigConfig + "\n")

	t.Run("new machine", func(t *testing.T) {
		r := newInstallRig(t, false)
		r.installed(t, r.in.install())
		r.absent(t, r.path()+".new")
	})
	t.Run("the same unit again", func(t *testing.T) {
		r := newInstallRig(t, false)
		r.put(t, r.path(), r.in.unit)
		r.installed(t, r.in.install())
	})
	t.Run("an earlier install's unit", func(t *testing.T) {
		r := newInstallRig(t, false)
		r.put(t, r.path(), renderUnit(rigExe, rigConfig, "2560M", "3072M"))
		r.installed(t, r.in.install())
		r.absent(t, r.path()+".new")
		r.absent(t, r.path()+".old")
	})
	t.Run("a unit from before the mark", func(t *testing.T) {
		r := newInstallRig(t, false)
		r.put(t, r.path(), legacyUnit(rigExe, rigConfig))
		r.installed(t, r.in.install())
		r.absent(t, r.path()+".new")
	})
	t.Run("a unit from before the mark, for another executable", func(t *testing.T) {
		r := newInstallRig(t, false)
		was := legacyUnit("/opt/hyperion/hyperion-ims", rigConfig)
		r.put(t, r.path(), was)
		r.kept(t, r.in.install(), r.path(), was)
	})
	t.Run("the operator's own unit", func(t *testing.T) {
		r := newInstallRig(t, false)
		r.put(t, r.path(), own)
		r.kept(t, r.in.install(), r.path(), own)
		r.absent(t, r.path()+".old")
	})
	t.Run("an edited unit", func(t *testing.T) {
		r := newInstallRig(t, false)
		edited := bytes.Replace(renderUnit(rigExe, rigConfig, "2560M", "3072M"), []byte("[Service]\n"), []byte("[Service]\nUser=ims\n"), 1)
		r.put(t, r.path(), edited)
		r.kept(t, r.in.install(), r.path(), edited)
	})
	t.Run("a masked unit", func(t *testing.T) {
		r := newInstallRig(t, false)
		if err := os.Symlink(os.DevNull, r.path()); err != nil {
			t.Fatal(err)
		}
		r.kept(t, r.in.install(), r.path(), nil)
		if dest, err := os.Readlink(r.path()); err != nil || dest != os.DevNull {
			t.Errorf("the mask was changed: %q %v", dest, err)
		}
	})
	t.Run("a unit in another directory", func(t *testing.T) {
		r := newInstallRig(t, false)
		other := filepath.Join(r.lib, serviceUnitName)
		r.put(t, other, own)
		r.kept(t, r.in.install(), other, own)
		r.absent(t, r.path())
	})
	t.Run("the operator's own unit, forced", func(t *testing.T) {
		r := newInstallRig(t, true)
		r.put(t, r.path(), own)
		r.installed(t, r.in.install())
		if got := r.read(t, r.path()+".old"); !bytes.Equal(got, own) {
			t.Errorf("the replaced unit was not kept:\n%s", got)
		}
	})
	t.Run("a unit in another directory, forced", func(t *testing.T) {
		r := newInstallRig(t, true)
		other := filepath.Join(r.lib, serviceUnitName)
		r.put(t, other, own)
		r.installed(t, r.in.install())
		if got := r.read(t, other); !bytes.Equal(got, own) {
			t.Errorf("%s was changed", other)
		}
	})
}

// systemd's own parser has the last word on the unit, where it is
// installed. It also reports on the machine's other units and does not
// always fail for problems in this one, so only its lines about this unit
// count. Before systemd 254 the two restart backoff settings are unknown,
// as the unit says.
func TestUnitSystemdVerify(t *testing.T) {
	analyze, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("systemd-analyze is not installed")
	}
	exe, err := os.Executable() // ExecStart must name an executable that exists
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, serviceUnitName)
	for _, memory := range [][2]string{{"70%", "80%"}, {"2560M", "3072M"}} {
		if err := os.WriteFile(path, renderUnit(exe, filepath.Join(dir, "hyperion-ims.yaml"), memory[0], memory[1]), 0o644); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		out, err := exec.CommandContext(ctx, analyze, "verify", "--man=no", path).CombinedOutput()
		cancel()
		about := 0
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.HasPrefix(line, path+":") && !strings.HasPrefix(line, serviceUnitName+":") {
				continue
			}
			about++
			if strings.Contains(line, "'RestartSteps'") || strings.Contains(line, "'RestartMaxDelaySec'") {
				continue
			}
			t.Errorf("systemd-analyze: %s", line)
		}
		t.Logf("MemoryHigh=%s MemoryMax=%s: systemd-analyze verify: %v, %d lines about the unit", memory[0], memory[1], err, about)
	}
}

func TestLocalPrefixes(t *testing.T) {
	got, err := localPrefixes("447700900, 441632960")
	if err != nil || !slices.Equal(got, []string{"447700900", "441632960"}) {
		t.Fatal(got, err)
	}
	for _, s := range []string{"", "0", "07700", "44+7", "4477,", ",44", "1,   ,2", "1234567890123456"} {
		if _, err := localPrefixes(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
