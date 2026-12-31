package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// floatingConfig writes a configuration with floating addresses, each given
// as "address interface".
func floatingConfig(t *testing.T, enabled bool, addrs ...string) (path, data string) {
	t.Helper()
	data = t.TempDir()
	var b strings.Builder
	fmt.Fprintf(&b, "node: {name: hx1, site: lab}\ndata: {dir: %s}\ncluster:\n  enabled: %v\n  floating:\n", data, enabled)
	for _, a := range addrs {
		ip, iface, _ := strings.Cut(a, " ")
		fmt.Fprintf(&b, "    - {address: %q, interface: %s}\n", ip, iface)
	}
	path = filepath.Join(t.TempDir(), "hyperion-ims.yaml")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, data
}

// The unit runs -release-floating whenever the service has stopped: also
// after a clean stop, without floating addresses, or because its
// configuration cannot be read. It returns in every case, and says no more
// than it has to.
func TestReleaseFloatingNothingToDo(t *testing.T) {
	run := func(path string) string {
		var out bytes.Buffer
		releaseFloating(path, &out)
		return out.String()
	}
	broken := filepath.Join(t.TempDir(), "broken.yaml")
	if err := os.WriteFile(broken, []byte("cluster: {floating: [{address: 192.0.2.10/24, interface: lo}], unheard_of: 1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"missing": filepath.Join(t.TempDir(), "none.yaml"), "not valid": broken} {
		if got := run(path); !strings.HasPrefix(got, "hyperion-ims: floating addresses not looked for: ") {
			t.Errorf("%s configuration: %q", name, got)
		}
	}
	none, _ := floatingConfig(t, true)
	stopped, data := floatingConfig(t, true, "192.0.2.10/24 lo", "2001:db8::10/64 lo", "192.0.2.11/24 hxnone", "nonsense lo")
	off, _ := floatingConfig(t, false, "127.0.0.1/8 lo")
	for name, path := range map[string]string{"no floating address": none, "none left": stopped, "no cluster": off} {
		if got := run(path); got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
	// A process that runs keeps its addresses, and its lock.
	lock, err := lockInstance(data)
	if err != nil {
		t.Fatal(err)
	}
	if got := run(stopped); !strings.Contains(got, "left to the process that runs") {
		t.Errorf("while the service runs: %q", got)
	}
	lock.Close()
	if instanceRunning(data) || instanceRunning(t.TempDir()) {
		t.Error("a process is taken to run where none does")
	}
	if again, err := lockInstance(data); err != nil {
		t.Errorf("the lock was not left alone: %v", err)
	} else {
		again.Close()
	}
}
