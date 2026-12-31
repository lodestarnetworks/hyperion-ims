package main

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

// releaseFloating removes the floating addresses of the configuration at
// path that a service which was killed left on this host's interfaces. The
// service's unit runs it each time the service has stopped, for whatever
// reason. It says what it could not do and never fails: the kernel removes
// such addresses too, some seconds later.
//
// Only what the service itself put there goes (failover.Reclaim). An address
// that an operator or another tool has configured stays.
func releaseFloating(path string, out io.Writer) {
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(out, "hyperion-ims: floating addresses not looked for: %v\n", err)
		return
	}
	if !cfg.Cluster.Enabled || len(cfg.Cluster.Floating) == 0 {
		return
	}
	if instanceRunning(cfg.Data.Dir) {
		// Started by hand, say, so that the service's own start was refused.
		fmt.Fprintf(out, "hyperion-ims: floating addresses left to the process that runs with the data directory %s\n", cfg.Data.Dir)
		return
	}
	for _, f := range cfg.Cluster.Floating {
		p, err := netip.ParsePrefix(f.Address)
		if err != nil {
			continue
		}
		removed, err := failover.Reclaim(failover.Address{Prefix: p, Interface: f.Interface, Keep: failover.KeepFor(cfg.Cluster.DeadAfter.Duration)})
		if err != nil {
			fmt.Fprintf(out, "hyperion-ims: floating address %v not removed from %s: %v\n", p, f.Interface, err)
		} else if removed {
			fmt.Fprintf(out, "hyperion-ims: floating address %v removed from %s\n", p, f.Interface)
		}
	}
}

// instanceRunning reports whether a hyperion-ims process holds the data
// directory (lockInstance), without changing anything there.
func instanceRunning(dir string) bool {
	f, err := os.Open(filepath.Join(dir, "hyperion-ims.lock"))
	if err != nil {
		return false
	}
	defer f.Close()
	return errors.Is(unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB), unix.EWOULDBLOCK)
}
