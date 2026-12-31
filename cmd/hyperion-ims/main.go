// Command hyperion-ims runs the Hyperion IMS core: P-CSCF, I-CSCF and
// S-CSCF in one process (any subset per node), with the operator console.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"lodestarnetworks.co.uk/hyperion-ims/internal/api"
	"lodestarnetworks.co.uk/hyperion-ims/internal/app"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/luarun"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/relay"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version":
			fmt.Println("Hyperion IMS", app.Version)
			return
		case "default-config":
			b, _ := config.Default().Marshal()
			os.Stdout.Write(b)
			return
		case "relay":
			runRelay(os.Args[2:])
			return
		case "setup":
			runSetup(os.Args[2:])
			return
		case "install":
			runInstall(os.Args[2:])
			return
		case "import-voicemail":
			runImportVoicemail(os.Args[2:])
			return
		case "cluster":
			runClusterCommand(os.Args[2:])
			return
		case "lua":
			// A call script written for FreeSWITCH's mod_lua, started by
			// the application server for a script number (docs/SCRIPTS.md).
			if len(os.Args) < 3 {
				fmt.Fprintln(os.Stderr, "usage: hyperion-ims lua <script.lua> [arguments]")
				os.Exit(2)
			}
			if err := luarun.RunSession(os.Args[2], os.Args[3:]); err != nil {
				fmt.Fprintln(os.Stderr, "hyperion-ims lua:", err)
				os.Exit(1)
			}
			return
		}
	}
	path := flag.String("config", envOr("HIMS_CONFIG", "/etc/hyperion-ims/hyperion-ims.yaml"), "configuration file")
	check := flag.Bool("check", false, "validate the configuration and exit")
	release := flag.Bool("release-floating", false, "remove the floating addresses that a killed service left on this host's interfaces, and exit (the service's unit runs this)")
	flag.Parse()
	if clusterAfterFlags(*path) {
		return
	}
	if *release {
		releaseFloating(*path, os.Stdout)
		return
	}

	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hyperion-ims:", err)
		os.Exit(1)
	}
	if v := adminPassword(*path); v != "" {
		cfg.Security.AdminPassword = v
	}
	if err := cfg.Validate(); err != nil {
		var p config.Problems
		if errors.As(err, &p) {
			for _, x := range p {
				fmt.Fprintln(os.Stderr, "  -", x)
			}
		}
		fmt.Fprintln(os.Stderr, "hyperion-ims: configuration invalid")
		os.Exit(2)
	}
	if *check {
		fmt.Println("configuration OK")
		return
	}
	log := newLogger(cfg.Log)
	slog.SetDefault(log)
	if err := os.MkdirAll(cfg.Data.Dir, 0o750); err != nil {
		log.Error("data directory", "err", err)
		os.Exit(1)
	}
	switch lock, err := lockInstance(cfg.Data.Dir); {
	case errors.Is(err, errInstanceRunning) || err != nil && (cfg.Cluster.MobileRestartPeer != "" || cfg.Cluster.FloatingPermit != ""):
		log.Error("startup", "err", err)
		os.Exit(1)
	case err != nil:
		// A file system without locks, say: start all the same.
		log.Warn("instance lock not taken: nothing stops a second process from sharing the SIP ports", "err", err)
	default:
		defer lock.Close()
	}
	a, err := app.New(cfg, log)
	if err != nil {
		log.Error("startup", "err", err)
		os.Exit(1)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := a.Start(ctx); err != nil {
		log.Error("startup", "err", err)
		os.Exit(1)
	}
	if _, err := a.Versions.Save(cfg, "system", ""); err != nil {
		log.Warn("configuration history", "err", err)
	}
	console := api.New(a, *path, log)
	srv := &http.Server{Addr: cfg.HTTP.Listen, Handler: console.Handler(), ReadHeaderTimeout: 10 * time.Second}
	ln, err := net.Listen("tcp", cfg.HTTP.Listen)
	if err != nil {
		log.Error("console listener", "err", err)
		os.Exit(1)
	}
	for _, addr := range cfg.HTTP.MetricsListen {
		mln, err := net.Listen("tcp", addr)
		if err != nil {
			// Monitoring is not worth refusing to carry calls for.
			log.Error("metrics listener", "addr", addr, "err", err)
			continue
		}
		msrv := &http.Server{Handler: console.MetricsHandler(), ReadHeaderTimeout: 10 * time.Second}
		go func() { _ = msrv.Serve(mln) }()
		log.Info("metrics", "addr", addr)
	}
	scheme := "http"
	if cfg.HTTP.TLSCert != "" {
		scheme = "https"
	}
	go func() {
		var err error
		if cfg.HTTP.TLSCert != "" {
			err = srv.ServeTLS(ln, cfg.HTTP.TLSCert, cfg.HTTP.TLSKey)
		} else {
			err = srv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("console", "err", err)
		}
	}()
	log.Info("Hyperion IMS running", "version", app.Version, "console", scheme+"://"+cfg.HTTP.Listen, "domain", cfg.IMS.Domain,
		"pcscf", cfg.PCSCF.Enabled, "icscf", cfg.ICSCF.Enabled, "scscf", cfg.SCSCF.Enabled)

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for s := range sig {
		if s == syscall.SIGHUP {
			notes, err := console.ReloadConfig()
			for _, n := range notes {
				log.Warn(n)
			}
			if err != nil {
				log.Error("reload failed; keeping the running configuration", "err", err)
			} else {
				log.Info("configuration reloaded")
			}
			continue
		}
		break
	}
	log.Info("shutting down")
	a.Stopping()
	sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = srv.Shutdown(sctx)
	scancel()
	a.Close()
}

var errInstanceRunning = errors.New("another hyperion-ims is running")

// lockInstance takes the lock that one hyperion-ims process at a time holds
// on its data directory, before any listener opens. The SIP UDP ports are
// opened with SO_REUSEPORT so that several sockets of the process read
// them, and a second process would join them unnoticed: the kernel would
// spread the subscribers' traffic over both. The lock goes with the
// process, however it ends; the caller keeps the file open until then.
func lockInstance(dir string) (*os.File, error) {
	path := filepath.Join(dir, "hyperion-ims.lock")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o640)
	if err != nil {
		return nil, fmt.Errorf("instance lock: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			holder, _ := os.ReadFile(path)
			return nil, fmt.Errorf("%w (pid %s) with the data directory %s", errInstanceRunning, strings.TrimSpace(string(holder)), dir)
		}
		return nil, fmt.Errorf("instance lock %s: %w", path, err)
	}
	if err := f.Truncate(0); err == nil {
		_, _ = f.WriteAt([]byte(strconv.Itoa(os.Getpid())+"\n"), 0)
	}
	return f, nil
}

// adminPassword is HIMS_ADMIN_PASSWORD, from the environment or else from
// the env file setup writes beside the configuration (the systemd unit
// loads the same file).
func adminPassword(cfgPath string) string {
	if v := os.Getenv("HIMS_ADMIN_PASSWORD"); v != "" {
		return v
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(cfgPath), "env"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "HIMS_ADMIN_PASSWORD="); ok {
			return strings.Trim(v, `"'`)
		}
	}
	return ""
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func newLogger(c config.Log) *slog.Logger {
	level := slog.LevelInfo
	switch strings.ToLower(c.Level) {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	opts := &slog.HandlerOptions{Level: level}
	if strings.ToLower(c.Format) == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

// runRelay starts a plain record-routing stateful proxy on the Hyperion
// engine, for benchmarking the SIP core against other proxies.
func runRelay(args []string) {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:7061", "UDP address")
	workers := fs.Int("workers", 4, "UDP sockets (SO_REUSEPORT)")
	gogc := fs.Int("gogc", 1000, "GOGC (-1: collect only at -memlimit)")
	memlimit := fs.Int("memlimit", 0, "soft memory limit in MB")
	heapProfile := fs.String("heapprofile", "", "write a heap profile here on exit (after a collection)")
	alias := fs.String("alias", "", "comma separated host names that address this relay")
	hosts := fs.String("hosts", "", "static host table: name=ip:port,name2=ip:port")
	_ = fs.Parse(args)
	debug.SetGCPercent(*gogc)
	if *memlimit > 0 {
		debug.SetMemoryLimit(int64(*memlimit) << 20)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	tm := transport.NewManager(log)
	tl := txn.NewLayer(tm, log)
	res := proxy.NewResolver()
	var entries []proxy.HostEntry
	for _, h := range strings.Split(*hosts, ",") {
		if name, addr, ok := strings.Cut(strings.TrimSpace(h), "="); ok {
			entries = append(entries, proxy.HostEntry{Host: name, Addresses: []string{addr}})
		}
	}
	res.SetHosts(entries)
	eng := proxy.NewEngine(tl, tm, res, log)
	var aliases []string
	for _, a := range strings.Split(*alias, ",") {
		if a = strings.TrimSpace(a); a != "" {
			aliases = append(aliases, a)
		}
	}
	node := eng.NewNode(relay.Relay{}, proxy.NodeConfig{Aliases: aliases})
	ap, err := netip.ParseAddrPort(*listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	l, err := tm.Listen(transport.ListenerConfig{Name: "relay", Proto: "UDP", Addr: ap, Workers: *workers}, node.Handler())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	node.SetListeners([]*transport.Listener{l})
	fmt.Println("relay listening on", ap)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	if *heapProfile != "" {
		if f, err := os.Create(*heapProfile); err == nil {
			runtime.GC()
			_ = pprof.WriteHeapProfile(f)
			f.Close()
		}
	}
	tm.Close()
}
