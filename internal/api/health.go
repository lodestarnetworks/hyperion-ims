package api

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/app"
	"lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/gopool"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/timerwheel"
	"lodestarnetworks.co.uk/hyperion-ims/internal/trace"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// Liveness: the node is alive while the work it does still gets done. The
// timer wheel (retransmissions, transaction and registration timers) must
// fire a timer, the goroutine pool must run a task, and every SIP UDP
// listener that has answered an OPTIONS from this node must still answer
// one. That request goes through the listener's sockets, the parser, the
// flood guard, the transaction layer and the goroutine pool, as a phone's
// does, and is answered there (internal/app/liveness.go): the functions
// do not count it among their OPTIONS, and the trace does not keep it.
//
// A listener that never answered is not held to it: a host firewall may
// drop what the node sends itself on an address. Such a listener is tried
// again once every livenessRetry, without anyone waiting for it, and is
// held to answering once it has. An IPsec protected port takes nothing
// from outside a security association, and a listener on a floating
// address that another node of the cluster holds now cannot be reached
// here, so neither is probed.
//
// One failed attempt is not enough: a node that is merely busy, or a
// datagram lost on a full socket, is not a node to restart. A check fails
// when it has not passed for livenessGrace.
//
// The parts of a check run at the same time and each gives up after
// livenessWait, so a check takes about that long at most, however many
// listeners the node has.
//
// Nobody waits for a check. The monitors on a node give /healthz and
// /readyz well under a second, so those answer at once with the result of
// the last check that ended, and a check starts in the background when
// that result is livenessEvery old. Before the first check ends there is
// no result, and the node counts as alive.
var (
	livenessEvery = 2 * time.Second  // a check starts when the last one ended at least this long ago
	livenessWait  = 2 * time.Second  // how long one attempt waits for an answer
	livenessGrace = 15 * time.Second // how long a check may go without passing
	livenessRetry = time.Minute      // how often a listener that never answered is tried again
)

type liveness struct {
	mu      sync.Mutex
	started time.Time            // the first check: what never passed is measured from it
	at      time.Time            // when the last check ended
	err     error                // its result
	running bool                 // a check is in progress
	since   time.Time            // when the check in progress began
	passed  map[string]time.Time // when each part last passed, by key
	tried   map[string]time.Time // when each listener that never answered was last tried
}

// liveCheck is what one check runs with, taken from the settings above
// when it starts: neither the check nor the probes it leaves running in
// the background read them again.
type liveCheck struct {
	wait, grace, retry time.Duration
	engine             []livePart // what it tries besides the listeners
}

// engineParts are what a check tries besides the listeners: that the timer
// wheel fires a timer and that the goroutine pool runs a task, each waited
// for up to wait (tests replace them).
var engineParts = func(wait time.Duration) []livePart {
	return []livePart{
		{key: "timers", name: "timers", try: func() error { return timersRun(wait) }},
		{key: "tasks", name: "tasks", try: func() error { return tasksRun(wait) }},
	}
}

// newCheck takes what a check runs with from the settings.
func newCheck() liveCheck {
	return liveCheck{wait: livenessWait, grace: livenessGrace, retry: livenessRetry, engine: engineParts(livenessWait)}
}

// livePart is one thing a check tries.
type livePart struct {
	key      string // what its history is kept under
	name     string // what a failure is reported as
	listener bool   // a listener is held to answering only once it has
	try      func() error
}

// errNotHere: the listener's address is not on this host now (a floating
// address that another node of the cluster holds), so the node cannot
// probe it.
var errNotHere = errors.New("its address is not on this host")

// Live reports whether the node is working (nil) or what has stopped. It
// is what /healthz reports, and what a service manager's watchdog should
// be fed from. It never waits for a check: it gives the result of the
// last one that ended, and starts the next in the background when that
// one ended livenessEvery ago or more.
func (s *Server) Live() error {
	l := &s.live
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if !l.running && (l.at.IsZero() || now.Sub(l.at) >= livenessEvery) {
		if l.passed == nil {
			l.started, l.passed, l.tried = now, map[string]time.Time{}, map[string]time.Time{}
		}
		l.running, l.since = true, now
		c := newCheck()
		go func() {
			// However the check goes, it ends, so that the next can start.
			defer safe.Handle(s.Log, "liveness check", func(any) { l.end(errors.New("the liveness check failed")) })
			l.end(l.run(s.App, s.Log, c))
		}()
	}
	// A check that goes on past its own limits waits on something slow,
	// or stuck. Like anything else it checks, that fails the node once it
	// has lasted livenessGrace; until then the last result stands (none
	// before the first check ends).
	if d := now.Sub(l.since); l.running && d >= livenessGrace {
		return fmt.Errorf("the liveness check has not finished in %s", d.Round(time.Second))
	}
	return l.err
}

// end records the result of the check in progress.
func (l *liveness) end(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.running {
		return
	}
	l.err, l.at, l.running = err, time.Now(), false
}

// run makes one check and returns its result.
func (l *liveness) run(a *app.App, log *slog.Logger, c liveCheck) error {
	start := time.Now()
	parts := slices.Clone(c.engine)
	var later []livePart // listeners tried again in the background
	l.plan(a.TM.Listeners(), hostAddrs(), start, c, &parts, &later)
	for _, p := range later {
		safe.Go(log, "liveness probe", func() {
			if p.try() == nil {
				l.mu.Lock()
				defer l.mu.Unlock()
				l.passed[p.key] = time.Now()
			}
		})
	}
	errs := make([]error, len(parts))
	var wg sync.WaitGroup
	for i, p := range parts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !safe.Run(log, "liveness check", func() { errs[i] = p.try() }) {
				errs[i] = errors.New("its check failed")
			}
		}()
	}
	wg.Wait()
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	var failed []string
	for i, p := range parts {
		err := errs[i]
		since, held := l.passed[p.key]
		switch {
		case err == nil:
			l.passed[p.key] = now
			continue
		case errors.Is(err, errNotHere):
			// Its address is held elsewhere: it starts afresh when it
			// comes back.
			delete(l.passed, p.key)
			continue
		case !held && p.listener:
			continue // it never answered
		case !held:
			since = l.started
		}
		if d := now.Sub(since); d >= c.grace {
			failed = append(failed, fmt.Sprintf("%s: %v for %s", p.name, err, d.Round(time.Second)))
		}
	}
	if len(failed) == 0 {
		return nil
	}
	slices.Sort(failed)
	return errors.New(strings.Join(failed, "; "))
}

// plan adds the listeners a check tries to parts: those that answered
// before, and those not tried yet. Those that were tried and never
// answered go to later once every livenessRetry (c.retry). What it knows
// of listeners that were closed, it forgets. here holds the addresses of
// this host (nil when they are not known).
func (l *liveness) plan(listeners []*transport.Listener, here map[netip.Addr]bool, now time.Time, c liveCheck, parts, later *[]livePart) {
	l.mu.Lock()
	defer l.mu.Unlock()
	open := map[string]bool{}
	for _, p := range c.engine {
		open[p.key] = true
	}
	for _, ln := range listeners {
		if ln.Proto() != "UDP" || strings.HasPrefix(ln.Cfg.Name, "pcscf-ipsec-") {
			continue
		}
		bind, host, port := ln.LocalAddr(), ln.Host(), ln.Port()
		// Known by address too: a listener moved to another one starts
		// afresh.
		p := livePart{key: ln.Cfg.Name + " " + bind.String(), name: "listener " + ln.Cfg.Name, listener: true,
			try: func() error { return answersOptions(bind, host, port, c.wait) }}
		if a := bind.Addr().Unmap().WithZone(""); here != nil && !a.IsUnspecified() && !a.IsLoopback() && !here[a] {
			// A floating address another node holds now. Were the probe
			// sent from it (a host may allow binding addresses it does
			// not have), it would go to that node.
			p.try = func() error { return errNotHere }
		}
		open[p.key] = true
		_, answered := l.passed[p.key]
		tried, ok := l.tried[p.key]
		switch {
		case answered:
			*parts = append(*parts, p)
		case !ok:
			l.tried[p.key] = now
			*parts = append(*parts, p)
		case now.Sub(tried) >= c.retry:
			l.tried[p.key] = now
			*later = append(*later, p)
		}
	}
	for key := range l.passed {
		if !open[key] {
			delete(l.passed, key)
		}
	}
	for key := range l.tried {
		if !open[key] {
			delete(l.tried, key)
		}
	}
}

// hostAddrs returns the addresses of this host's interfaces, or nil when
// they cannot be listed.
func hostAddrs() map[netip.Addr]bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	here := map[netip.Addr]bool{}
	for _, x := range addrs {
		if n, ok := x.(*net.IPNet); ok {
			if a, ok := netip.AddrFromSlice(n.IP); ok {
				here[a.Unmap()] = true
			}
		}
	}
	return here
}

// timersRun checks that the timer wheel fires a short timer within wait.
func timersRun(wait time.Duration) error {
	fired := make(chan struct{})
	timerwheel.Default.AfterFunc(10*time.Millisecond, func() { close(fired) })
	select {
	case <-fired:
		return nil
	case <-time.After(wait):
		return errors.New("a timer did not fire")
	}
}

// tasksRun checks that the goroutine pool runs a task within wait.
func tasksRun(wait time.Duration) error {
	ran := make(chan struct{})
	gopool.Default.Go(func() { close(ran) })
	select {
	case <-ran:
		return nil
	case <-time.After(wait):
		return errors.New("a task did not run")
	}
}

// answersOptions sends an OPTIONS for the listener itself to its socket,
// from its own address (one the flood guard trusts), and waits up to wait
// for any response: an error response proves the engine works as well as
// a 200. Its Call-ID marks it as a probe (trace.ProbeCallID).
func answersOptions(bind netip.AddrPort, host string, port int, wait time.Duration) error {
	dst := bind
	if dst.Addr().IsUnspecified() {
		lo := netip.IPv6Loopback()
		if dst.Addr().Is4() || dst.Addr().Is4In6() {
			lo = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		}
		dst = netip.AddrPortFrom(lo, dst.Port())
	}
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst.Addr(), 0)))
	if errors.Is(err, syscall.EADDRNOTAVAIL) {
		return errNotHere
	}
	if err != nil {
		return err
	}
	defer c.Close()
	me := netip.MustParseAddrPort(c.LocalAddr().String())
	branch := sip.NewBranch()
	m := &sip.Message{Method: sip.MethodOptions, RequestURI: "sip:" + sip.HostPort(host, port)}
	m.Set(sip.HdrVia, sip.FormatVia("UDP", sip.BracketHost(me.Addr().String()), int(me.Port()), branch, true))
	m.Set(sip.HdrMaxForwards, "70")
	m.Set(sip.HdrFrom, "<sip:liveness@"+sip.BracketHost(me.Addr().String())+">;tag="+sip.NewTag())
	m.Set(sip.HdrTo, "<sip:"+sip.HostPort(host, port)+">")
	m.Set(sip.HdrCallID, trace.ProbeCallID())
	m.Set(sip.HdrCSeq, "1 "+sip.MethodOptions)
	m.Set(sip.HdrContentLength, "0")
	req := m.Bytes()
	deadline := time.Now().Add(wait)
	buf := make([]byte, 4096)
	// Sent again every half second (RFC 3261 §17.1.2.2 timer E), in case a
	// datagram is lost.
	for time.Now().Before(deadline) {
		if _, err := c.WriteToUDPAddrPort(req, dst); err != nil {
			return err
		}
		until := time.Now().Add(500 * time.Millisecond)
		if until.After(deadline) {
			until = deadline
		}
		_ = c.SetReadDeadline(until)
		for {
			n, err := c.Read(buf)
			if err != nil {
				break
			}
			if resp, err := sip.Parse(buf[:n]); err == nil && !resp.IsRequest() {
				if via, ok := resp.TopVia(); ok && strings.Contains(via.Params, branch) {
					return nil
				}
			}
		}
	}
	return errors.New("OPTIONS was not answered")
}

// healthz is 200 while the node is alive, and 503 naming what stopped.
func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	if err := s.Live(); err != nil {
		http.Error(w, "unhealthy: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write([]byte("ok\n"))
}

// ready is 200 when the node can take traffic: it is alive and it
// listens. Its body is then exactly "ready" and a newline, which the
// monitors on a node compare whole. Whether the functions that ask the
// HSS (the I-CSCF and the S-CSCF, over Cx) have it open does not make the
// node unready: phones registered already keep calling while the HSS is
// away, and the other nodes of a cluster use the same HSS, so neither a
// restart nor a failover would help. /readyz?verbose=1 names, on lines
// under "ready", each of those functions without the HSS; a monitor that
// wants the HSS to count asks for /readyz?diameter=1, which is then 503
// naming them.
func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	if len(s.App.TM.Listeners()) == 0 {
		http.Error(w, "no listeners", http.StatusServiceUnavailable)
		return
	}
	if err := s.Live(); err != nil {
		http.Error(w, "unhealthy: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	if s.App.TL.CallDraining() {
		http.Error(w, "draining ordinary calls", http.StatusServiceUnavailable)
		return
	}
	lines := []string{"ready"}
	q := r.URL.Query()
	if diameter, verbose := q.Get("diameter") == "1", q.Get("verbose") == "1"; diameter || verbose {
		var notes []string
		nodes := s.App.DiameterNodes()
		for _, fn := range []string{"icscf", "scscf"} {
			if n := nodes[fn]; n != nil && !hssOpen(n.Peers()) {
				notes = append(notes, "no connection to the HSS (Diameter Cx) open for the "+fn)
			}
		}
		if len(notes) > 0 && diameter {
			http.Error(w, strings.Join(notes, "; "), http.StatusServiceUnavailable)
			return
		}
		if verbose {
			lines = append(lines, notes...)
		}
	}
	_, _ = w.Write([]byte(strings.Join(lines, "\n") + "\n"))
}

// hssOpen reports whether a function has a Diameter peer open with which
// it negotiated Cx (TS 29.229), the HSS or an agent relaying to it, or
// none configured that would.
func hssOpen(peers []diameter.PeerInfo) bool {
	cx := diameter.AppName(diameter.AppCx)
	waiting := false
	for _, p := range peers {
		if p.State == diameter.StateOpen.String() {
			if slices.Contains(p.Applications, cx) {
				return true
			}
			continue
		}
		// A closed peer lists the applications configured for it; one
		// configured without any takes them all.
		if len(p.Applications) == 0 || slices.ContainsFunc(p.Applications, func(a string) bool {
			return strings.EqualFold(a, cx) || a == "*" || a == strconv.Itoa(int(diameter.AppCx))
		}) {
			waiting = true
		}
	}
	return !waiting
}
