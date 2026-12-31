// Command hyperion-ims-probe simulates IMS handsets against a P-CSCF
// (registration with IMS AKA, reg event, calls, messages), generates IMS
// load, and benchmarks any SIP proxy with a neutral relay scenario.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TS 35.207 test set 1 keys, as seeded by Hyperion HSS -seed-demo.
const (
	demoK   = "465b5ce8b199b49faa5f0a2ee238a6bc"
	demoOPc = "cd63cb71954a9f4e48a5994e37a02baf"
)

type common struct {
	pcscf   string
	domain  string
	k, opc  string
	local   string
	expires int
}

func flags(fs *flag.FlagSet) *common {
	c := &common{}
	fs.StringVar(&c.pcscf, "pcscf", "127.0.0.1:5060", "P-CSCF address")
	fs.StringVar(&c.domain, "domain", "ims.mnc070.mcc999.3gppnetwork.org", "home domain")
	fs.StringVar(&c.k, "k", demoK, "K (hex)")
	fs.StringVar(&c.opc, "opc", demoOPc, "OPc (hex)")
	fs.StringVar(&c.local, "local", "127.0.0.1:0", "local address")
	fs.IntVar(&c.expires, "expires", 600, "registration expiry")
	return c
}

func (c *common) ue(t *ua.Transport, imsi, msisdn string) *ua.UA {
	ap, err := netip.ParseAddrPort(c.pcscf)
	if err != nil {
		die(err)
	}
	u, err := ua.New(t, ua.Config{IMSI: imsi, Domain: c.domain, K: c.k, OPc: c.opc, MSISDN: msisdn, PCSCF: ap})
	if err != nil {
		die(err)
	}
	return u
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "probe:", err)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: hyperion-ims-probe register|call|message|load-reg|load-call|lab-reconnect|lab-audio|relay-bench|responder|n5-inventory [flags]")
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "n5-inventory":
		os.Exit(n5Inventory(args, os.Stdout))
	case "register":
		register(args)
	case "call":
		call(args)
	case "message":
		message(args)
	case "load-reg":
		loadReg(args)
	case "load-call":
		loadCall(args)
	case "lab-reconnect":
		if err := labReconnect(args, os.Stdin, os.Stdout); err != nil {
			die(err)
		}
	case "lab-audio":
		if err := labAudio(args); err != nil {
			die(err)
		}
	case "lab-calls":
		if err := labCalls(args, os.Stdin, os.Stdout); err != nil {
			die(err)
		}
	case "lab-calls-join":
		if err := labCallsJoin(args, os.Stdout); err != nil {
			die(err)
		}
	case "relay-bench":
		relayBench(args)
	case "responder":
		responder(args)
	default:
		die(fmt.Errorf("unknown command %q", cmd))
	}
}

// ---------------------------------------------------------------- functional

func register(args []string) {
	fs := flag.NewFlagSet("register", flag.ExitOnError)
	c := flags(fs)
	imsi := fs.String("imsi", "999700000000001", "IMSI")
	sub := fs.Bool("subscribe", true, "subscribe to the reg event")
	dereg := fs.Bool("deregister", false, "deregister afterwards")
	_ = fs.Parse(args)
	t, err := ua.Listen(c.local)
	if err != nil {
		die(err)
	}
	u := c.ue(t, *imsi, "")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	if err := u.Register(ctx, c.expires); err != nil {
		die(err)
	}
	fmt.Printf("REGISTERED %s in %s\n  Service-Route: %v\n  P-Associated-URI: %v\n", u.IMPU, time.Since(start).Round(time.Millisecond), u.ServiceRoute, u.Associated)
	if *sub {
		res, err := u.SubscribeReg(ctx)
		if err != nil {
			die(err)
		}
		fmt.Printf("SUBSCRIBE reg: %d %s\n", res.StatusCode, res.Reason)
		time.Sleep(500 * time.Millisecond)
		fmt.Printf("NOTIFY received: %d\n", u.Notifies.Load())
	}
	if *dereg {
		if err := u.Register(ctx, 0); err != nil {
			die(err)
		}
		fmt.Println("DEREGISTERED")
	}
}

func call(args []string) {
	fs := flag.NewFlagSet("call", flag.ExitOnError)
	c := flags(fs)
	a := fs.String("a", "999700000000001", "caller IMSI")
	b := fs.String("b", "999700000000003", "callee IMSI")
	target := fs.String("to", "tel:+447700900003", "dialled URI")
	rtp := fs.Bool("rtp", false, "verify bidirectional PCMA via a relay on the P-CSCF IPv4 address")
	localB := fs.String("local-b", "", "separate callee bind address for call")
	hold := fs.Duration("hold", time.Second, "call duration")
	_ = fs.Parse(args)
	ta, err := ua.Listen(c.local)
	if err != nil {
		die(err)
	}
	if *localB == "" {
		*localB = c.local
	}
	tb, err := ua.Listen(*localB)
	if err != nil {
		die(err)
	}
	ua1, ua2 := c.ue(ta, *a, ""), c.ue(tb, *b, "")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for _, u := range []*ua.UA{ua1, ua2} {
		if err := u.Register(ctx, c.expires); err != nil {
			die(fmt.Errorf("%s: %w", u.IMPU, err))
		}
		fmt.Println("REGISTERED", u.IMPU)
	}
	var media *mediaCheck
	if *rtp {
		media, err = openMedia(ua1, ua2)
		if err != nil {
			die(err)
		}
		defer media.a.Close()
		defer media.b.Close()
	}
	start := time.Now()
	d, res, err := ua1.Call(ctx, *target)
	if err != nil {
		if res != nil {
			fmt.Println(res.String())
		}
		die(err)
	}
	fmt.Printf("ANSWERED in %s (route set %v)\n", time.Since(start).Round(time.Millisecond), d.RouteSet)
	answered := time.Now()
	if media != nil {
		if err := media.verify(res.Body); err != nil {
			_, _ = releaseCall(ua1, d)
			die(err)
		}
	}
	var calleeEnded <-chan struct{}
	if bd := ua2.Dialog(d.CallID); bd != nil {
		calleeEnded = bd.Ended
	}
	select {
	case <-time.After(*hold):
	case <-d.Ended:
		// The network ended the call (operator, credit, bearer loss).
		fmt.Printf("ENDED BY THE NETWORK after %s\n", time.Since(answered).Round(time.Millisecond))
		select {
		case <-calleeEnded:
			fmt.Println("CALLEE ENDED TOO")
		case <-time.After(2 * time.Second):
			fmt.Println("CALLEE GOT NO BYE")
			os.Exit(1)
		}
		return
	}
	bye, err := releaseCall(ua1, d)
	if err != nil {
		die(err)
	}
	fmt.Printf("BYE: %d %s\n", bye.StatusCode, bye.Reason)
	msgCtx, msgCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer msgCancel()
	res2, err := ua1.SendMessage(msgCtx, *target, "Hello from Hyperion IMS")
	if err == nil {
		fmt.Printf("MESSAGE: %d %s (callee received %d)\n", res2.StatusCode, res2.Reason, ua2.Messages.Load())
	}
}

func message(args []string) {
	fs := flag.NewFlagSet("message", flag.ExitOnError)
	c := flags(fs)
	a := fs.String("a", "999700000000001", "sender IMSI")
	to := fs.String("to", "tel:+447700900003", "recipient")
	_ = fs.Parse(args)
	t, err := ua.Listen(c.local)
	if err != nil {
		die(err)
	}
	u := c.ue(t, *a, "")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := u.Register(ctx, c.expires); err != nil {
		die(err)
	}
	res, err := u.SendMessage(ctx, *to, "Hello")
	if err != nil {
		die(err)
	}
	fmt.Printf("MESSAGE: %d %s\n", res.StatusCode, res.Reason)
}

// ---------------------------------------------------------------- statistics

type stats struct {
	mu   sync.Mutex
	lat  []time.Duration
	ok   atomic.Int64
	fail atomic.Int64
	errs sync.Map
}

func (s *stats) add(d time.Duration, err error) {
	if err != nil {
		s.fail.Add(1)
		k := err.Error()
		if len(k) > 80 {
			k = k[:80]
		}
		v, _ := s.errs.LoadOrStore(k, new(atomic.Int64))
		v.(*atomic.Int64).Add(1)
		return
	}
	s.ok.Add(1)
	s.mu.Lock()
	s.lat = append(s.lat, d)
	s.mu.Unlock()
}

type report struct {
	Scenario string             `json:"scenario"`
	Target   string             `json:"target"`
	Duration float64            `json:"duration_seconds"`
	OK       int64              `json:"ok"`
	Failed   int64              `json:"failed"`
	Rate     float64            `json:"rate_per_second"`
	P50ms    float64            `json:"p50_ms"`
	P90ms    float64            `json:"p90_ms"`
	P99ms    float64            `json:"p99_ms"`
	MaxMs    float64            `json:"max_ms"`
	Errors   map[string]int64   `json:"errors,omitempty"`
	Extra    map[string]float64 `json:"extra,omitempty"`
}

func (s *stats) report(scenario, target string, elapsed time.Duration) report {
	s.mu.Lock()
	lat := append([]time.Duration(nil), s.lat...)
	s.mu.Unlock()
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	pct := func(p float64) float64 {
		if len(lat) == 0 {
			return 0
		}
		i := int(float64(len(lat)-1) * p)
		return float64(lat[i].Microseconds()) / 1000
	}
	r := report{Scenario: scenario, Target: target, Duration: elapsed.Seconds(), OK: s.ok.Load(), Failed: s.fail.Load(),
		Rate: float64(s.ok.Load()) / elapsed.Seconds(), P50ms: pct(.5), P90ms: pct(.9), P99ms: pct(.99), MaxMs: pct(1)}
	s.errs.Range(func(k, v any) bool {
		if r.Errors == nil {
			r.Errors = map[string]int64{}
		}
		r.Errors[k.(string)] = v.(*atomic.Int64).Load()
		return true
	})
	return r
}

func printReport(r report, asJSON bool) {
	if asJSON {
		b, _ := json.Marshal(r)
		fmt.Println(string(b))
		return
	}
	fmt.Printf("%s against %s: %d ok, %d failed in %.1fs = %.0f/s; latency p50 %.2fms p90 %.2fms p99 %.2fms max %.2fms\n",
		r.Scenario, r.Target, r.OK, r.Failed, r.Duration, r.Rate, r.P50ms, r.P90ms, r.P99ms, r.MaxMs)
	for k, v := range r.Errors {
		fmt.Printf("  %6d x %s\n", v, k)
	}
}

// pacer releases n tokens per second (0 = unlimited).
func pacer(ctx context.Context, rate float64) <-chan struct{} {
	ch := make(chan struct{}, 1024)
	if rate <= 0 {
		close(ch)
		return ch
	}
	go func() {
		defer close(ch)
		interval := time.Duration(float64(time.Second) / rate)
		next := time.Now()
		for {
			now := time.Now()
			for !next.After(now) {
				select {
				case ch <- struct{}{}:
				case <-ctx.Done():
					return
				}
				next = next.Add(interval)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(next.Sub(now)):
			}
		}
	}()
	return ch
}

// ---------------------------------------------------------------- IMS load

func imsis(base string, n int) []string {
	b, err := strconv.ParseUint(base, 10, 64)
	if err != nil {
		die(err)
	}
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%015d", b+uint64(i))
	}
	return out
}

func loadReg(args []string) {
	fs := flag.NewFlagSet("load-reg", flag.ExitOnError)
	c := flags(fs)
	base := fs.String("imsi", "999700000000001", "first IMSI")
	n := fs.Int("ues", 1, "number of UEs (consecutive IMSIs)")
	conc := fs.Int("concurrency", 8, "parallel registrations")
	rate := fs.Float64("rate", 0, "registrations per second (0 = as fast as possible)")
	dur := fs.Duration("duration", 10*time.Second, "test duration")
	asJSON := fs.Bool("json", false, "JSON output")
	_ = fs.Parse(args)
	var uas []*ua.UA
	var ts []*ua.Transport
	for i, imsi := range imsis(*base, *n) {
		if i%64 == 0 {
			t, err := ua.Listen(c.local)
			if err != nil {
				die(err)
			}
			ts = append(ts, t)
		}
		uas = append(uas, c.ue(ts[len(ts)-1], imsi, ""))
	}
	ctx, cancel := context.WithTimeout(context.Background(), *dur)
	defer cancel()
	tokens := pacer(ctx, *rate)
	st := &stats{}
	var wg sync.WaitGroup
	var next atomic.Int64
	start := time.Now()
	for w := 0; w < *conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				if *rate > 0 {
					if _, ok := <-tokens; !ok {
						return
					}
				}
				u := uas[int(next.Add(1))%len(uas)]
				t0 := time.Now()
				rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
				err := u.Register(rctx, c.expires)
				rcancel()
				if ctx.Err() == nil || err == nil {
					st.add(time.Since(t0), err)
				}
			}
		}()
	}
	wg.Wait()
	printReport(st.report("IMS registration (AKA, P->I->S, UAR+MAR+SAR)", c.pcscf, time.Since(start)), *asJSON)
}

type loadCaller interface {
	Call(context.Context, string) (*ua.Dialog, *sip.Message, error)
	Hangup(context.Context, *ua.Dialog) (*sip.Message, error)
}

// The duration flag gates call arrivals. Even after arrivals stop, a call
// already offered gets its full talk time and a separate release budget.
func placeLoadCall(caller loadCaller, target string, hold time.Duration) (time.Duration, error) {
	t0 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	d, _, err := caller.Call(ctx, target)
	setup := time.Since(t0)
	cancel()
	if err != nil {
		return setup, err
	}
	if hold > 0 {
		select {
		case <-d.Ended:
			return setup, errors.New("call ended before requested hold")
		case <-time.After(hold):
		}
	}
	res, err := releaseCall(caller, d)
	if err == nil && res.StatusCode != 200 {
		err = fmt.Errorf("BYE %d", res.StatusCode)
	}
	return setup, err
}

func releaseCall(caller loadCaller, d *ua.Dialog) (*sip.Message, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return caller.Hangup(ctx, d)
}

func loadCall(args []string) {
	fs := flag.NewFlagSet("load-call", flag.ExitOnError)
	c := flags(fs)
	aBase := fs.String("a", "999700000000001", "caller IMSI")
	bBase := fs.String("b", "999700000000003", "callee IMSI")
	target := fs.String("to", "tel:+447700900003", "dialled URI")
	conc := fs.Int("concurrency", 8, "parallel calls")
	rate := fs.Float64("rate", 0, "calls per second (0 = max)")
	hold := fs.Duration("hold", 0, "talk time")
	dur := fs.Duration("duration", 10*time.Second, "test duration")
	asJSON := fs.Bool("json", false, "JSON output")
	_ = fs.Parse(args)
	ta, err := ua.Listen(c.local)
	if err != nil {
		die(err)
	}
	defer ta.Close()
	tb, err := ua.Listen(c.local)
	if err != nil {
		die(err)
	}
	defer tb.Close()
	caller, callee := c.ue(ta, *aBase, ""), c.ue(tb, *bBase, "")
	rctx, rcancel := context.WithTimeout(context.Background(), 20*time.Second)
	for _, u := range []*ua.UA{caller, callee} {
		if err := u.Register(rctx, 3600); err != nil {
			die(fmt.Errorf("%s: %w", u.IMPU, err))
		}
	}
	rcancel()
	ctx, cancel := context.WithTimeout(context.Background(), *dur)
	defer cancel()
	tokens := pacer(ctx, *rate)
	st := &stats{}
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < *conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				if *rate > 0 {
					if _, ok := <-tokens; !ok {
						return
					}
				}
				if ctx.Err() != nil {
					return
				}
				setup, err := placeLoadCall(caller, *target, *hold)
				st.add(setup, err)
			}
		}()
	}
	wg.Wait()
	printReport(st.report("IMS call (INVITE/180/200/ACK/BYE through P,S,I,S,P)", c.pcscf, time.Since(start)), *asJSON)
}

// ---------------------------------------------------------------- relay benchmark

func reuseListen(addr string) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		var serr error
		_ = c.Control(func(fd uintptr) { serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1) })
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", addr)
	if err != nil {
		return nil, err
	}
	c := pc.(*net.UDPConn)
	_ = c.SetReadBuffer(16 << 20)
	_ = c.SetWriteBuffer(16 << 20)
	return c, nil
}

// reuseGroup opens workers sockets that share one UDP port (SO_REUSEPORT),
// so that several threads read it, and returns them with the address.
// A port someone else holds is refused, not joined: a running hyperion-ims
// shares its SIP ports the same way, and the kernel would spread its
// subscribers' traffic over the probe too. Port 0 takes a free port.
func reuseGroup(addr string, workers int) ([]*net.UDPConn, netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	if ap.Port() != 0 {
		alone, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(ap))
		if err != nil {
			return nil, netip.AddrPort{}, fmt.Errorf("%s is in use (another process holds the port): %w", addr, err)
		}
		alone.Close()
	}
	var conns []*net.UDPConn
	for i := 0; i < max(workers, 1); i++ {
		c, err := reuseListen(ap.String())
		if err != nil {
			for _, c := range conns {
				c.Close()
			}
			return nil, netip.AddrPort{}, err
		}
		if i == 0 {
			ap = c.LocalAddr().(*net.UDPAddr).AddrPort()
		}
		conns = append(conns, c)
	}
	return conns, ap, nil
}

// responder answers every request with 200 OK (statelessly), like a UAS.
func responder(args []string) {
	fs := flag.NewFlagSet("responder", flag.ExitOnError)
	addr := fs.String("listen", "127.0.0.1:0", "address (port 0: a free one)")
	workers := fs.Int("workers", 4, "sockets")
	_ = fs.Parse(args)
	fmt.Println("responder listening on", runResponder(*addr, *workers))
	select {}
}

// runResponder starts a responder and returns its address.
func runResponder(addr string, workers int) netip.AddrPort {
	conns, ap, err := reuseGroup(addr, workers)
	if err != nil {
		die(err)
	}
	contact := "<sip:uas@" + ap.String() + ">"
	for _, c := range conns {
		go func(c *net.UDPConn) {
			buf := make([]byte, 65536)
			out := make([]byte, 0, 4096)
			tag := sip.NewTag()
			for {
				n, src, err := c.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				m, err := sip.Parse(buf[:n])
				if err != nil || !m.IsRequest() || m.Method == sip.MethodAck {
					continue
				}
				r := sip.NewResponse(m, 200, "OK", tag)
				if m.Method == sip.MethodInvite {
					for _, rr := range m.GetAll(sip.HdrRecordRoute) {
						r.Headers = append(r.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: rr})
					}
					r.Headers = append(r.Headers, sip.Header{Name: sip.HdrContact, Value: contact})
				}
				// Send to the top Via (the proxy) per RFC 3261 §18.2.2.
				dst := src
				if v, ok := m.TopVia(); ok {
					if ip, err := netip.ParseAddr(v.HostAddrStr()); err == nil {
						dst = netip.AddrPortFrom(ip, uint16(v.PortOrDefault()))
					}
				}
				out = r.AppendTo(out[:0])
				_, _ = c.WriteToUDPAddrPort(out, dst)
			}
		}(c)
	}
	return ap
}

func relayBench(args []string) {
	fs := flag.NewFlagSet("relay-bench", flag.ExitOnError)
	proxyAddr := fs.String("proxy", "127.0.0.1:7061", "proxy under test")
	uas := fs.String("uas", "127.0.0.1:0", "responder address (Request-URI host); port 0 runs each responder on a free port")
	mode := fs.String("mode", "options", "options | call")
	conc := fs.Int("concurrency", 256, "outstanding transactions")
	sockets := fs.Int("sockets", 8, "client sockets")
	rate := fs.Float64("rate", 0, "requests (or calls) per second, 0 = max")
	dur := fs.Duration("duration", 10*time.Second, "duration")
	startResponder := fs.Bool("responder", true, "run the responder in this process")
	respWorkers := fs.Int("responder-workers", 4, "responder sockets per port")
	uasPorts := fs.Int("uas-ports", 8, "UAS ports starting at the -uas port (a proxy sends from one port, so one UAS port would be served by one thread)")
	asJSON := fs.Bool("json", false, "JSON output")
	label := fs.String("label", "", "label for the report")
	_ = fs.Parse(args)
	uasAP, err := netip.ParseAddrPort(*uas)
	if err != nil {
		die(err)
	}
	var ruris []string
	for i := 0; i < *uasPorts; i++ {
		ap := uasAP
		if ap.Port() != 0 {
			ap = netip.AddrPortFrom(uasAP.Addr(), uasAP.Port()+uint16(i))
		}
		if *startResponder {
			ap = runResponder(ap.String(), *respWorkers)
		} else if ap.Port() == 0 {
			die(errors.New("-uas needs a port when the responder runs elsewhere (-responder=false)"))
		}
		ruris = append(ruris, "sip:bench@"+ap.String())
	}
	px, err := netip.ParseAddrPort(*proxyAddr)
	if err != nil {
		die(err)
	}
	var ts []*ua.Transport
	for i := 0; i < *sockets; i++ {
		t, err := ua.Listen("127.0.0.1:0")
		if err != nil {
			die(err)
		}
		ts = append(ts, t)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *dur)
	defer cancel()
	tokens := pacer(ctx, *rate)
	st := &stats{}
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < *conc; w++ {
		ruri := ruris[w%len(ruris)]
		wg.Add(1)
		t := ts[w%len(ts)]
		go func(w int, ruri string) {
			defer wg.Done()
			from := "<sip:load@127.0.0.1>;tag=" + sip.NewTag()
			for ctx.Err() == nil {
				if *rate > 0 {
					if _, ok := <-tokens; !ok {
						return
					}
				}
				callID := sip.NewCallID("bench")
				t0 := time.Now()
				var err error
				if *mode == "call" {
					err = benchCall(t, px, ruri, from, callID)
				} else {
					m := proxyReq(sip.MethodOptions, ruri, from, callID, 1)
					rctx, rc := context.WithTimeout(context.Background(), 8*time.Second)
					var res *sip.Message
					res, err = t.Do(rctx, m, px, nil)
					rc()
					if err == nil && res.StatusCode != 200 {
						err = fmt.Errorf("%d %s", res.StatusCode, res.Reason)
					}
				}
				if ctx.Err() == nil || err == nil {
					st.add(time.Since(t0), err)
				}
			}
		}(w, ruri)
	}
	wg.Wait()
	scen := "OPTIONS through a stateful record-routing proxy"
	if *mode == "call" {
		scen = "call INVITE/100/200/ACK/BYE/200 through a stateful record-routing proxy"
	}
	if *label != "" {
		scen = *label + ": " + scen
	}
	printReport(st.report(scen, *proxyAddr, time.Since(start)), *asJSON)
}

func proxyReq(method, ruri, from, callID string, cseq int) *sip.Message {
	m := &sip.Message{Method: method, RequestURI: ruri}
	m.Headers = []sip.Header{
		{Name: sip.HdrMaxForwards, Value: "70"},
		{Name: sip.HdrFrom, Value: from},
		{Name: sip.HdrTo, Value: "<" + ruri + ">"},
		{Name: sip.HdrCallID, Value: callID},
		{Name: sip.HdrCSeq, Value: strconv.Itoa(cseq) + " " + method},
		{Name: sip.HdrContact, Value: "<sip:load@127.0.0.1>"},
		{Name: sip.HdrUserAgent, Value: "hyperion-ims-probe"},
	}
	return m
}

// benchCall runs INVITE/200/ACK then BYE/200 through the proxy.
func benchCall(t *ua.Transport, px netip.AddrPort, ruri, from, callID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	inv := proxyReq(sip.MethodInvite, ruri, from, callID, 1)
	inv.SetBody("application/sdp", []byte("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n"))
	res, err := t.Do(ctx, inv, px, nil)
	if err != nil {
		return err
	}
	if res.StatusCode != 200 {
		return fmt.Errorf("INVITE %d", res.StatusCode)
	}
	rr := res.Values(sip.HdrRecordRoute)
	var routes []string
	for i := len(rr) - 1; i >= 0; i-- {
		routes = append(routes, rr[i])
	}
	target := ruri
	if a, err := sip.ParseAddr(res.First(sip.HdrContact)); err == nil {
		target = a.URI.String()
	}
	mk := func(method string, cseq int) *sip.Message {
		m := &sip.Message{Method: method, RequestURI: target}
		m.Headers = []sip.Header{{Name: sip.HdrMaxForwards, Value: "70"}}
		for _, r := range routes {
			m.Headers = append(m.Headers, sip.Header{Name: sip.HdrRoute, Value: r})
		}
		m.Headers = append(m.Headers, sip.Header{Name: sip.HdrFrom, Value: from}, sip.Header{Name: sip.HdrTo, Value: res.Get(sip.HdrTo)},
			sip.Header{Name: sip.HdrCallID, Value: callID}, sip.Header{Name: sip.HdrCSeq, Value: strconv.Itoa(cseq) + " " + method})
		return m
	}
	ack := mk(sip.MethodAck, 1)
	ack.Prepend(sip.HdrVia, sip.FormatVia("UDP", "127.0.0.1", int(t.Local().Port()), sip.NewBranch(), false))
	if err := t.Send(ack, px); err != nil {
		return err
	}
	bres, err := t.Do(ctx, mk(sip.MethodBye, 2), px, nil)
	if err != nil {
		return err
	}
	if bres.StatusCode != 200 {
		return fmt.Errorf("BYE %d", bres.StatusCode)
	}
	return nil
}

var _ = strings.TrimSpace
