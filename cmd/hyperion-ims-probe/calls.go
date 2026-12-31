package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/callset"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// callsPlan is one run of lab-calls.
type callsPlan struct {
	calls, first, perSocket int
	rate                    float64
	hold, refresh, packet   time.Duration
	start                   time.Time
	raw, ingress            bool
}

// callsReport is what lab-calls prints.
type callsReport struct {
	callset.Report
	Registered int            `json:"registered"`
	Refreshed  int            `json:"refreshed"` // registrations renewed during the calls
	NotRenewed map[string]int `json:"not_refreshed,omitempty"`
}

func (p callsPlan) validate() error {
	switch {
	case p.calls < 1 || p.calls > 5000 || p.first < 1 || p.first+2*p.calls > 1000000:
		return errors.New("choose 1..5000 calls, with identities from 1 on")
	case p.perSocket < 1 || p.perSocket > 64:
		return errors.New("choose 1..64 phones for each signalling socket")
	case p.rate <= 0 || p.rate > 200:
		return errors.New("choose a rate of at most 200 calls a second")
	case p.hold < time.Second || p.hold > 7*24*time.Hour:
		return errors.New("choose a hold of 1s to 168h")
	case p.packet < 20*time.Millisecond || p.packet > 100*time.Millisecond || p.packet%(10*time.Millisecond) != 0:
		return errors.New("choose packets of 20ms to 100ms, in steps of ten")
	case p.refresh != 0 && p.refresh < time.Minute:
		return errors.New("registrations are renewed once a minute at most")
	}
	return nil
}

// labTarget is labDestination, or with isolated set an address on a network
// that is nobody's on the Internet: several generators and servers on hosts of
// their own make up a lab as well. Whoever sets it says that this one is.
func labTarget(addr string, isolated bool) (netip.AddrPort, error) {
	if !isolated {
		return labDestination(addr)
	}
	dst, err := netip.ParseAddrPort(addr)
	if err != nil || dst.Port() == 0 {
		return netip.AddrPort{}, errors.New("supply -pcscf with an address and a port")
	}
	ip := dst.Addr().Unmap()
	for _, net := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "2001:db8::/32"} {
		if netip.MustParsePrefix(net).Contains(ip) {
			return dst, nil
		}
	}
	if ip.IsPrivate() || ip.IsLoopback() {
		return dst, nil
	}
	return netip.AddrPort{}, errors.New("-isolated-lab takes a private or documentation address only")
}

// dialled is a number that the registration of a phone says it can be called by.
// The identity it registers with may be barred from calls.
func dialled(associated []string, own string) (string, error) {
	other := ""
	for _, v := range associated {
		switch u := sip.StripAngle(v); {
		case strings.HasPrefix(u, "tel:"):
			return u, nil
		case !strings.EqualFold(u, own) && other == "":
			other = u
		}
	}
	if other == "" {
		return "", errors.New("the registration has no number to call")
	}
	return other, nil
}

// phones makes and registers both phones of every call.
func (p callsPlan) phones(ctx context.Context, dst netip.AddrPort) (pairs []callset.Pair, all []*callset.Phone, done func(), err error) {
	var sockets []*ua.Transport
	done = func() {
		for _, x := range all {
			x.Audio.Close()
		}
		for _, s := range sockets {
			s.Close()
		}
	}
	local, err := localFor(dst)
	if err != nil {
		return nil, nil, done, err
	}
	for i := range 2 * p.calls {
		if i%p.perSocket == 0 {
			tr, err := ua.Listen(netip.AddrPortFrom(local, 0).String())
			if err != nil {
				return nil, nil, done, err
			}
			sockets = append(sockets, tr)
		}
		u, err := labUE(sockets[len(sockets)-1], labIMSI(p.first+i), dst)
		if err != nil {
			return nil, nil, done, err
		}
		x, err := callset.NewPhone(u, "")
		if err != nil {
			return nil, nil, done, err
		}
		all = append(all, x)
	}
	failed := p.register(ctx, all, 3600)
	for why, n := range failed {
		return nil, all, done, fmt.Errorf("%d phones not registered: %s", n, why)
	}
	for _, x := range all {
		if x.Number, err = dialled(x.Associated, x.IMPU); err != nil {
			return nil, all, done, fmt.Errorf("%s: %w", x.IMPU, err)
		}
	}
	for i := 0; i < len(all); i += 2 {
		pairs = append(pairs, callset.Pair{From: all[i], To: all[i+1]})
	}
	return pairs, all, done, nil
}

// localFor is the address of this host that reaches another one.
func localFor(dst netip.AddrPort) (netip.Addr, error) {
	c, err := net.Dial("udp", dst.String()) // sends nothing
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(), nil
}

// register registers phones at twice the rate of the calls, and returns why any
// of them could not be.
func (p callsPlan) register(ctx context.Context, all []*callset.Phone, expires int) map[string]int {
	var mu sync.Mutex
	var wg sync.WaitGroup
	failed := map[string]int{}
	start := time.Now()
	for i, x := range all {
		if expires == 0 && x.Associated == nil {
			continue // it never was registered
		}
		time.Sleep(time.Until(start.Add(time.Duration(float64(i) / (2 * p.rate) * float64(time.Second)))))
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			if err := x.Register(ctx, expires); err != nil {
				mu.Lock()
				failed[err.Error()]++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return failed
}

// renew renews every phone's registration once in the interval, one after
// another, until ctx ends.
func (p callsPlan) renew(ctx context.Context, all []*callset.Phone) (renewed int, failed map[string]int) {
	failed = map[string]int{}
	t := time.NewTicker(p.refresh / time.Duration(len(all)))
	defer t.Stop()
	for i := 0; ; i++ {
		select {
		case <-ctx.Done():
			return renewed, failed
		case <-t.C:
		}
		one, cancel := context.WithTimeout(ctx, 20*time.Second)
		err := all[i%len(all)].Register(one, 3600)
		cancel()
		switch {
		case err == nil:
			renewed++
		case ctx.Err() == nil:
			failed[err.Error()]++
		}
	}
}

// labCalls keeps many calls with numbered two-way audio up, and says what became
// of them. A line on the standard input is a mark: something was done to the
// servers then.
func labCalls(args []string, in io.Reader, out io.Writer) error {
	fs := flag.NewFlagSet("lab-calls", flag.ContinueOnError)
	addr := fs.String("pcscf", "", "P-CSCF of an isolated lab (127.x.x.x:port)")
	isolated := fs.Bool("isolated-lab", false, "the lab is a network of its own: take a private or documentation address too")
	var p callsPlan
	fs.IntVar(&p.calls, "calls", 10, "calls up at the same time")
	fs.IntVar(&p.first, "first", 1, "number of the first synthetic identity; a call takes two")
	fs.IntVar(&p.perSocket, "per-socket", 1, "phones that share a signalling socket")
	fs.Float64Var(&p.rate, "rate", 10, "calls set up, and later ended, a second")
	fs.DurationVar(&p.hold, "hold", 30*time.Second, "how long all calls stay up together")
	fs.DurationVar(&p.refresh, "refresh", 0, "renew every registration once in this time during the calls (0: not at all)")
	fs.DurationVar(&p.packet, "packet", 20*time.Millisecond, "the audio in each packet: longer ones let a host hold more calls")
	start := fs.String("start", "", "set the first call up at this time (RFC 3339), for several generators side by side")
	fs.BoolVar(&p.ingress, "ingress", false, "compare Linux kernel packet arrival with the time the synthetic phone reads it")
	fs.BoolVar(&p.raw, "raw", false, "print the figures of the single calls too, for lab-calls-join")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if *start != "" {
		var err error
		if p.start, err = time.Parse(time.RFC3339, *start); err != nil {
			return err
		}
	}
	if err := p.validate(); err != nil {
		return err
	}
	dst, err := labTarget(*addr, *isolated)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pairs, all, done, err := p.phones(ctx, dst)
	defer done()
	defer p.register(context.Background(), all, 0)
	if err != nil {
		return err
	}
	time.Sleep(time.Until(p.start))
	run := callset.Start(ctx, pairs, callset.Options{Rate: p.rate, Hold: p.hold, Packet: p.packet, Raw: p.raw, ObserveIngress: p.ingress, Up: func(n int) {
		fmt.Fprintf(os.Stderr, "%d of %d calls are up\n", n, p.calls)
	}})
	go func() {
		lines := bufio.NewScanner(in)
		for lines.Scan() {
			if label := strings.TrimSpace(lines.Text()); label != "" {
				run.Mark(label)
			}
		}
	}()
	rep := callsReport{Registered: len(all)}
	var renewing sync.WaitGroup
	during, enough := context.WithCancel(ctx)
	if p.refresh > 0 {
		renewing.Go(func() { rep.Refreshed, rep.NotRenewed = p.renew(during, all) })
	}
	rep.Report = run.Wait(ctx)
	enough()
	renewing.Wait()
	if err := json.NewEncoder(out).Encode(rep); err != nil {
		return err
	}
	return verdict(rep.Report)
}

// verdict is an error unless every call lasted.
func verdict(r callset.Report) error {
	if r.Kept != r.Calls {
		return fmt.Errorf("%d of %d calls lasted until their phones hung up", r.Kept, r.Calls)
	}
	return nil
}

// labCallsJoin prints the report of generators that ran side by side.
func labCallsJoin(files []string, out io.Writer) error {
	var all []callset.Report
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		var r callset.Report
		if err := json.Unmarshal(b, &r); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		all = append(all, r)
	}
	r, err := callset.Join(all...)
	if err != nil {
		return err
	}
	r.Compact()
	if err := json.NewEncoder(out).Encode(r); err != nil {
		return err
	}
	return verdict(r)
}
