package callset

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// Phone is one end of a call: a registered synthetic phone, with a socket for
// its audio.
type Phone struct {
	*ua.UA
	Number string // how the others call it
	Audio  *net.UDPConn
	packet time.Duration // the audio of each packet that it sends and takes
}

// NewPhone opens the socket for a phone's audio, on the address that it signals
// from, and has its offers and answers name it.
func NewPhone(u *ua.UA, number string) (*Phone, error) {
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(u.T.Local().Addr(), 0)))
	if err != nil {
		return nil, err
	}
	_ = c.SetReadBuffer(256 << 10)
	p := &Phone{UA: u, Number: number, Audio: c, packet: usualFrame}
	u.MediaSDP = func(int) []byte { return p.sdp() }
	return p, nil
}

func (p *Phone) sdp() []byte {
	at := p.Audio.LocalAddr().(*net.UDPAddr).AddrPort()
	kind := "IP4"
	if at.Addr().Unmap().Is6() {
		kind = "IP6"
	}
	ip := at.Addr().Unmap().String()
	return []byte("v=0\r\no=- 1 1 IN " + kind + " " + ip + "\r\ns=-\r\nc=IN " + kind + " " + ip + "\r\nt=0 0\r\nm=audio " + strconv.Itoa(int(at.Port())) +
		" RTP/AVP 8\r\nb=AS:80\r\na=rtpmap:8 PCMA/8000\r\na=ptime:" + strconv.Itoa(int(p.packet/time.Millisecond)) + "\r\na=sendrecv\r\n")
}

// Pair is a call to be: From calls To.
type Pair struct{ From, To *Phone }

// Options say how a run goes.
type Options struct {
	Rate    float64       // calls set up, and later ended, a second
	Hold    time.Duration // how long all of them stay up together
	Setup   time.Duration // how long one may take to be answered (30 s)
	Workers int           // how many goroutines send audio (one for every 200 calls)
	// Packet is the audio in each packet, 20 ms unless set and at most 100.
	// Longer ones let a computer keep more calls up. The gaps are told less
	// finely then.
	Packet time.Duration
	Raw    bool // keep the figures of the single calls in the report, for Join
	// ObserveIngress asks for kernel receive timestamps on the synthetic
	// phones. If unavailable, keep the ordinary observations and say so.
	ObserveIngress bool
	// Up, when set, is called once every call has been answered or has failed.
	Up func(answered int)
}

// Run is a set of calls that is up, or on its way.
type Run struct {
	// Optional simulator-only readers. The normal path keeps one
	// goroutine per socket and has no platform or affinity requirement.
	readers interface {
		attach(int, *flow)
		stop()
	}
	o     Options
	clock clock
	marks marks
	calls []*call
	up    time.Time
}

type call struct {
	Pair
	n     int
	id    atomic.Value // its Call-ID, once it is up
	flows [2]*flow     // From to To, and back
	talks atomic.Bool
	ended atomic.Bool // the network has ended it

	setup  time.Duration
	failed string // why it was never up
	lost   string // why it did not last
	lostAt int64
	left   string // what went wrong when it was to end
}

// hush ends the audio of a call.
func (c *call) hush(now int64) {
	if c.talks.Swap(false) {
		for _, f := range c.flows {
			f.closed.Store(now)
		}
	}
}

// Mark notes that something happens now. The report has a part for what comes
// after it.
func (r *Run) Mark(label string) { r.marks.add(label, r.clock.now()) }

// Start sets the calls up, one for each pair. A phone may be in one pair only.
// Wait has the result.
func Start(ctx context.Context, pairs []Pair, o Options) *Run {
	o.Setup = cmp.Or(o.Setup, 30*time.Second)
	o.Packet = min(cmp.Or(o.Packet, usualFrame).Truncate(time.Millisecond), maxFrame)
	if o.Workers <= 0 {
		o.Workers = len(pairs)/200 + 1
	}
	r := &Run{o: o, clock: clock{time.Now()}}
	id := rand.Uint32() &^ 1
	for i, p := range pairs {
		p.From.packet, p.To.packet = o.Packet, o.Packet
		c := &call{Pair: p, n: i}
		size, every := frameSize(o.Packet), int64(o.Packet)
		c.flows[0] = &flow{trackIntervals: o.ObserveIngress, id: id + 2*uint32(i), size: size, every: every, from: p.From.Audio, to: p.To.Audio}
		c.flows[1] = &flow{trackIntervals: o.ObserveIngress, id: id + 2*uint32(i) + 1, size: size, every: every, from: p.To.Audio, to: p.From.Audio}
		// Reserve start, loss, return and relay before all the flows cross
		// a mark together. Further marks grow the slices as usual.
		for _, f := range c.flows {
			f.tx = make([]txPart, 0, 4)
			f.rx.parts = make([]rxPart, 0, 4)
		}
		r.calls = append(r.calls, c)
	}
	r.up = time.Now()
	return r
}

// Wait runs the calls to their end: up at the rate given, held together, and
// ended by one side or the other in turn. Cancelling ctx ends the hold.
func (r *Run) Wait(ctx context.Context) Report {
	quit := make(chan struct{})
	var audio, setup, release sync.WaitGroup
	for w := range r.o.Workers {
		audio.Go(func() { r.talk(w, quit) })
	}
	for _, c := range r.calls {
		setup.Go(func() {
			if !r.pace(ctx, c.n) {
				c.failed = "cancelled"
				return
			}
			if c.connect(ctx, r); c.failed != "" {
				return
			}
			for j, f := range c.flows {
				_ = f.to.SetReadDeadline(time.Time{})
				if r.readers != nil {
					r.readers.attach(2*c.n+j, f)
					continue
				}
				if r.o.ObserveIngress {
					if read := r.timestampedReader(f); read != nil {
						audio.Go(read)
						continue
					}
				}
				audio.Go(func() { r.hear(f) })
			}
			c.talks.Store(true)
		})
	}
	setup.Wait()
	answered := 0
	for _, c := range r.calls {
		if c.failed == "" {
			answered++
		}
	}
	if r.o.Up != nil {
		r.o.Up(answered)
	}
	select {
	case <-time.After(r.o.Hold):
	case <-ctx.Done():
	}
	r.up = time.Now()
	for _, c := range r.calls {
		if c.failed != "" {
			continue
		}
		release.Go(func() {
			r.pace(context.Background(), c.n)
			c.finish(r)
		})
	}
	release.Wait()
	close(quit)
	time.Sleep(200 * time.Millisecond) // what is still on its way
	for _, c := range r.calls {
		for _, f := range c.flows {
			_ = f.to.SetReadDeadline(time.Now())
		}
	}
	audio.Wait()
	if r.readers != nil {
		r.readers.stop()
	}
	return r.report()
}

// pace waits for the n-th call's turn. It reports false if ctx ended first.
func (r *Run) pace(ctx context.Context, n int) bool {
	if r.o.Rate <= 0 {
		return ctx.Err() == nil
	}
	select {
	case <-time.After(time.Until(r.up.Add(time.Duration(float64(n) / r.o.Rate * float64(time.Second))))):
		return true
	case <-ctx.Done():
		return false
	}
}

// connect has the call answered, and learns where its audio goes. That has to be
// a relay: past one the audio would survive the loss of any server.
func (c *call) connect(ctx context.Context, r *Run) {
	ctx, cancel := context.WithTimeout(ctx, r.o.Setup)
	defer cancel()
	offers := make(chan []byte, 1)
	c.To.SetOnInvite(func(_ *ua.Dialog, inv *sip.Message) (int, []byte) {
		select {
		case offers <- inv.Body:
			return 200, c.To.sdp()
		default:
			return 486, nil // one call for each phone
		}
	})
	over := func(m *sip.Message) {
		if m.CallID() == c.id.Load() && !c.ended.Swap(true) {
			c.hush(r.clock.now())
		}
	}
	c.From.SetHooks(nil, over)
	c.To.SetHooks(nil, over)
	at := time.Now()
	d, res, err := c.From.Call(ctx, c.To.Number)
	switch {
	case d != nil:
	case res != nil:
		c.failed = fmt.Sprintf("%d %s", res.StatusCode, res.Reason)
		return
	default:
		c.failed = "no answer: " + err.Error()
		return
	}
	c.setup = time.Since(at)
	c.id.Store(d.CallID)
	var offer []byte
	select {
	case offer = <-offers:
	default:
		c.failed = "answered by something other than the phone called"
		return
	}
	toFrom, err1 := relayOf(res.Body, c.To)
	toTo, err2 := relayOf(offer, c.From)
	if err := errors.Join(err1, err2); err != nil {
		c.failed = err.Error()
		return
	}
	// A phone hears from where it sends to: the relay is symmetric.
	c.flows[0].relay, c.flows[0].source = toFrom, toTo
	c.flows[1].relay, c.flows[1].source = toTo, toFrom
}

// relayOf is where an SDP has the audio sent, which must not be the other phone.
func relayOf(body []byte, other *Phone) (netip.AddrPort, error) {
	s, err := sdp.Parse(body)
	if err != nil {
		return netip.AddrPort{}, err
	}
	for _, m := range s.Media {
		if ip, ok := s.Addr(m); ok && m.Type == "audio" && m.Port > 0 {
			at := netip.AddrPortFrom(ip.Unmap(), uint16(m.Port))
			if at == other.Audio.LocalAddr().(*net.UDPAddr).AddrPort() {
				return at, errors.New("the audio goes past the relay")
			}
			return at, nil
		}
	}
	return netip.AddrPort{}, errors.New("no audio in the SDP")
}

// finish looks whether the call has lasted, and ends it: the caller hangs up
// every other call. Its audio stops first, so that nothing is on its way when
// the relay goes.
func (c *call) finish(r *Run) {
	now := r.clock.now()
	switch {
	case c.ended.Load():
		c.lost, c.lostAt = "ended by the network", c.flows[0].closed.Load()
		return
	case now-c.flows[0].heard.Load() > int64(time.Second):
		c.lost, c.lostAt = "the phone called hears nothing", c.flows[0].heard.Load()
	case now-c.flows[1].heard.Load() > int64(time.Second):
		c.lost, c.lostAt = "the caller hears nothing", c.flows[1].heard.Load()
	}
	c.hush(now)
	time.Sleep(100 * time.Millisecond)
	from, to := c.From, c.To
	if c.n%2 > 0 {
		from, to = to, from
	}
	id := c.id.Load().(string)
	d := from.Dialog(id)
	if d == nil {
		c.lost, c.lostAt = cmp.Or(c.lost, "ended by the network"), now
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := from.Hangup(ctx, d)
	switch {
	case err != nil:
		c.left = "the hang-up got no answer"
	case res.StatusCode != 200:
		c.left = fmt.Sprintf("the hang-up got %d %s", res.StatusCode, res.Reason)
	}
	for until := time.Now().Add(2 * time.Second); to.Dialog(id) != nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(until) {
			c.left = cmp.Or(c.left, "the other phone was not told")
			return
		}
	}
}

// talk sends the audio of every Workers-th call. The calls' packets are spread
// over a frame, as those of phones that know nothing of each other.
func (r *Run) talk(worker int, quit <-chan struct{}) {
	const slots = 10
	var mine [slots][]*call
	for i := worker; i < len(r.calls); i += r.o.Workers {
		k := i / r.o.Workers % slots
		mine[k] = append(mine[k], r.calls[i])
	}
	buf := make([]byte, rtpHeader+frameSize(r.o.Packet))
	var timer *time.Timer
	due := r.clock.now()
	for tick := 0; ; tick++ {
		if wait := due - r.clock.now(); wait > 0 {
			if timer == nil {
				timer = time.NewTimer(time.Duration(wait))
			} else {
				// A previous wait always consumed the tick before continuing.
				timer.Reset(time.Duration(wait))
			}
			select {
			case <-quit:
				timer.Stop()
				return
			case <-timer.C:
			}
		} else {
			select {
			case <-quit:
				return
			default:
			}
		}
		for _, c := range mine[tick%slots] {
			if !c.talks.Load() {
				continue
			}
			for _, f := range c.flows {
				now := r.clock.now()
				f.send(due, now, r.marks.part(now), buf)
			}
		}
		due += int64(r.o.Packet / slots)
	}
}

// hear reads what a phone gets until its socket's deadline.
func (r *Run) hear(f *flow) {
	buf := make([]byte, 2048)
	for {
		n, src, err := f.to.ReadFromUDPAddrPort(buf)
		now := r.clock.now()
		if err != nil {
			if e, ok := err.(net.Error); !ok || !e.Timeout() {
				f.rx.uncertain = true
			}
			return
		}
		p, sent, frame := r.arrival(f, buf[:n], src, now)
		if r.o.ObserveIngress && p != nil {
			f.rx.interval(intervalPoint{frame: frame, sent: sent, read: now}, &r.marks)
		}
	}
}

// arrival runs identical validation and accounting with or without kernel
// timestamps. Only a unique, valid packet gets a delay observation.
func (r *Run) arrival(f *flow, b []byte, src netip.AddrPort, now int64) (*rxPart, int64, uint64) {
	frame, sent, part, ok := f.read(b, netip.AddrPortFrom(src.Addr().Unmap(), src.Port()))
	if !ok || part < 0 || part > len(r.marks.all()) {
		f.rx.uncertain = true
		f.rx.part(r.marks.part(now)).wrong++
		return nil, 0, 0
	}
	p := f.rx.note(frame, sent, part, now, &r.marks)
	f.heard.Store(now)
	return p, sent, frame
}
