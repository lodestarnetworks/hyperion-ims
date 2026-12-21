// Package fax sends and receives faxes (T.30) over a call's audio (G.711)
// or over T.38 (UDPTL), with spandsp doing the fax protocol and modems.
// Received documents are TIFF files (T.6), turned into PDF for people;
// documents to send are PDF, TIFF or pictures turned into fax pages.
package fax

import (
	"errors"
	"math"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
)

// Options configure one transfer.
type Options struct {
	Ident  string // our station identifier (CSI/TSI), up to 20 characters
	Header string // page header (sending)
	ECM    bool   // error correction mode
	RxFile string // receive into this TIFF
	TxFile string // send this TIFF
	T38    T38Params
	// MaxDuration ends a transfer that runs too long (default 30 minutes).
	MaxDuration time.Duration
}

// Result is how a transfer ended.
type Result struct {
	OK          bool   `json:"ok"`
	Code        int    `json:"code"`
	Error       string `json:"error,omitempty"`
	Pages       int    `json:"pages"`
	BitRate     int    `json:"bit_rate"`
	ECM         bool   `json:"ecm"`
	T38         bool   `json:"t38"`
	RemoteIdent string `json:"remote_ident,omitempty"`
}

// Session is one fax transfer on a call: T.30 over the audio, switched to
// T.38 when the call is.
type Session struct {
	calling bool
	o       Options
	ep      *mrf.Endpoint

	mu      sync.Mutex
	eng     *engine
	t38     bool
	u       *udptl
	remote  netip.AddrPort
	stopT38 chan struct{}
	result  Result
	done    chan struct{}
	ended   atomic.Bool
	pages   int
}

// errNotG711 means the call's codec cannot carry fax tones.
var errNotG711 = errors.New("fax: the call is not G.711, so fax needs T.38")

// Start begins a transfer over the endpoint's audio (calling: we are the
// sender of the call's first fax tones).
func Start(ep *mrf.Endpoint, calling bool, o Options) (*Session, error) {
	if o.T38.MaxDatagram == 0 {
		o.T38 = DefaultT38()
	}
	if o.MaxDuration == 0 {
		o.MaxDuration = 30 * time.Minute
	}
	s := &Session{calling: calling, o: o, ep: ep, done: make(chan struct{})}
	if c := ep.Codec(); c == "PCMA" || c == "PCMU" {
		if err := s.startAudio(); err != nil {
			return nil, err
		}
	} else if c != "" {
		// Wait for T.38; the caller switches when the call does.
		s.result.Error = errNotG711.Error()
	}
	go func() {
		select {
		case <-s.done:
		case <-time.After(o.MaxDuration):
			s.finish(-1, "the transfer took too long")
		case <-ep.Closed():
			s.finish(-1, "the call ended")
		}
	}()
	return s, nil
}

func (s *Session) startAudio() error {
	e, err := newEngine(false, s.calling, s.o, s.phaseE, nil)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.eng = e
	s.mu.Unlock()
	s.ep.SetSink(func(pcm []int16) { e.rx(pcm) })
	s.ep.Play(&audioSource{e: e})
	return nil
}

// audioSource is the fax modem's transmit side as endpoint audio.
type audioSource struct{ e *engine }

func (a *audioSource) Read(pcm []int16, rate int) int {
	if rate != 8000 {
		clear(pcm)
		return len(pcm)
	}
	n := a.e.tx(pcm)
	for i := n; i < len(pcm); i++ {
		pcm[i] = 0
	}
	return len(pcm)
}

// SwitchT38 moves the transfer to T.38 with the far end's UDPTL address
// and the negotiated parameters. The T.30 session restarts there.
func (s *Session) SwitchT38(remote netip.AddrPort, p T38Params) error {
	if s.ended.Load() {
		return errors.New("fax: the transfer has ended")
	}
	s.mu.Lock()
	if s.t38 {
		s.remote = remote
		s.mu.Unlock()
		s.ep.SetRawRemote(remote)
		return nil
	}
	old := s.eng
	s.mu.Unlock()
	// Audio stops first.
	s.ep.SetSink(nil)
	s.ep.Stop()
	if old != nil {
		old.onDone = nil
		old.close()
	}
	o := s.o
	o.T38 = p
	redundancy := 3
	if p.EC == "t38UDPNoEC" {
		redundancy = 0
	}
	u := newUDPTL(redundancy, p.MaxDatagram)
	send := func(ifp []byte, count int) {
		if count < 1 {
			count = 1
		}
		for i := 0; i < count && i < 3; i++ {
			s.ep.SendRaw(u.pack(ifp))
		}
	}
	e, err := newEngine(true, s.calling, o, s.phaseE, send)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.eng, s.t38, s.u, s.remote, s.stopT38 = e, true, u, remote, make(chan struct{})
	s.result.Error = ""
	stop := s.stopT38
	s.mu.Unlock()
	s.ep.SetRaw(remote, func(p []byte) {
		pkts, err := u.unpack(p)
		if err != nil {
			return
		}
		for _, k := range pkts {
			e.ifp(k.data, k.seq)
		}
	})
	go func() {
		t := time.NewTicker(20 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-s.done:
				return
			case <-t.C:
				if e.tick(160) {
					// spandsp reports the session over; phase E has run
					// (or the far end vanished).
					s.finish(-1, "the T.38 session ended")
					return
				}
			}
		}
	}()
	return nil
}

// T38 reports whether the transfer runs over T.38.
func (s *Session) T38() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.t38
}

// phaseE runs inside spandsp with the engine locked. Claim the result
// before returning: the same T.38 tick can report the terminal stopped
// before a goroutine runs. Only the cleanup needs to wait for the lock.
func (s *Session) phaseE(code int) {
	if s.ended.CompareAndSwap(false, true) {
		go s.complete(code, "")
	}
}

func (s *Session) finish(code int, why string) {
	if s.ended.CompareAndSwap(false, true) {
		s.complete(code, why)
	}
}

// complete collects statistics and tears down media once, after claiming ended.
func (s *Session) complete(code int, why string) {
	s.mu.Lock()
	e := s.eng
	t38 := s.t38
	s.mu.Unlock()
	r := Result{Code: code, T38: t38}
	if e != nil {
		st := e.stats()
		r.Pages = st.PagesRx
		if s.calling || s.o.TxFile != "" {
			r.Pages = st.PagesTx
		}
		r.BitRate, r.ECM = st.BitRate, st.ECM != 0
		r.RemoteIdent = trimIdent(e.remoteIdent())
	}
	switch {
	case code == 0:
		r.OK = true
	case code > 0:
		r.Error = completionText(code)
	default:
		r.Error = why
	}
	if s.result.Error != "" && r.Error == "" && !r.OK {
		r.Error = s.result.Error
	}
	s.mu.Lock()
	s.result = r
	s.mu.Unlock()
	s.ep.SetSink(nil)
	s.ep.Stop()
	s.ep.SetRaw(netip.AddrPort{}, nil)
	if e != nil {
		e.close()
	}
	close(s.done)
}

func trimIdent(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[len(s)-1] == ' ') {
		if s[0] == ' ' {
			s = s[1:]
		} else {
			s = s[:len(s)-1]
		}
	}
	return s
}

// Done is closed when the transfer has ended.
func (s *Session) Done() <-chan struct{} { return s.done }

// Result is how it ended (after Done).
func (s *Session) Result() Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.result
}

// Close abandons the transfer.
func (s *Session) Close() { s.finish(-1, "abandoned") }

// ---------------------------------------------------------------- tones

// ToneDetector finds the fax calling tone (CNG, 1100 Hz) or the answer
// tone (CED, 2100 Hz).
type ToneDetector struct {
	freq   float64
	rate   int
	need   int // samples of tone needed
	have   int
	block  []int16
	Found  bool
	window int
}

// NewCNGDetector detects 0.4 s of CNG in audio at rate (8 or 16 kHz).
func NewCNGDetector(rate int) *ToneDetector {
	if rate <= 0 {
		rate = 8000
	}
	return &ToneDetector{freq: 1100, rate: rate, need: rate * 2 / 5, window: rate / 50}
}

// NewCEDDetector detects 0.8 s of the answer tone.
func NewCEDDetector(rate int) *ToneDetector {
	if rate <= 0 {
		rate = 8000
	}
	return &ToneDetector{freq: 2100, rate: rate, need: rate * 4 / 5, window: rate / 50}
}

// Feed adds audio and reports whether the tone has been heard.
func (d *ToneDetector) Feed(pcm []int16) bool {
	for _, v := range pcm {
		d.block = append(d.block, v)
		if len(d.block) < d.window {
			continue
		}
		if toneRatio(d.block, d.freq, d.rate) > 0.6 {
			d.have += len(d.block)
			if d.have >= d.need {
				d.Found = true
			}
		} else {
			d.have = 0
		}
		d.block = d.block[:0]
	}
	return d.Found
}

// toneRatio is the share of a block's energy at one frequency (Goertzel).
func toneRatio(x []int16, freq float64, rate int) float64 {
	k := 2 * math.Cos(2*math.Pi*freq/float64(rate))
	var s1, s2, total float64
	for _, v := range x {
		f := float64(v)
		s := f + k*s1 - s2
		s2, s1 = s1, s
		total += f * f
	}
	if total < float64(len(x))*100*100 { // below about -50 dBm0
		return 0
	}
	power := s1*s1 + s2*s2 - k*s1*s2
	return 2 * power / (float64(len(x)) * total)
}
