// Package media anchors RTP for calls: a built-in relay written in Go (no
// external daemon to install) or an existing rtpengine driven over its ng
// protocol.
//
// The built-in relay covers what an IMS needs from rtpengine: it anchors
// every call leg separately (both legs of an on-net call through one P-CSCF
// share a Call-ID), follows offers and answers from either party for the
// whole call (re-INVITE, UPDATE, PRACK, ACK), faces different networks on
// named interfaces (bridging IPv4 and IPv6), strips ICE, re-learns a party
// that moves, and measures each direction (packets, loss, jitter) so call
// records show one-way audio and poor quality. Calls whose media stops are
// reported so the network can end them.
package media

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/video"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// SDP is one session description passing an anchoring point.
type SDP struct {
	// Key identifies the anchoring: one call leg of one function, such as
	// "pcscf|<Call-ID>|orig".
	Key    string
	CallID string
	// FromCaller tells which party sent this SDP: the caller (who sent the
	// dialog's initial INVITE) or the callee.
	FromCaller bool
	// Dialog tags, when known (rtpengine needs them).
	CallerTag, CalleeTag string
	// Relay interfaces facing each party ("" is the default interface),
	// used when the anchoring is created.
	CallerIface, CalleeIface string
	// Transcode lets the built-in relay translate between codecs: it adds
	// the codecs it can transcode to offers, and when the receiving party
	// picks one of them, converts the media both ways. CalleeCodecs, when
	// set, are the only codecs the callee accepts (a trunk's list): offers
	// to the callee carry just these, transcoded as needed. Both are taken
	// when the anchoring is created.
	Transcode bool
	// CallerCodecs limits the formats on the originating side of an incoming trunk.
	CallerCodecs, CalleeCodecs []string
	// CallerTakes and CalleeTakes name the codecs that party's kind of
	// phone takes (a VoLTE handset: AMR-WB and AMR; a SIP desk phone:
	// G.722 and G.711). An offer on its way to a party that has none of
	// them gets them added, and the relay translates when the party picks
	// one: without it the phone can only refuse the call (488). An offer
	// that has one of them passes as it came. Taken when the anchoring is
	// created.
	CallerTakes, CalleeTakes []string
	// CallerSRTP and CalleeSRTP mark the parties the relay speaks SRTP
	// with when they use it (SDES, RFC 4568): it decrypts what they send,
	// encrypts what they receive, and the other party gets plain RTP.
	// Unmarked parties' SRTP passes end to end untouched.
	CallerSRTP, CalleeSRTP bool
	// CallerWebRTC and CalleeWebRTC mark WebRTC parties (DTLS-SRTP with
	// ICE); a party whose SDP is WebRTC's is recognised anyway.
	CallerWebRTC, CalleeWebRTC bool
	// CallerHold and CalleeHold: when that party puts the other on hold,
	// the relay plays the hold announcement to the held party.
	CallerHold, CalleeHold bool
	// EarlyRingback plays ringback to the caller while the callee's early
	// media is silent. All of these are taken when the anchoring is
	// created.
	EarlyRingback bool
	// Provisional marks an answer that came in a provisional response.
	Provisional bool
	// Reoffer stages an in-dialog offer and its answers until the final response.
	Reoffer *Reoffer
	Body    []byte
	// Signal is where the party that sent this SDP signals from, when
	// known: a phone behind NAT sends its media from that address too,
	// whatever its SDP says, and the relay takes it from there.
	Signal netip.Addr
}

// Anchor rewrites SDP so media flows through a relay.
type Anchor interface {
	Name() string
	// Offer anchors an SDP offer and Answer an SDP answer; both return the
	// SDP to forward to the other party.
	Offer(ctx context.Context, d SDP) ([]byte, error)
	Answer(ctx context.Context, d SDP) ([]byte, error)
	// Delete releases an anchoring and returns its media statistics.
	Delete(ctx context.Context, key string) (Stats, error)
	// Sessions lists active anchorings for the console.
	Sessions() []SessionInfo
}

// DirStats counts the media one party sent, as relayed.
type DirStats struct {
	Packets  uint64  `json:"packets"`
	Bytes    uint64  `json:"bytes"`
	Lost     uint64  `json:"lost"`      // RTP packets missing from the sequence
	JitterMs float64 `json:"jitter_ms"` // RFC 3550 interarrival jitter
}

// LossPercent is the share of RTP packets lost.
func (d DirStats) LossPercent() float64 {
	if d.Packets+d.Lost == 0 {
		return 0
	}
	return 100 * float64(d.Lost) / float64(d.Packets+d.Lost)
}

// Stats is the media of one anchoring.
type Stats struct {
	FromCaller DirStats `json:"from_caller"`
	FromCallee DirStats `json:"from_callee"`
	// Recording is the call's recording (a WAV file), when it was recorded.
	Recording string `json:"recording,omitempty"`
}

// OneWay names the silent direction when media flowed only one way ("" when
// both or neither direction carried RTP).
func (s Stats) OneWay() string {
	switch {
	case s.FromCaller.Packets > 0 && s.FromCallee.Packets == 0:
		return "nothing from the callee"
	case s.FromCallee.Packets > 0 && s.FromCaller.Packets == 0:
		return "nothing from the caller"
	}
	return ""
}

// SessionInfo describes an anchoring for the console.
type SessionInfo struct {
	Key      string    `json:"key"`
	CallID   string    `json:"call_id"`
	Created  time.Time `json:"created"`
	Streams  int       `json:"streams"`
	Held     bool      `json:"held"`
	LastSeen time.Time `json:"last_seen"`
	Engine   string    `json:"engine"`
	Stats    Stats     `json:"stats"`
	// Transcoding names the codecs being translated, such as "AMR-WB ↔ PCMA".
	Transcoding string `json:"transcoding,omitempty"`
	// SRTP names the suite of the SRTP the relay terminates, and with whom.
	SRTP string `json:"srtp,omitempty"`
	// Kernel: the kernel forwards the media (no packets reach the relay).
	Kernel bool `json:"kernel,omitempty"`
	// Standby: a copy of another node's session, kept for taking over its
	// floating address.
	Standby bool   `json:"standby,omitempty"`
	Packets uint64 `json:"packets"` // both directions
	Bytes   uint64 `json:"bytes"`
}

// ErrNoPorts is returned when the port range is exhausted.
var ErrNoPorts = errors.New("media: no free relay ports")

// ErrTooManyStreams refuses an SDP with more media than a call uses: each
// stream takes two port pairs, and an SDP costs nothing to make longer.
var ErrTooManyStreams = errors.New("media: too many media streams")

// The most streams one SDP may have the relay carry, and one anchoring may
// hold (streams an SDP removed linger until its answer).
const (
	maxStreams        = 8
	maxSessionStreams = 2 * maxStreams
)

// anchorable reports whether the relay carries a media section: RTP media
// (audio, video, real-time text) and T.38 fax (UDPTL). Anything else
// (MSRP, BFCP, data channels) is passed on unanchored.
func anchorable(m *sdp.Media) bool {
	switch strings.ToLower(m.Type) {
	case "audio", "video", "text", "image":
	default:
		return false
	}
	p := strings.ToUpper(m.Proto)
	return strings.Contains(p, "RTP/") || strings.Contains(p, "UDPTL")
}

// keepAddr gives a media section passed on unanchored the session's
// connection address as its own, before the relay rewrites the session's.
func keepAddr(s *sdp.Session, m *sdp.Media) {
	for _, l := range m.Lines {
		if l.Type == 'c' {
			return
		}
	}
	for _, l := range s.Lines {
		if l.Type == 'c' {
			pos := 0
			for pos < len(m.Lines) && m.Lines[pos].Type == 'i' {
				pos++ // c= follows i= (RFC 8866 §5)
			}
			m.Lines = slices.Insert(m.Lines, pos, sdp.Line{Type: 'c', Value: l.Value})
			return
		}
	}
}

// held reports whether no anchored stream sends both ways: a call on
// hold. Lines passed on unanchored do not count.
func held(s *sdp.Session) bool {
	active := 0
	for _, m := range s.Media {
		if m.Port == 0 || !anchorable(m) {
			continue
		}
		active++
		if s.Direction(m) == "sendrecv" {
			return false
		}
	}
	return active > 0
}

// isUDPTL reports whether a media section is T.38 fax over UDPTL, whose
// packets have no header to recognise.
func isUDPTL(m *sdp.Media) bool {
	return strings.EqualFold(m.Type, "image") && strings.Contains(strings.ToUpper(m.Proto), "UDPTL")
}

// faxOverTLS reports whether a fax line carries its UDPTL in DTLS
// (UDP/TLS/UDPTL, RFC 7345): the relay sees only DTLS records, whose
// content it cannot check, and relays them as the fax itself.
func faxOverTLS(m *sdp.Media) bool {
	return isUDPTL(m) && strings.Contains(strings.ToUpper(m.Proto), "TLS/")
}

// ---------------------------------------------------------------- built-in relay

// Interface is an address the relay listens on and writes into SDP.
type Interface struct {
	Name      string
	Bind      netip.Addr
	Advertise netip.Addr // written into SDP (default: Bind), for a relay behind NAT
	// PortMin and PortMax give the interface its own port range (a
	// firewall that opens other ports on this address); zero: the
	// relay's range.
	PortMin, PortMax int
	// DSCP marks what the relay sends from this interface (0: unmarked).
	DSCP int
}

// pool names the port range an interface takes its ports from.
func (f Interface) pool() string {
	if f.PortMin <= 0 {
		return ""
	}
	return strconv.Itoa(f.PortMin) + "-" + strconv.Itoa(f.PortMax)
}

// relayPool is built once per allocator free list, independent of aliases.
type relayPool struct {
	key, label       string
	low, high, pairs int
	traffic          *trafficPool
}

// Relay is the in-process RTP/RTCP relay.
type Relay struct {
	ifaces   map[string]Interface // by name; "" is the default
	mu       sync.Mutex
	free     map[string][]int        // by port range (Interface.pool): even RTP ports; RTCP uses the next one
	pools    []relayPool             // immutable, default first then ascending dedicated ranges
	traffic  map[string]*trafficPool // immutable, shared by allocator aliases
	pairs    int                     // port pairs in all ranges together, free or not
	sessions map[string]*session
	// timeout and holdTimeout are how long media may stop before Idle
	// reports the anchoring (calls on hold may legitimately go quiet).
	timeout, holdTimeout time.Duration
	holdAudio, ringback  AudioSource
	srtpOffer            []string // suites offered to SRTP parties
	recDir               string   // where recordings go ("" off)
	recRate              int
	legs                 sync.Map // local address -> legRef, for in-kernel forwarding
	// OnChange is told when a session on a floating address changes (its
	// SDP, a party learnt from its packets) or ends, to copy it to the
	// nodes standing by (failover.go). It must not block.
	OnChange func(key string, deleted bool)
	policy   atomic.Pointer[Policy] // what is taken as a party's address (policy.go)
	ranges   [][2]int               // the port ranges, first and last port, immutable
	// peerSignalling are the cluster's other nodes' signalling endpoints
	// as Policy.Peers last gave them (signalling.go).
	peerSignalling atomic.Pointer[endpoints]
	// refusedLog is when a refused media address was last logged (Unix
	// nanoseconds); refusedQuiet counts those refused since (policy.go).
	refusedLog   atomic.Int64
	refusedQuiet atomic.Uint64
}

type session struct {
	relay                      *Relay
	key, callID                string
	created                    time.Time
	ifA, ifB                   Interface // facing the caller and the callee
	transcode                  bool
	callerCodecs, calleeCodecs []string
	// takes: the codecs each party's kind of phone takes (by party), added
	// to an offer that reaches it with none of them. bridged: that has
	// happened on this session, so every later offer is negotiated too.
	takes      [2][]string
	bridged    bool
	srtp, hold [2]bool // by party: 0 the caller, 1 the callee
	webrtc     [2]bool
	ringback   bool
	mu         sync.Mutex
	streams    []*stream
	version    uint64 // committed media revision, under mu
	held       bool
	answered   bool
	// standby: a copy of another node's session on a floating address
	// this node does not hold (yet); it carries on when the address comes.
	standby   atomic.Bool
	restored  time.Time
	floatAddr netip.Addr // the floating address of a copy (as the snapshot says)
}

// stream relays one m= line between the caller (side a) and the callee
// (side b), each side with an RTP and an RTCP socket.
type stream struct {
	line         int // zero-based SDP m-line, including declined lines
	a, b         [2]*leg
	fromA, fromB rtpStats
	clock        atomic.Pointer[map[uint8]int] // payload type -> RTP clock rate
	start        time.Time
	neg          *negotiation              // outstanding offer (session lock)
	xc           [2]atomic.Pointer[xcoder] // translation: from the caller, from the callee
	// By party (0 the caller, 1 the callee):
	sec         [2]atomic.Pointer[srtpPair]  // SRTP with the party
	sdes        [2]sdesSide                  // SDES negotiation (session lock)
	gen         [2]atomic.Pointer[generator] // audio the relay plays to the party
	sendFmt     [2]atomic.Pointer[sdp.Codec] // the codec the party receives
	holdPending [2]bool                      // the party is being put on hold (session lock)
	formats     atomic.Pointer[map[uint8]sdp.Codec]
	srtpDrops   atomic.Uint64 // packets failing SRTP checks
	audio       bool          // an audio m= line
	udptl       atomic.Bool   // T.38 fax has been negotiated on the m= line
	faxTLS      atomic.Bool   // and its UDPTL is carried in DTLS (RFC 7345)
	rec         atomic.Pointer[recorder]
	web         [2]*webrtcSide // WebRTC state by party (session lock)
	webLive     [2]atomic.Pointer[webrtcSide]
	sess        *session
	kmu         sync.Mutex
	kern        kernelState // in-kernel forwarding (kmu)
}

type leg struct {
	conn     *net.UDPConn
	port     int
	pool     string                         // the port range the port came from
	borrowed bool                           // the port was not taken from the free list (a standby copy's)
	peer     atomic.Pointer[netip.AddrPort] // where to send: from SDP, then learned
	latch    atomic.Bool                    // peer learned from traffic
	closed   atomic.Bool
	traffic  *trafficShard
	sdp      atomic.Pointer[netip.AddrPort] // the party's address as its SDP last gave it
	from     atomic.Pointer[source]         // where the party's packets may come from until latched
}

// NewRelay creates a relay. The first interface is the default.
func NewRelay(ifaces []Interface, portMin, portMax int, timeout, holdTimeout time.Duration) (*Relay, error) {
	if len(ifaces) == 0 {
		return nil, errors.New("media: the relay needs an address")
	}
	r := &Relay{ifaces: map[string]Interface{}, sessions: map[string]*session{}, timeout: timeout, holdTimeout: holdTimeout,
		free: map[string][]int{}}
	for i, f := range ifaces {
		if !f.Bind.IsValid() {
			return nil, fmt.Errorf("media: interface %q has no address", f.Name)
		}
		if !f.Advertise.IsValid() {
			f.Advertise = f.Bind
		}
		if f.Advertise.IsUnspecified() {
			return nil, fmt.Errorf("media: interface %q listens on every address; give the address to write into SDP (advertise)", f.Name)
		}
		if i == 0 {
			r.ifaces[""] = f
		}
		if f.Name != "" {
			r.ifaces[f.Name] = f
		}
	}
	r.free[""] = portRange(portMin, portMax)
	r.pools = []relayPool{{label: "default", pairs: len(r.free[""])}}
	for _, f := range r.ifaces {
		if k := f.pool(); k != "" && r.free[k] == nil {
			r.free[k] = portRange(f.PortMin, f.PortMax)
			r.pools = append(r.pools, relayPool{key: k, low: f.PortMin, high: f.PortMax, pairs: len(r.free[k])})
		}
	}
	for _, ports := range r.free {
		if len(ports) > 0 {
			r.ranges = append(r.ranges, [2]int{ports[0], ports[len(ports)-1] + 1})
		}
	}
	dedicated := r.pools[1:]
	sort.Slice(dedicated, func(i, j int) bool {
		a, b := dedicated[i], dedicated[j]
		if a.low != b.low {
			return a.low < b.low
		}
		return a.high < b.high
	})
	r.traffic = make(map[string]*trafficPool, len(r.pools))
	for i := range r.pools {
		r.pools[i].traffic = new(trafficPool)
		r.traffic[r.pools[i].key] = r.pools[i].traffic
		if i > 0 {
			r.pools[i].label = "dedicated_" + strconv.Itoa(i)
		}
		r.pairs += r.pools[i].pairs
	}
	return r, nil
}

// portRange lists the even RTP ports of a range (RTCP takes the next).
func portRange(lo, hi int) []int {
	if lo < 1024 {
		lo = 30000
	}
	if hi <= lo {
		hi = lo + 9999
	}
	if lo%2 == 1 {
		lo++
	}
	out := []int{}
	for p := lo; p+1 <= hi; p += 2 {
		out = append(out, p)
	}
	return out
}

// Name implements Anchor.
func (r *Relay) Name() string { return "builtin" }

// SetTimeouts changes how long media may stop (in a call and on hold).
func (r *Relay) SetTimeouts(timeout, hold time.Duration) {
	r.mu.Lock()
	r.timeout, r.holdTimeout = timeout, hold
	r.mu.Unlock()
}

func (r *Relay) iface(name string) Interface {
	if f, ok := r.ifaces[name]; ok {
		return f
	}
	return r.ifaces[""]
}

// BindAddress returns the immutable bind address for a relay interface.
func (r *Relay) BindAddress(name string) netip.Addr { return r.ifaces[name].Bind }

// Interfaces lists the interface names (the default first).
func (r *Relay) Interfaces() []string {
	var out []string
	for n := range r.ifaces {
		if n != "" {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return append([]string{""}, out...)
}

func (r *Relay) allocPair(f Interface) ([2]*leg, error) {
	pool := f.pool()
	var busy []int // ports something else holds, tried once
	defer func() {
		if len(busy) > 0 {
			r.mu.Lock()
			r.free[pool] = append(r.free[pool], busy...)
			r.mu.Unlock()
		}
	}()
	for {
		r.mu.Lock()
		free := r.free[pool]
		if len(free) == 0 {
			r.mu.Unlock()
			return [2]*leg{}, ErrNoPorts
		}
		// A port picked at random among the half free longest: the next
		// call's ports cannot be told from the last ones', and a port
		// just given back is not handed out again at once.
		i := rand.IntN((len(free) + 1) / 2)
		port := free[i]
		r.free[pool] = slices.Delete(free, i, i+1)
		r.mu.Unlock()
		pair, err := r.bindPair(f, port, pool)
		if err != nil {
			if !errors.Is(err, syscall.EADDRINUSE) {
				r.release(pool, port)
				return [2]*leg{}, err
			}
			busy = append(busy, port)
			continue
		}
		return pair, nil
	}
}

// bindPair opens the RTP and RTCP sockets of a port pair (sockets on a
// floating address bind before the node holds it).
func (r *Relay) bindPair(f Interface, port int, pool string) ([2]*leg, error) {
	lc := net.ListenConfig{Control: failover.BindControl}
	open := func(p int) (*net.UDPConn, error) {
		c, err := lc.ListenPacket(context.Background(), "udp", netip.AddrPortFrom(f.Bind, uint16(p)).String())
		if err != nil {
			return nil, err
		}
		markDSCP(c.(*net.UDPConn), f.DSCP)
		return c.(*net.UDPConn), nil
	}
	rtp, err := open(port)
	if err != nil {
		return [2]*leg{}, err
	}
	rtcp, err := open(port + 1)
	if err != nil {
		rtp.Close()
		return [2]*leg{}, err
	}
	_ = rtp.SetReadBuffer(1 << 20)
	shards := r.traffic[pool]
	traffic := &shards[uint(port/2)%uint(len(shards))]
	return [2]*leg{{conn: rtp, port: port, pool: pool, traffic: traffic}, {conn: rtcp, port: port + 1, pool: pool, traffic: traffic}}, nil
}

func (r *Relay) release(pool string, port int) {
	r.mu.Lock()
	r.free[pool] = append(r.free[pool], port)
	r.mu.Unlock()
}

// SetSRTPOffer sets the suites offered to parties that use SRTP, in order
// of preference (nil: DefaultSRTPOffer).
func (r *Relay) SetSRTPOffer(suites []string) {
	r.mu.Lock()
	r.srtpOffer = suites
	r.mu.Unlock()
}

// Offer implements Anchor.
func (r *Relay) Offer(ctx context.Context, d SDP) ([]byte, error) {
	out, err := r.relaySDP(d, true)
	if err == nil && d.Reoffer == nil {
		r.changed(d.Key, false)
	}
	return out, err
}

// Answer implements Anchor.
func (r *Relay) Answer(ctx context.Context, d SDP) ([]byte, error) {
	out, err := r.relaySDP(d, false)
	if err == nil && d.Reoffer == nil {
		r.changed(d.Key, false)
	}
	return out, err
}

// A rejected m-line occupies a position in subsequent SDP but has
// no ports. A later offer may activate that position out of order.
func (sess *session) streamAt(line int) *stream {
	if line < len(sess.streams) && sess.streams[line].line == line {
		return sess.streams[line]
	}
	for _, st := range sess.streams {
		if st.line == line {
			return st
		}
	}
	return nil
}

// relaySDP learns the sender's media addresses and rewrites the SDP so the
// receiving party sends to the relay; with transcoding it also negotiates
// the codecs each party uses.
func (r *Relay) relaySDP(d SDP, offer bool) (_ []byte, err error) {
	change := d.Reoffer
	if change != nil && change.done {
		return nil, errors.New("media: reoffer already completed")
	}
	if change != nil && !offer {
		change.answered = false
	}
	s, err := sdp.Parse(d.Body)
	if err != nil {
		return nil, err
	}
	active := 0
	for _, m := range s.Media {
		if m.Port != 0 && anchorable(m) {
			active++
		}
	}
	if active > maxStreams {
		return nil, ErrTooManyStreams
	}
	r.mu.Lock()
	sess := r.sessions[d.Key]
	if sess == nil && change != nil {
		r.mu.Unlock()
		return nil, errors.New("media: call ended during reoffer")
	}
	if sess == nil {
		sess = &session{relay: r, key: d.Key, callID: d.CallID, created: time.Now(), ifA: r.iface(d.CallerIface), ifB: r.iface(d.CalleeIface),
			transcode: d.Transcode || len(d.CalleeCodecs) > 0, callerCodecs: d.CallerCodecs, calleeCodecs: d.CalleeCodecs,
			takes: [2][]string{d.CallerTakes, d.CalleeTakes},
			srtp:  [2]bool{d.CallerSRTP, d.CalleeSRTP}, hold: [2]bool{d.CallerHold, d.CalleeHold}, ringback: d.EarlyRingback,
			webrtc: [2]bool{d.CallerWebRTC, d.CalleeWebRTC}}
		r.sessions[d.Key] = sess
	}
	r.mu.Unlock()
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if change != nil {
		if offer {
			if change.live != nil {
				return nil, errors.New("media: duplicate reoffer")
			}
			change.prepare(sess, d.FromCaller)
		} else if change.live != sess || change.version != sess.version {
			return nil, errors.New("media: stale reoffer answer")
		} else {
			clear(change.accepted)
		}
		sess = change.draft
	}
	// The receiving party sees the relay on the interface facing it.
	toAddr := sess.ifB.Advertise
	if !d.FromCaller {
		toAddr = sess.ifA.Advertise
	}
	var created []*stream // this SDP's new streams on the live session
	defer func() {
		if err != nil {
			// A refused SDP leaves no streams behind.
			for _, st := range created {
				r.dropStream(sess, st)
			}
		}
	}()
	for i, m := range s.Media {
		if m.Port != 0 && !anchorable(m) {
			// Not media the relay carries (MSRP, BFCP, data channels,
			// which set up their own connections): passed on
			// unanchored, at the party's own address. An anchored
			// stream this line replaces ends as a refused one does.
			keepAddr(s, m)
		}
		if m.Port == 0 || !anchorable(m) {
			// A refused or removed stream. Once the answer is final its
			// ports go back (a re-offer's, when it is accepted: Finish).
			if !offer && change == nil && !d.Provisional {
				if st := sess.streamAt(i); st != nil {
					r.dropStream(sess, st)
				}
			}
			continue
		}
		st := sess.streamAt(i)
		fresh := st == nil
		if fresh {
			if change != nil && !offer {
				return nil, errors.New("media: answer added an unoffered stream")
			}
			if len(sess.streams) >= maxSessionStreams {
				return nil, ErrTooManyStreams
			}
			st = &stream{line: i, start: time.Now(), audio: strings.EqualFold(m.Type, "audio"), sess: sess}
			var err error
			if st.a, err = r.allocPair(sess.ifA); err != nil {
				return nil, err
			}
			if st.b, err = r.allocPair(sess.ifB); err != nil {
				st.a[0].conn.Close()
				st.a[1].conn.Close()
				r.release(st.a[0].pool, st.a[0].port)
				return nil, err
			}
			sess.streams = append(sess.streams, st)
			if change == nil {
				created = append(created, st)
				r.indexLegs(st)
				r.start(st)
			}
		}
		// A fax stream (T.38) carries UDPTL, which has no header: the
		// relay checks its framing only. A stream is one from the SDP
		// that makes it, and otherwise once an answer accepts the change
		// (a re-offer's when Finish commits it): a refused re-offer
		// leaves the stream as it was, and an accepted one back to audio
		// makes it RTP again.
		if fresh || !offer {
			fax := isUDPTL(m)
			st.udptl.Store(fax)
			st.faxTLS.Store(faxOverTLS(m))
			if fax && change == nil {
				st.setTranscoders(nil, nil) // the audio's translation ends with it
			}
		}
		if change != nil && !offer {
			change.accepted[i] = true
		}
		from, to := 0, 1 // the party that sent this SDP and the one receiving it
		if !d.FromCaller {
			from, to = 1, 0
		}
		if isWebRTC(s, m) {
			sess.webrtc[from] = true
		}
		if sess.webrtc[from] {
			if err := st.webrtcIn(s, m, from, offer); err != nil {
				return nil, err
			}
		}
		audio := strings.EqualFold(m.Type, "audio")
		rtpProto := strings.HasPrefix(strings.ToUpper(m.Proto), "RTP/")
		// An incoming carrier can offer codecs besides its interconnect profile.
		// Restrict the carrier side before selecting a transcoder. A core-side
		// offer can still add permitted carrier codecs through negotiation.
		if audio && len(sess.callerCodecs) > 0 && (d.FromCaller || !sess.transcode) {
			if err := keepCarrierCodecs(m, sess.callerCodecs, offer); err != nil {
				return nil, err
			}
		}
		var declared *sdp.Codec // the answerer's codec, as it declared it
		if audio && !offer {
			declared = firstAudio(m)
		}
		if audio && offer && sess.hold[from] {
			addr, _ := s.Addr(m)
			dir := s.Direction(m)
			st.holdPending[to] = dir == "sendonly" || dir == "inactive" || addr.IsValid() && addr.IsUnspecified()
			if change == nil && !st.holdPending[to] {
				st.stopGen(to, genHold) // taken off hold
			}
		}
		if sess.srtp[from] && rtpProto && !sess.webrtc[from] {
			if err := st.sdesIn(m, from, offer); err != nil {
				return nil, err
			}
		}
		st.learnClock(m)
		if sess.transcode && strings.EqualFold(m.Type, "video") && !isSAVP(m.Proto) {
			var err error
			if offer {
				err = st.negotiateVideoOffer(s, m, d.FromCaller)
			} else {
				err = st.negotiateVideoAnswer(s, m, d.FromCaller)
			}
			if err != nil {
				return nil, err
			}
			st.learnClock(m)
		}
		if audio && !isSAVP(m.Proto) {
			var err error
			switch {
			case offer && sess.transcode:
				allowed := sess.callerCodecs
				if d.FromCaller {
					allowed = sess.calleeCodecs
				}
				err = st.negotiateOffer(s, m, d.FromCaller, allowed, nil)
			case offer && len(sess.takes[to]) > 0 && lacks(m, sess.takes[to]):
				// The party this offer goes to would find no codec in
				// it: add what its kind of phone takes.
				sess.bridged = true
				err = st.negotiateOffer(s, m, d.FromCaller, nil, sess.takes[to])
			case offer && sess.bridged && len(sess.takes[to]) > 0:
				// Nothing to add this time; its answer still settles
				// whether the stream goes on being translated.
				err = st.negotiateOffer(s, m, d.FromCaller, nil, []string{})
			case offer && sess.bridged:
				// From the phone this relay translates for, to a party
				// whose kind is not known here: every codec the relay
				// translates, as with transcoding switched on.
				err = st.negotiateOffer(s, m, d.FromCaller, nil, nil)
			case !offer && (sess.transcode || st.neg != nil):
				if err = st.negotiateAnswer(s, m, d.FromCaller); err != nil {
					// What passes the answer on may forward it as it
					// came: say why here, where the codecs are known.
					slog.Warn("media relay: an answer's codecs cannot be translated", "call", d.CallID, "line", i,
						"codecs", codecList(m), "err", err)
				}
			}
			if err != nil {
				return nil, err
			}
			st.learnClock(m)
		}
		fromLegs, outLegs := st.a, st.b
		if !d.FromCaller {
			fromLegs, outLegs = st.b, st.a
		}
		if addr, ok := s.Addr(m); ok && !addr.IsUnspecified() && !(sess.webrtc[from] && st.web[from] != nil && st.web[from].ice()) {
			// (A party using ICE is where its checks come from.)
			f := sess.ifA
			if from == 1 {
				f = sess.ifB
			}
			r.setPeer(f, fromLegs[0], addr, m.Port, d.Signal)
			r.setPeer(f, fromLegs[1], addr, rtcpPortOf(s, m), d.Signal)
		}
		m.Port = outLegs[0].port
		s.SetAddr(m, toAddr)
		if _, ok := s.Attr(m, "rtcp"); ok {
			m.SetAttr("rtcp", strconv.Itoa(outLegs[1].port))
		}
		if sess.srtp[to] && rtpProto && !sess.webrtc[to] {
			if err := st.sdesOut(m, to, offer); err != nil {
				return nil, err
			}
		}
		defer st.kernelSync()
		if sess.webrtc[to] && rtpProto {
			if err := st.webrtcOut(s, m, to, offer, toAddr, outLegs[0].port, i); err != nil {
				return nil, err
			}
		}
		if audio && !offer {
			if declared != nil {
				st.sendFmt[from].Store(declared)
			}
			if f := firstAudio(m); f != nil {
				st.sendFmt[to].Store(f)
			}
			if change == nil && st.holdPending[from] {
				st.holdPending[from] = false
				if hold, _ := r.audio(); hold != nil {
					st.startGen(from, genHold, hold(), 0)
				}
			}
			if from == 1 {
				if d.Provisional && sess.ringback && !sess.answered {
					_, rb := r.audio()
					st.startGen(0, genRingback, rb(), ringbackWait)
				} else if !d.Provisional {
					st.stopGen(0, genRingback)
				}
			}
		}
	}
	s.SetAddr(nil, toAddr)
	s.SetOriginAddr(toAddr)
	toParty := 1
	if !d.FromCaller {
		toParty = 0
	}
	if !sess.webrtc[toParty] {
		s.StripICE()
	}
	sess.held = held(s)
	if change == nil {
		sess.version++
	} else if !offer {
		change.answered = true
	}
	return s.Bytes(), nil
}

func rtcpPortOf(s *sdp.Session, m *sdp.Media) int {
	if v, ok := s.Attr(m, "rtcp"); ok {
		if p, err := strconv.Atoi(strings.Fields(v + " ")[0]); err == nil && p > 0 {
			return p
		}
	}
	if _, mux := s.Attr(m, "rtcp-mux"); mux {
		return m.Port
	}
	return m.Port + 1
}

func (st *stream) learnClock(m *sdp.Media) {
	clocks := map[uint8]int{}
	if old := st.clock.Load(); old != nil {
		for k, v := range *old {
			clocks[k] = v
		}
	}
	formats := map[uint8]sdp.Codec{}
	if old := st.formats.Load(); old != nil {
		for k, v := range *old {
			formats[k] = v
		}
	}
	for _, c := range m.Codecs() {
		if pt, err := strconv.Atoi(c.PT); err == nil && pt >= 0 && pt < 128 && c.Rate > 0 {
			clocks[uint8(pt)] = c.Rate
			formats[uint8(pt)] = c
		}
	}
	st.clock.Store(&clocks)
	st.formats.Store(&formats)
}

// formatOf is the format a payload type stands for in the stream's SDP.
func (st *stream) formatOf(pt uint8) (sdp.Codec, bool) {
	if m := st.formats.Load(); m != nil {
		c, ok := (*m)[pt]
		return c, ok
	}
	return sdp.Codec{}, false
}

// firstAudio is a media section's preferred audio codec.
func firstAudio(m *sdp.Media) *sdp.Codec {
	for _, c := range m.Codecs() {
		if isAudioCodec(c) {
			return &c
		}
	}
	return nil
}

func (st *stream) clockOf(pt uint8) int {
	if m := st.clock.Load(); m != nil {
		if r, ok := (*m)[pt]; ok {
			return r
		}
	}
	return 8000
}

// start launches the forwarding goroutines: what arrives on the caller's
// side goes out of the callee's side and the other way round.
func (r *Relay) start(st *stream) {
	for side := 0; side < 2; side++ {
		for sock := 0; sock < 2; sock++ {
			go r.pump(st, side, sock)
		}
	}
}

// leg is a party's socket: sock 0 for RTP, 1 for RTCP.
func (st *stream) leg(side, sock int) *leg {
	if side == 0 {
		return st.a[sock]
	}
	return st.b[sock]
}

// send writes a packet to a party, protected when the party uses SRTP.
// scratch is the caller's buffer for the protected packet.
func (st *stream) send(side, sock int, p []byte, rtp bool, scratch *[]byte) {
	if w := st.webLive[side].Load(); w != nil {
		if !w.secure.Load() {
			st.leg(side, sock).traffic.noPeerDrops.Add(1)
			return // nothing reaches a WebRTC party before its keys
		}
		if sock == 1 {
			w.mu.Lock()
			if w.mux {
				sock = 0 // RTCP shares the RTP port
			}
			w.mu.Unlock()
		}
	}
	out := st.leg(side, sock)
	dst := out.peer.Load()
	if dst == nil {
		out.traffic.noPeerDrops.Add(1)
		return
	}
	if sec := st.sec[side].Load(); sec != nil {
		var err error
		if rtp {
			*scratch, err = sec.send.protectRTP((*scratch)[:0], p)
		} else {
			*scratch, err = sec.send.protectRTCP((*scratch)[:0], p)
		}
		if err != nil {
			out.traffic.srtpDrops.Add(1)
			return
		}
		p = *scratch
	}
	if _, err := out.conn.WriteToUDPAddrPort(p, *dst); err != nil {
		if !out.closed.Load() {
			out.traffic.writeErrors.Add(1)
		}
	} else if rtp {
		out.traffic.packetsOut.Add(1)
		out.traffic.bytesOut.Add(uint64(len(p)))
	}
}

// isRTCP recognises an RTCP packet (RFC 5761 packet types 192-223).
func isRTCP(p []byte) bool {
	return len(p) >= 8 && p[0]>>6 == 2 && p[1] >= 192 && p[1] <= 223
}

// isZRTP recognises a ZRTP packet (RFC 6189 §5): phones agreeing their keys
// end to end through the relay.
func isZRTP(p []byte) bool {
	return len(p) >= 12 && p[0] == 0x10 && binary.BigEndian.Uint32(p[4:]) == 0x5a525450
}

func (r *Relay) pump(st *stream, side, sock int) {
	p := &pumper{r: r, st: st, side: side, sock: sock, other: 1 - side, in: st.leg(side, sock), stats: &st.fromA, xc: &st.xc[0]}
	if side == 1 {
		p.stats, p.xc = &st.fromB, &st.xc[1]
	}
	buf := make([]byte, 2048)
	for {
		n, src, err := p.in.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if p.in.closed.Load() {
				return
			}
			p.in.traffic.readErrors.Add(1)
			continue
		}
		if !p.packet(buf[:n], netip.AddrPortFrom(src.Addr().Unmap(), src.Port())) {
			// Relaying the packet panicked (logged and counted): this
			// stream stops, the rest of the relay carries on.
			st.abort()
			return
		}
	}
}

// pumper relays what arrives on one socket of a stream.
type pumper struct {
	r                 *Relay
	st                *stream
	side, sock, other int
	in                *leg
	stats             *rtpStats
	xc                *atomic.Pointer[xcoder]
	scratch           []byte
}

// packet relays one datagram from the party on the pumper's side. It
// reports false when doing so panicked.
func (p *pumper) packet(data []byte, src netip.AddrPort) (ok bool) {
	defer safe.Handle(nil, "media relay", func(any) { ok = false })
	st, side, sock, other, in := p.st, p.side, p.sock, p.other, p.in
	n := len(data)
	rtpSocket := sock == 0
	if rtpSocket {
		// A WebRTC party's connectivity checks and DTLS handshake
		// stay here.
		if w := st.webLive[side].Load(); w != nil {
			if isSTUN(data) {
				st.iceLite(w, side, in, data, src)
				return true
			}
			if isDTLS(data) {
				st.dtlsIn(w, side, in, data, src)
				return true
			}
		}
	}
	if st.webLive[side].Load() != nil && st.sec[side].Load() == nil {
		// A WebRTC party's media is SRTP keyed by its handshake: until
		// that is done nothing from its side is relayed.
		st.srtpDrops.Add(1)
		in.traffic.srtpDrops.Add(1)
		return true
	}
	if in.latch.Load() {
		if peer := in.peer.Load(); peer != nil && *peer != src {
			in.traffic.sourceDrops.Add(1)
			return true
		}
	} else if !p.r.admits(st.iface(side), in, src) {
		// Not from where the party's SDP says it is (policy.go).
		in.traffic.sourceDrops.Add(1)
		return true
	}
	// Only media is relayed, and only what looks like media for this
	// stream teaches the relay where its party is (datagram.go).
	kind := kindOf(data, st.udptl.Load(), st.faxTLS.Load())
	if kind == notMedia {
		in.traffic.nonMediaDrops.Add(1)
		return true
	}
	pkt := data
	rtp := kind == mediaRTP
	if sec := st.sec[side].Load(); sec != nil {
		var err error
		switch kind {
		case mediaRTP:
			pkt, err = sec.recv.unprotectRTP(pkt)
		case mediaRTCP:
			pkt, err = sec.recv.unprotectRTCP(pkt)
		default:
			err = errSRTPShort // STUN and the like: nothing to relay
		}
		if err != nil {
			st.srtpDrops.Add(1)
			in.traffic.srtpDrops.Add(1)
			return true
		}
	}
	if !in.latch.Load() {
		// Learn a NAT mapping from an accepted packet (a keepalive
		// will do). On an SRTP leg, authentication must succeed before
		// its destination changes. Only the first accepted packet after
		// a move needs a heap copy. Taking &src here allocates on every
		// socket read.
		learned := src
		in.peer.Store(&learned)
		in.latch.Store(true)
		st.kernelSync()
		p.r.changed(st.sess.key, false)
	}
	if kind == mediaCheck {
		return true // STUN or DTLS that this stream does not use: not relayed
	}
	now := time.Now()
	stats := p.stats
	stats.last.Store(now.UnixNano())
	if rtpSocket && rtp {
		stats.packets.Add(1)
		stats.bytes.Add(uint64(n))
		in.traffic.packetsIn.Add(1)
		in.traffic.bytesIn.Add(uint64(n))
		stats.observe(pkt, now.Sub(st.start), st.clockOf, in.traffic)
		if rec := st.rec.Load(); rec != nil {
			rec.write(side, pkt, st.formatOf)
		}
	}
	if rtp {
		// Audio the relay plays to the other party holds this
		// party's back.
		if g := st.gen[other].Load(); g != nil && g.blocks(pkt) {
			return true
		}
	}
	if x := p.xc.Load(); x != nil {
		// Transcoding: translated RTP only; the other side's RTCP
		// describes a stream the far end does not receive.
		if rtp {
			for _, out := range x.process(pkt) {
				st.send(other, sock, out, true, &p.scratch)
			}
			if x.video != nil {
				// The decoder needs a keyframe from this party.
				if fb := x.video.Feedback(); fb != nil {
					st.send(side, 1, fb, false, &p.scratch)
				}
			}
		} else if y := st.xc[other].Load(); y != nil && y.passing() {
			// What this party receives comes from the other party as
			// it is: so does its feedback go to it.
			st.send(other, sock, pkt, false, &p.scratch)
		} else if y != nil && y.video != nil && isRTCP(pkt) && video.KeyframeRequested(pkt) {
			// This party asks for a keyframe of the video made for it.
			y.video.RequestKeyframe()
		}
		return true
	}
	st.send(other, sock, pkt, rtp, &p.scratch)
	return true
}

// abort stops a stream whose packets cannot be relayed safely any more: its
// sockets close, so its pumps end. The call keeps its signalling; the
// sockets' ports go back to the pool when the anchoring is deleted.
func (st *stream) abort() {
	for _, l := range []*leg{st.a[0], st.a[1], st.b[0], st.b[1]} {
		l.closed.Store(true)
		l.conn.Close()
	}
}

// isRTP tells RTP from RTCP (which may share the port with rtcp-mux).
func isRTP(p []byte) bool {
	if len(p) < 12 || p[0]>>6 != 2 {
		return false
	}
	return p[1] < 192 || p[1] > 223 // RTCP packet types 192-223 (RFC 5761)
}

// rtpStats follows one party's RTP. The counters are read by the console;
// the sequence and jitter state is owned by the RTP socket's goroutine.
type rtpStats struct {
	packets, bytes, lost, jitterUs atomic.Uint64
	last                           atomic.Int64 // unix nanoseconds of the last RTP or RTCP packet

	started       bool
	ssrc          uint32
	base, max     uint16
	cycles        uint64
	received      uint64
	lostBefore    uint64 // lost under earlier SSRCs
	transit       uint32
	offloaded     atomic.Bool // rebase after packets handled by the kernel
	transitKnown  bool
	jitter, clock float64
}

// observe updates loss (RFC 3550 A.3) and interarrival jitter (A.8).
func (s *rtpStats) observe(p []byte, arrival time.Duration, clockOf func(uint8) int, totals *trafficShard) {
	pt := p[1] & 0x7f
	seq := binary.BigEndian.Uint16(p[2:4])
	ts := binary.BigEndian.Uint32(p[4:8])
	ssrc := binary.BigEndian.Uint32(p[8:12])
	if (s.offloaded.Load() && s.offloaded.Swap(false)) || !s.started || ssrc != s.ssrc {
		if s.started {
			s.lostBefore += s.lostNow()
		}
		s.started, s.ssrc, s.base, s.max, s.cycles, s.received, s.transitKnown = true, ssrc, seq, seq, 0, 0, false
	} else if d := seq - s.max; d != 0 && d < 0x8000 {
		if seq < s.max {
			s.cycles++ // the sequence number wrapped
		}
		s.max = seq
	}
	s.received++
	lost := s.lostBefore + s.lostNow()
	if prior := s.lost.Load(); lost != prior {
		if lost > prior {
			totals.sequenceGaps.Add(lost - prior)
		} else {
			totals.lossCorrections.Add(prior - lost)
		}
		s.lost.Store(lost)
	}
	rate := clockOf(pt)
	// Keep timestamp differences modulo 2^32 across RTP wrap. Convert
	// seconds and nanoseconds separately to avoid overflow on long calls.
	ticks := uint32(arrival/time.Second)*uint32(rate) + uint32(int64(arrival%time.Second)*int64(rate)/int64(time.Second))
	transit := ticks - ts
	if s.transitKnown && float64(rate) == s.clock {
		d := int64(int32(transit - s.transit))
		if d < 0 {
			d = -d
		}
		s.jitter += (float64(d) - s.jitter) / 16
		us := uint64(s.jitter * 1e6 / float64(rate))
		s.jitterUs.Store(us)
		totals.jitterMicros.Add(us)
		totals.jitterSamples.Add(1)
	} else {
		s.jitter = 0
		s.jitterUs.Store(0)
	}
	s.transit, s.transitKnown, s.clock = transit, true, float64(rate)
}

func (s *rtpStats) lostNow() uint64 {
	expected := s.cycles<<16 + uint64(s.max) - uint64(s.base) + 1
	if expected > s.received {
		return expected - s.received
	}
	return 0
}

func (s *rtpStats) snapshot() DirStats {
	return DirStats{Packets: s.packets.Load(), Bytes: s.bytes.Load(), Lost: s.lost.Load(), JitterMs: float64(s.jitterUs.Load()) / 1000}
}

func addStats(sum *DirStats, d DirStats) {
	sum.Packets += d.Packets
	sum.Bytes += d.Bytes
	sum.Lost += d.Lost
	if d.JitterMs > sum.JitterMs {
		sum.JitterMs = d.JitterMs
	}
}

func (sess *session) stats() (Stats, time.Time) {
	var out Stats
	var last time.Time
	for _, st := range sess.streams {
		st.kernelHarvest()
		addStats(&out.FromCaller, st.fromA.snapshot())
		addStats(&out.FromCallee, st.fromB.snapshot())
		for _, l := range []int64{st.fromA.last.Load(), st.fromB.last.Load()} {
			if l > 0 && time.Unix(0, l).After(last) {
				last = time.Unix(0, l)
			}
		}
	}
	return out, last
}

// Delete implements Anchor.
func (r *Relay) Delete(ctx context.Context, key string) (Stats, error) {
	r.mu.Lock()
	sess := r.sessions[key]
	delete(r.sessions, key)
	r.mu.Unlock()
	if sess == nil {
		return Stats{}, nil
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	stats, _ := sess.stats()
	var recs []*recorder
	for _, st := range sess.streams {
		if rec := st.rec.Swap(nil); rec != nil {
			recs = append(recs, rec)
			stats.Recording = rec.path
		}
	}
	if len(recs) > 0 {
		// The file is assembled after the call; its name is known now.
		safe.Go(nil, "call recording", func() {
			for _, rec := range recs {
				_, _ = rec.finish()
			}
		})
	}
	for _, st := range sess.streams {
		r.unindexLegs(st)
	}
	for _, st := range sess.streams {
		st.kernelClear()
		st.closeWebRTC()
		st.setTranscoders(nil, nil)
		st.stopGen(0, 0)
		st.stopGen(1, 0)
		r.releaseSockets(st)
	}
	if !sess.standby.Load() {
		r.changed(key, true)
	}
	return stats, nil
}

// dropStream ends a stream the parties no longer use (its m-line refused
// or removed with port 0, RFC 3264 §8.2) and gives its ports back; the
// other streams keep their m-line positions. A stream being recorded
// stays until the call ends, with its recording. The session is locked.
func (r *Relay) dropStream(sess *session, st *stream) {
	if st.rec.Load() != nil {
		return
	}
	r.unindexLegs(st)
	st.kernelClear()
	st.closeWebRTC()
	st.setTranscoders(nil, nil)
	st.stopGen(0, 0)
	st.stopGen(1, 0)
	r.releaseSockets(st)
	sess.streams = slices.DeleteFunc(sess.streams, func(s *stream) bool { return s == st })
}

func (r *Relay) releaseSockets(st *stream) {
	for _, l := range []*leg{st.a[0], st.a[1], st.b[0], st.b[1]} {
		l.closed.Store(true)
		l.conn.Close()
	}
	for _, l := range []*leg{st.a[0], st.b[0]} {
		if !l.borrowed {
			r.release(l.pool, l.port)
		}
	}
}

// sessionList copies only references so the allocator stays available
// while the caller locks sessions or collects kernel counters.
func (r *Relay) sessionList() []*session {
	r.mu.Lock()
	list := make([]*session, 0, len(r.sessions))
	for _, s := range r.sessions {
		list = append(list, s)
	}
	r.mu.Unlock()
	return list
}

// Sessions implements Anchor.
func (r *Relay) Sessions() []SessionInfo {
	list := r.sessionList()
	out := make([]SessionInfo, 0, len(list))
	for _, s := range list {
		s.mu.Lock()
		stats, last := s.stats()
		si := SessionInfo{Key: s.key, CallID: s.callID, Created: s.created, Streams: len(s.streams), Held: s.held, LastSeen: last,
			Engine: "builtin", Stats: stats, Standby: s.standby.Load()}
		for _, st := range s.streams {
			if t := st.transcoding(); t != "" {
				si.Transcoding = t
			}
			for side, name := range []string{"caller", "callee"} {
				if sec := st.sec[side].Load(); sec != nil {
					si.SRTP = sec.name + " with the " + name
				}
			}
			if st.inKernel() {
				si.Kernel = true
			}
		}
		s.mu.Unlock()
		si.Packets = stats.FromCaller.Packets + stats.FromCallee.Packets
		si.Bytes = stats.FromCaller.Bytes + stats.FromCallee.Bytes
		out = append(out, si)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// Quiet is an anchoring whose media stopped for longer than its timeout.
type Quiet struct {
	Key  string
	Held bool
	// Since is when media was last seen (the anchoring's creation if never).
	Since time.Time
}

// Idle lists anchorings whose media stopped: no RTP or RTCP either way for
// Timeout (HoldTimeout for calls on hold), counted from after. The caller
// decides what to do: a call that is still ringing has no media yet. The
// watchdog calls it regularly: it also asks Policy.Peers again.
func (r *Relay) Idle(now time.Time, after func(key string) time.Time) []Quiet {
	r.refreshSignalling()
	r.mu.Lock()
	timeout, hold := r.timeout, r.holdTimeout
	r.mu.Unlock()
	// The watchdog runs regularly on every node. Avoid constructing and
	// sorting the console's full session records or asking the call store
	// about recently active media. Still harvest offload counters for all
	// streams, including standby and timeout-disabled sessions.
	var out []Quiet
	for _, s := range r.sessionList() {
		s.mu.Lock()
		held := s.held
		var last int64
		for _, st := range s.streams {
			st.kernelHarvest()
			last = max(last, st.fromA.last.Load(), st.fromB.last.Load())
		}
		s.mu.Unlock()
		if s.standby.Load() {
			continue
		}
		limit := timeout
		if held {
			limit = hold
		}
		if limit <= 0 {
			continue
		}
		since := s.created
		if last > 0 {
			since = time.Unix(0, last)
		}
		if now.Sub(since) <= limit {
			continue
		}
		if after != nil {
			if t := after(s.key); t.After(since) {
				since = t
			}
		}
		if now.Sub(since) > limit {
			out = append(out, Quiet{Key: s.key, Held: held, Since: since})
		}
	}
	return out
}

// PoolUsage contains allocator pair counts without endpoint identifiers.
type PoolUsage struct {
	Pool      string
	Free, All int
}

// Capacity snapshots the same active, standby and pending entries as Sessions,
// without copying, locking or sorting individual sessions. The returned slices
// and aggregate gauges reflect one observation of the allocator.
func (r *Relay) Capacity() (sessions, free, all int, pools []PoolUsage) {
	pools = make([]PoolUsage, len(r.pools))
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, p := range r.pools {
		n := len(r.free[p.key])
		pools[i] = PoolUsage{Pool: p.label, Free: n, All: p.pairs}
		free += n
	}
	return len(r.sessions), free, r.pairs, pools
}

// FreePorts returns the number of free port pairs (in every range).
func (r *Relay) FreePorts() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, ps := range r.free {
		n += len(ps)
	}
	return n
}

// PortPairs is how many port pairs the relay has in all its ranges, the
// default one and each interface's own, whether in use or not.
func (r *Relay) PortPairs() int { return r.pairs }

// SecureOffer turns an offer the relay just produced for a party (toCaller
// tells which) into an SDES offer: RTP/SAVP with a key per suite. Forks of
// one offer share the keys; the party's answer picks one. Streams the
// relay does not speak SRTP on are left as they are.
func (r *Relay) SecureOffer(key string, toCaller bool, body []byte) ([]byte, error) {
	r.mu.Lock()
	sess := r.sessions[key]
	suites := r.srtpOffer
	r.mu.Unlock()
	if suites == nil {
		suites = DefaultSRTPOffer
	}
	side := 1
	if toCaller {
		side = 0
	}
	if sess == nil || !sess.srtp[side] {
		return body, nil
	}
	s, err := sdp.Parse(body)
	if err != nil {
		return nil, err
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	for i, m := range s.Media {
		st := sess.streamAt(i)
		if m.Port == 0 || st == nil || isSAVP(m.Proto) || !strings.HasPrefix(strings.ToUpper(m.Proto), "RTP/AVP") {
			continue
		}
		if err := st.secureOffer(m, side, suites); err != nil {
			return nil, err
		}
	}
	return s.Bytes(), nil
}
