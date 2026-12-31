package media

import (
	"errors"
	"hash/maphash"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// Media failover: a session on a floating address (package failover) is
// copied to the nodes standing by for that address whenever it changes:
// its ports, where its parties are, its codecs and translations, and its
// SRTP keys with their rollover counters. A standby keeps the copy as a
// session of its own with the same ports, bound before it holds the
// address; when the address moves to it, packets simply start arriving
// and the copy carries the call on. WebRTC sessions are not copied (their
// DTLS association stays with the node), nor the audio the relay plays (hold,
// ringback). A recording stays where it was made (Standby).

// Snapshot is a session's media state, enough to carry it on elsewhere.
type Snapshot struct {
	Incarnation  string           `json:"incarnation,omitempty"`
	Key          string           `json:"key"`
	CallID       string           `json:"call_id,omitempty"`
	Addr         netip.Addr       `json:"addr"` // the floating address it is on
	IfA          string           `json:"if_a,omitempty"`
	IfB          string           `json:"if_b,omitempty"`
	Transcode    bool             `json:"transcode,omitempty"`
	CallerCodecs []string         `json:"caller_codecs,omitempty"`
	CalleeCodecs []string         `json:"callee_codecs,omitempty"`
	Takes        [2][]string      `json:"takes,omitempty"`
	Bridged      bool             `json:"bridged,omitempty"`
	SRTP         [2]bool          `json:"srtp"`
	Hold         [2]bool          `json:"hold"`
	Ringback     bool             `json:"ringback,omitempty"`
	Answered     bool             `json:"answered,omitempty"`
	Held         bool             `json:"held,omitempty"`
	Recording    *RecordingMark   `json:"recording,omitempty"` // nil from an earlier version, which does not say
	Streams      []StreamSnapshot `json:"streams"`
	Mobile       *MobileBindings  `json:"mobile,omitempty"`
}

// MobileBindings identifies the other address of a dual-stack edge and
// the socket binds in caller and callee order. Either or both sides may
// use either family, even when both legs belong to the same phone call.
type MobileBindings struct {
	IPv6   netip.Addr `json:"ipv6"`
	Caller netip.Addr `json:"caller"`
	Callee netip.Addr `json:"callee"`
}

type mobilePair struct{ v4, v6 netip.Addr }

// SetMobilePair groups the P-CSCF's media on the address that owns its
// phones (IPv4), regardless of which side offered. Call before publishing
// the relay and activate it only after acquiring the entire pair.
func (r *Relay) SetMobilePair(v4, v6 netip.Addr) {
	r.mobile = &mobilePair{v4.Unmap(), v6.Unmap()}
}

func (r *Relay) pairedMobile(key string) bool {
	return r != nil && r.mobile != nil && strings.HasPrefix(key, "pcscf|")
}

func (p *mobilePair) bindings(a, b Interface) (MobileBindings, bool) {
	m := MobileBindings{IPv6: p.v6, Caller: a.Bind.Unmap(), Callee: b.Bind.Unmap()}
	return m, p.v4.Is4() && p.v6.Is6() &&
		(m.Caller == p.v4 || m.Caller == p.v6) && (m.Callee == p.v4 || m.Callee == p.v6) &&
		failover.IsFloating(p.v4) && failover.IsFloating(p.v6)
}

// Check before updating or replacing any copy. Falling back to the default
// interface here could send a phone's media out on the wrong address.
func (r *Relay) acceptsMobile(snap Snapshot) bool {
	if !r.pairedMobile(snap.Key) {
		return snap.Mobile == nil
	}
	if snap.Mobile == nil || snap.Addr != r.mobile.v4 || snap.Incarnation == "" {
		return false
	}
	a, aok := r.ifaces[snap.IfA]
	b, bok := r.ifaces[snap.IfB]
	m, ok := r.mobile.bindings(a, b)
	return aok && bok && ok && m == *snap.Mobile
}

// A paired session cannot switch interfaces during its lifetime, even if the
// new ports happen to be identical to those of a different interface pool.
func (s *session) sameMobile(snap Snapshot) bool {
	return snap.Mobile == nil || s.callID == snap.CallID && s.ifA.Name == snap.IfA && s.ifB.Name == snap.IfB
}

// StreamSnapshot is one stream of a Snapshot.
type StreamSnapshot struct {
	MediaLine   int                 `json:"media_line,omitempty"` // one-based, absent when it matches the array position
	Audio       bool                `json:"audio,omitempty"`
	AudioPaused bool                `json:"audio_paused,omitempty"` // local measurement boundary only
	Ports       [2]int              `json:"ports"`                  // RTP ports facing the caller and the callee (RTCP: +1)
	Peers       [2][2]string        `json:"peers"`                  // [party][RTP, RTCP]: where to send ("" unknown)
	Latched     [2][2]bool          `json:"latched"`                // learnt from the party's packets
	Clock       map[uint8]int       `json:"clock,omitempty"`
	Formats     map[uint8]sdp.Codec `json:"formats,omitempty"`
	SendFmt     [2]*sdp.Codec       `json:"send_fmt"`
	Xcode       [2]*XcodeSpec       `json:"xcode"`             // translations of each party's media
	SRTP        [2]*SRTPState       `json:"srtp"`              // SRTP with each party
	UDPTL       bool                `json:"udptl,omitempty"`   // T.38 fax: packets have no header to check
	FaxTLS      bool                `json:"fax_tls,omitempty"` // the fax's UDPTL is carried in DTLS (RFC 7345)
}

// SRTPState is the SDES SRTP the relay terminates with a party.
type SRTPState struct {
	Ours      string            `json:"ours"`   // a=crypto values
	Theirs    string            `json:"theirs"` //
	Profile   string            `json:"profile,omitempty"`
	Offered   []string          `json:"offered,omitempty"`
	PeerOffer string            `json:"peer_offer,omitempty"`
	Send      map[uint32]Rollov `json:"send,omitempty"` // by SSRC
	Recv      map[uint32]Rollov `json:"recv,omitempty"`
}

// Rollov is an SSRC's position in an SRTP stream.
type Rollov struct {
	ROC     uint32 `json:"roc"`
	High    uint16 `json:"high"`
	RTCPIdx uint32 `json:"rtcp_idx,omitempty"`
	// RTCPOnly: the SSRC has sent RTCP and no RTP yet (a party that only
	// listens), so ROC and High say nothing.
	RTCPOnly bool `json:"rtcp_only,omitempty"`
}

// rtcpLead is how far ahead of its copy a successor numbers the SRTCP it
// sends. The owner may have sent more since the copy was taken (a protected
// session is copied every ten seconds, app.floatLoop). Each packet carries
// its number, so skipping some does no harm. Using one again does: the
// party takes the packet for a replay, and two packets encrypted under the
// same key and number give away what they say.
const rtcpLead = 1 << 12

func (c *srtpContext) positions() map[uint32]Rollov {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[uint32]Rollov{}
	for ssrc, st := range c.ssrcs {
		if st.started || st.rtcpIdx != 0 {
			out[ssrc] = Rollov{ROC: st.roc, High: st.high, RTCPIdx: st.rtcpIdx, RTCPOnly: !st.started}
		}
	}
	return out
}

// resume moves the context's SSRCs at least as far as the positions, and
// their SRTCP numbers lead further. With a lead, an SSRC that the positions
// lack starts there too: the node they come from may have sent its first
// reports since.
func (c *srtpContext) resume(pos map[uint32]Rollov, lead uint32) {
	const last = 0x7FFFFFFF
	c.mu.Lock()
	defer c.mu.Unlock()
	most := uint32(0)
	for ssrc, p := range pos {
		st := c.state(ssrc)
		if idx := uint64(p.ROC)<<16 | uint64(p.High); !p.RTCPOnly && !(st.started && uint64(st.roc)<<16|uint64(st.high) >= idx) {
			st.started, st.roc, st.high, st.window = true, p.ROC, p.High, 1
		}
		// SRTCP goes on while no RTP is sent, on hold for example.
		if idx := min(p.RTCPIdx+lead, last); idx > st.rtcpIdx {
			st.rtcpIdx, st.rtcpWin, st.rtcpSet = idx, 1, true
		}
		most = max(most, p.RTCPIdx)
	}
	if lead > 0 {
		c.rtcpFloor = max(c.rtcpFloor, min(most+lead, last))
	}
}

// Learn brings a session that is live here up to another node's copy of it,
// and reports whether it is the same session. Two nodes that lost each other
// may both have carried it: the party has seen the other's packets, and
// refuses those that count from before them. The copy may also say only now that
// the call was being recorded (Recorded).
func (r *Relay) Learn(snap Snapshot) bool {
	if !r.acceptsMobile(snap) {
		return false
	}
	r.mu.Lock()
	sess := r.sessions[snap.Key]
	r.mu.Unlock()
	if sess == nil || sess.standby.Load() {
		return false
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.retired || sess.incarnation == "" || sess.incarnation != snap.Incarnation || !sess.sameMobile(snap) || !sess.sameLayout(snap) {
		return false
	}
	for i, st := range sess.streams {
		for side, s := range snap.Streams[i].SRTP {
			if sec := st.sec[side].Load(); s != nil && sec != nil && sec.ours.String() == s.Ours && sec.theirs.String() == s.Theirs {
				sec.send.resume(s.Send, rtcpLead)
				sec.recv.resume(s.Recv, 0)
			}
		}
	}
	r.recs.learnMore(sess, snap.Recording)
	return true
}

// positionBurst and positionEvery bound how often a session is copied
// because RTP streams began in it: that many times at once, then once every
// positionEvery. A call begins a few in its first moments, and one now and
// then after that; a party that changes its SSRC all the time must not
// have the cluster follow each one.
const (
	positionBurst = 8
	positionEvery = time.Second
)

// pace counts the copies made because RTP streams began.
type pace struct {
	mu sync.Mutex
	at time.Time
	n  int
}

func (p *pace) allow(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if d := now.Sub(p.at); d >= positionEvery {
		p.n = max(0, p.n-int(min(d/positionEvery, positionBurst)))
		p.at = now
	}
	if p.n >= positionBurst {
		return false
	}
	p.n++
	return true
}

// began reports whether an RTP stream has begun, in either direction, whose
// position the standby nodes do not have yet. They need it before its
// sequence numbers wrap, which they may do within seconds as they start
// anywhere (RFC 3550 §5.1): a successor without it protects the stream with
// rollover counter 0 where the party is at 1, and the party rejects it all.
// Over the pace, the stream's next packet asks again.
func (p *pumper) began() bool {
	if p.r.OnChange == nil {
		return false
	}
	begun := false
	for side := range p.st.sec {
		if sec := p.st.sec[side].Load(); sec != nil && (sec.send.begun.Load() || sec.recv.begun.Load()) {
			begun = true
		}
	}
	if !begun || !p.st.sess.pace.allow(time.Now()) {
		return false
	}
	// Cleared before the copy is taken: a stream that begins meanwhile is
	// in the copy, or asks for another.
	for side := range p.st.sec {
		if sec := p.st.sec[side].Load(); sec != nil {
			sec.send.begun.Store(false)
			sec.recv.begun.Store(false)
		}
	}
	return true
}

// floatingAddr is the floating address a session is on (invalid: none).
func (s *session) floatingAddr() netip.Addr {
	if s.floatAddr.IsValid() {
		return s.floatAddr
	}
	if s.relay.pairedMobile(s.key) {
		if _, ok := s.relay.mobile.bindings(s.ifA, s.ifB); ok {
			return s.relay.mobile.v4
		}
		return netip.Addr{}
	}
	for _, f := range []Interface{s.ifA, s.ifB} {
		if failover.IsFloating(f.Bind) {
			return f.Bind.Unmap()
		}
	}
	return netip.Addr{}
}

var errInactiveSession = errors.New("media: session is no longer active")
var changeSeed = maphash.MakeSeed()

// changed tells OnChange about a live session on a floating address.
func (r *Relay) changed(key string, deleted bool) {
	fn := r.OnChange
	if fn == nil {
		return
	}
	if !deleted {
		r.mu.Lock()
		sess := r.sessions[key]
		r.mu.Unlock()
		if sess == nil || sess.standby.Load() || !sess.floatingAddr().IsValid() {
			return
		}
	}
	// Recheck after taking the stripe: a delayed delete must not
	// tombstone the snapshot already published for a reused key.
	safe.Go(nil, "relay change", func() { r.notifyChange(key, deleted, fn) })
}

// agreed tells of a change that the parties of a live session have agreed on.
func (r *Relay) agreed(key string) {
	if fn := r.OnAgreed; fn == nil || !fn(key) {
		r.changed(key, false)
	}
}

func (r *Relay) changeStripe(key string) uint64 {
	return maphash.String(changeSeed, key) % uint64(len(r.notify))
}

func (r *Relay) notifyChange(key string, deleted bool, fn func(string, bool)) {
	gate := &r.notify[r.changeStripe(key)]
	gate.Lock()
	defer gate.Unlock()
	r.mu.Lock()
	current := r.sessions[key]
	r.mu.Unlock()
	if deleted {
		if current != nil {
			return
		}
	} else if current == nil || current.standby.Load() || !current.floatingAddr().IsValid() {
		return
	}
	fn(key, deleted)
}

// Snapshot copies a live session on a floating address (false for other
// sessions, standby copies and WebRTC sessions).
func (r *Relay) Snapshot(key string) (Snapshot, bool) {
	r.mu.Lock()
	sess := r.sessions[key]
	r.mu.Unlock()
	if sess == nil || sess.standby.Load() {
		return Snapshot{}, false
	}
	addr := sess.floatingAddr()
	if !addr.IsValid() {
		return Snapshot{}, false
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	r.mu.Lock()
	current := r.sessions[key] == sess && !sess.standby.Load()
	r.mu.Unlock()
	if !current || sess.retired || sess.webrtc[0] || sess.webrtc[1] {
		return Snapshot{}, false
	}
	// Keep the original interface names. A single floating IP may serve
	// several port pools, each with its own advertisement and DSCP.
	s := Snapshot{Key: sess.key, CallID: sess.callID, Incarnation: sess.incarnation, Addr: addr, IfA: sess.ifA.Name, IfB: sess.ifB.Name,
		Transcode: sess.transcode, CallerCodecs: sess.callerCodecs, CalleeCodecs: sess.calleeCodecs, SRTP: sess.srtp, Hold: sess.hold, Ringback: sess.ringback,
		Takes: sess.takes, Bridged: sess.bridged, Answered: sess.answered, Held: sess.held, Recording: r.recs.mark(sess)}
	for i, st := range sess.streams {
		ss := StreamSnapshot{Audio: st.audio, AudioPaused: st.pauseEpoch.Load()&1 != 0, Ports: [2]int{st.a[0].port, st.b[0].port}, UDPTL: st.udptl.Load(), FaxTLS: st.faxTLS.Load()}
		if st.line != i {
			ss.MediaLine = st.line + 1
		}
		for side := 0; side < 2; side++ {
			for sock := 0; sock < 2; sock++ {
				l := st.leg(side, sock)
				if p := l.peer.Load(); p != nil {
					ss.Peers[side][sock] = p.String()
					ss.Latched[side][sock] = l.latch.Load()
				}
			}
			ss.SendFmt[side] = st.sendFmt[side].Load()
			if x := st.xc[side].Load(); x != nil {
				spec := x.spec
				ss.Xcode[side] = &spec
			}
			if sec := st.sec[side].Load(); sec != nil {
				sd := st.sdes[side]
				state := &SRTPState{Ours: sec.ours.String(), Theirs: sec.theirs.String(), Profile: sd.profile,
					Send: sec.send.positions(), Recv: sec.recv.positions()}
				for _, c := range sd.offered {
					state.Offered = append(state.Offered, c.String())
				}
				if sd.peerOffer != nil {
					state.PeerOffer = sd.peerOffer.String()
				}
				ss.SRTP[side] = state
			}
		}
		if c := st.clock.Load(); c != nil {
			ss.Clock = *c
		}
		if f := st.formats.Load(); f != nil {
			ss.Formats = *f
		}
		s.Streams = append(s.Streams, ss)
	}
	if r.pairedMobile(key) {
		m, ok := r.mobile.bindings(sess.ifA, sess.ifB)
		if !ok {
			return Snapshot{}, false
		}
		s.Mobile = &m
	}
	return s, true
}

// Carries reports whether a session is live here, not another node's or a copy.
func (r *Relay) Carries(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	sess := r.sessions[key]
	return sess != nil && !sess.standby.Load()
}

// FloatingSessions lists the live sessions on a floating address.
func (r *Relay) FloatingSessions(addr netip.Addr) []string {
	var out []string
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, sess := range r.sessions {
		if !sess.standby.Load() && sess.floatingAddr() == addr.Unmap() {
			out = append(out, key)
		}
	}
	slices.Sort(out)
	return out
}

// allocPairAt opens a given port pair for a standby copy, taking the port
// from the free list when it is there.
func (r *Relay) allocPairAt(f Interface, port int) ([2]*leg, error) {
	pool := f.pool()
	r.mu.Lock()
	i := slices.Index(r.free[pool], port)
	if i >= 0 {
		r.free[pool] = slices.Delete(r.free[pool], i, i+1)
	}
	r.mu.Unlock()
	pair, err := r.bindPair(f, port, pool)
	if err != nil {
		if i >= 0 {
			r.release(pool, port)
		}
		return pair, err
	}
	if i < 0 {
		pair[0].borrowed, pair[1].borrowed = true, true
	}
	return pair, nil
}

func (ss *StreamSnapshot) lineIndex(position int) int {
	if ss.MediaLine > 0 {
		return ss.MediaLine - 1
	}
	return position
}

// sameLayout reports whether a copy has the snapshot's streams and ports.
func (s *session) sameLayout(snap Snapshot) bool {
	if len(s.streams) != len(snap.Streams) {
		return false
	}
	for i, st := range s.streams {
		if st.line != snap.Streams[i].lineIndex(i) || st.a[0].port != snap.Streams[i].Ports[0] || st.b[0].port != snap.Streams[i].Ports[1] {
			return false
		}
	}
	return true
}

// apply brings a stream to a snapshot's state.
func (st *stream) apply(ss StreamSnapshot) error {
	// A copy follows the line to fax and back.
	st.setAudioPaused(ss.AudioPaused || ss.UDPTL)
	st.udptl.Store(ss.UDPTL)
	st.faxTLS.Store(ss.UDPTL && ss.FaxTLS)
	for side := 0; side < 2; side++ {
		for sock := 0; sock < 2; sock++ {
			l := st.leg(side, sock)
			if ss.Peers[side][sock] == "" {
				continue
			}
			ap, err := netip.ParseAddrPort(ss.Peers[side][sock])
			if err != nil {
				return err
			}
			if _, ok := st.sess.relay.destination(st.iface(side), ap); ok && ss.Latched[side][sock] {
				// Learnt from its packets on the node the copy came
				// from, and still where this relay sends media.
				l.peer.Store(&ap)
				l.latch.Store(true)
			} else {
				// The party's address from its SDP: learnt as on the
				// node the copy came from.
				st.sess.relay.expect(st.iface(side), l, ap, netip.Addr{})
			}
		}
		if ss.SendFmt[side] != nil {
			f := *ss.SendFmt[side]
			st.sendFmt[side].Store(&f)
		}
		if spec := ss.Xcode[side]; spec != nil {
			if cur := st.xc[side].Load(); cur == nil || !sameSpec(cur.spec, *spec) {
				x, err := spec.make()
				if err != nil {
					return err
				}
				if old := st.xc[side].Swap(x); old != nil {
					old.close()
				}
			}
		} else if old := st.xc[side].Swap(nil); old != nil {
			old.close()
		}
		if s := ss.SRTP[side]; s != nil {
			ours, ok1 := parseCrypto(s.Ours)
			theirs, ok2 := parseCrypto(s.Theirs)
			if !ok1 || !ok2 {
				return ErrNoCrypto
			}
			// With another pair of keys, the positions that come with it are
			// all there is to go by: whether the party has changed its key or
			// another device has answered, only the owner knows.
			if err := st.useSRTP(side, ours, theirs, false); err != nil {
				return err
			}
			sec := st.sec[side].Load()
			sec.send.resume(s.Send, rtcpLead)
			sec.recv.resume(s.Recv, 0)
			sd := &st.sdes[side]
			sd.profile, sd.offered, sd.peerOffer = s.Profile, nil, nil
			for _, v := range s.Offered {
				if c, ok := parseCrypto(v); ok {
					sd.offered = append(sd.offered, c)
				}
			}
			if c, ok := parseCrypto(s.PeerOffer); ok {
				sd.peerOffer = &c
			}
		} else {
			st.sec[side].Store(nil)
		}
	}
	if ss.Clock != nil {
		c := ss.Clock
		st.clock.Store(&c)
	}
	if ss.Formats != nil {
		f := ss.Formats
		st.formats.Store(&f)
	}
	return nil
}

func sameSpec(a, b XcodeSpec) bool {
	eq := func(x, y *sdp.Codec) bool { return x == nil && y == nil || x != nil && y != nil && *x == *y }
	return a.From == b.From && a.To == b.To && eq(a.FromTE, b.FromTE) && eq(a.ToTE, b.ToTE) && a.Ptime == b.Ptime && a.Video == b.Video && a.Kbps == b.Kbps
}

// ErrLive is returned for a snapshot of a session this node runs itself.
var ErrLive = errors.New("media: the session is live on this node")

// Restore keeps a standby copy of another node's session (made again when
// its streams changed, else brought up to date).
func (r *Relay) Restore(snap Snapshot) error {
	if !r.acceptsMobile(snap) {
		return errors.New("media: snapshot does not match the paired mobile addresses and interfaces")
	}
	if snap.Incarnation != "" && !validIncarnation(snap.Incarnation) {
		return errors.New("media: invalid snapshot incarnation")
	}
	if len(snap.Streams) > maxSessionStreams {
		return ErrTooManyStreams
	}
	// Reject invalid socket pairs before touching an existing standby;
	// converting an out-of-range int to uint16 would wrap the port.
	for _, st := range snap.Streams {
		for _, port := range st.Ports {
			if port < 1 || port >= 65535 {
				return errors.New("media: invalid snapshot port pair")
			}
		}
	}
	r.handover.RLock()
	defer r.handover.RUnlock()
	gate := &r.copies[maphash.String(changeSeed, snap.Key)%uint64(len(r.copies))]
	gate.Lock()
	defer gate.Unlock()
	r.mu.Lock()
	old := r.sessions[snap.Key]
	r.mu.Unlock()
	if old != nil {
		if !old.standby.Load() {
			return ErrLive
		}
		sameOwner := old.callID == snap.CallID && old.floatingAddr() == snap.Addr.Unmap() && old.sameMobile(snap)
		if old.incarnation != "" && old.incarnation == snap.Incarnation && !sameOwner {
			return errors.New("media: inconsistent owner for snapshot incarnation")
		}
		if old.incarnation == snap.Incarnation && sameOwner {
			old.mu.Lock()
			if old.retired {
				old.mu.Unlock()
				return errInactiveSession
			}
			if old.sameLayout(snap) {
				defer old.mu.Unlock()
				old.setHeld(snap.Held)
				old.answered = snap.Answered
				r.recs.learn(old, snap.Recording)
				for i, st := range old.streams {
					if err := st.apply(snap.Streams[i]); err != nil {
						return err
					}
					st.kernelSync()
				}
				return nil
			}
			old.mu.Unlock()
		}
		// Even identical ports can belong to another call lifetime. Never
		// inherit its counters, latched peers, or rollover state.
		if _, ok := r.dropStandby(snap.Key, old); !ok {
			return ErrLive
		}
	}
	sess := &session{relay: r, key: snap.Key, callID: snap.CallID, incarnation: snap.Incarnation, created: time.Now(), ifA: r.iface(snap.IfA), ifB: r.iface(snap.IfB),
		transcode: snap.Transcode, callerCodecs: snap.CallerCodecs, calleeCodecs: snap.CalleeCodecs, srtp: snap.SRTP, hold: snap.Hold, ringback: snap.Ringback,
		takes: snap.Takes, bridged: snap.Bridged, answered: snap.Answered, restored: time.Now(), floatAddr: snap.Addr.Unmap(), unmarked: true}
	sess.setHeld(snap.Held)
	sess.standby.Store(true)
	closeAll := func() {
		for _, st := range sess.streams {
			st.kernelClear()
			st.setTranscoders(nil, nil)
			for _, l := range []*leg{st.a[0], st.a[1], st.b[0], st.b[1]} {
				if l != nil {
					l.closed.Store(true)
					l.conn.Close()
				}
			}
			for _, l := range []*leg{st.a[0], st.b[0]} {
				if l != nil && !l.borrowed {
					r.release(l.pool, l.port)
				}
			}
		}
	}
	for i, ss := range snap.Streams {
		st := &stream{line: ss.lineIndex(i), start: time.Now(), audio: ss.Audio, sess: sess}
		var err error
		if st.a, err = r.allocPairAt(sess.ifA, ss.Ports[0]); err != nil {
			closeAll()
			return err
		}
		if st.b, err = r.allocPairAt(sess.ifB, ss.Ports[1]); err != nil {
			st.a[0].conn.Close()
			st.a[1].conn.Close()
			if !st.a[0].borrowed {
				r.release(st.a[0].pool, st.a[0].port)
			}
			closeAll()
			return err
		}
		sess.streams = append(sess.streams, st)
		if err := st.apply(ss); err != nil {
			closeAll()
			return err
		}
	}
	// Legacy Delete can detach the copy as soon as it is published.
	// Let retirement wait until every socket is indexed and started.
	sess.mu.Lock()
	defer sess.mu.Unlock()
	r.mu.Lock()
	if cur := r.sessions[snap.Key]; cur != nil {
		r.mu.Unlock()
		closeAll()
		return ErrLive // made here meanwhile
	}
	r.recs.learn(sess, snap.Recording) // only now: what it knows is forgotten when it ends
	r.sessions[snap.Key] = sess
	r.standbys++
	r.mu.Unlock()
	for _, st := range sess.streams {
		r.indexLegs(st)
		r.start(st)
		st.kernelSync()
	}
	return nil
}

// DropStandby removes a standby copy (the session ended where it runs), and
// reports whether there was one.
func (r *Relay) DropStandby(key string) bool {
	_, ok := r.EndStandby(key)
	return ok
}

// EndStandby is DropStandby, and returns what the session carried while it was
// live here.
func (r *Relay) EndStandby(key string) (Stats, bool) {
	r.handover.RLock()
	defer r.handover.RUnlock()
	gate := &r.copies[maphash.String(changeSeed, key)%uint64(len(r.copies))]
	gate.Lock()
	defer gate.Unlock()
	return r.dropStandby(key, nil)
}

// Verify the exact standby and detach it in the same critical section.
func (r *Relay) dropStandby(key string, expected *session) (Stats, bool) {
	r.mu.Lock()
	sess := r.sessions[key]
	if sess == nil || !sess.standby.Load() || expected != nil && sess != expected {
		r.mu.Unlock()
		return Stats{}, false
	}
	delete(r.sessions, key)
	r.standbys--
	r.mu.Unlock()
	return r.retire(sess), true
}

// Activate makes the standby copies on a floating address live: this node
// now holds the address. It returns their keys.
func (r *Relay) Activate(addr netip.Addr) []string {
	r.handover.Lock()
	defer r.handover.Unlock()
	var out []string
	r.mu.Lock()
	now := time.Now().UnixNano()
	for key, sess := range r.sessions {
		if sess.standby.Load() && sess.floatingAddr() == addr.Unmap() {
			sess.activated.Store(now)
			sess.gapEpoch.Add(2)
			sess.standby.Store(false)
			r.standbys--
			out = append(out, key)
		}
	}
	r.mu.Unlock()
	slices.Sort(out)
	r.notifyActivated(out)
	return out
}

// The cluster serializes media publications. Avoid competing with the first
// arriving RTP packets by waking thousands of publishers at once. Group keys
// by their existing notification lock so that one busy stripe can occupy only
// one worker. Ordinary changes, including SRTP position updates, stay separate.
const activationWorkers = 4

func (r *Relay) notifyActivated(keys []string) {
	fn := r.OnChange
	if fn == nil || len(keys) == 0 {
		return
	}
	if len(keys) == 1 {
		r.changed(keys[0], false)
		return
	}
	// Activate hands its result to the caller. Only the groups below are
	// safe to retain after it returns.
	var groups [len(r.notify)][]string
	for _, key := range keys {
		i := r.changeStripe(key)
		groups[i] = append(groups[i], key)
	}
	work := make(chan []string, len(groups))
	for _, group := range groups {
		if len(group) != 0 {
			work <- group
		}
	}
	close(work)
	for range min(activationWorkers, len(work)) {
		safe.Go(nil, "relay activation", func() {
			for group := range work {
				for _, key := range group {
					// Recheck ownership under the stripe as for a single change.
					// A failed callback ends only its own notification.
					safe.Run(nil, "relay change", func() { r.notifyChange(key, false, fn) })
				}
			}
		})
	}
}

// Standby turns the live sessions on a floating address into standby
// copies: another node holds the address now. Their recordings end here: the
// other node starts files of its own, and these can be played at once.
func (r *Relay) Standby(addr netip.Addr) []string {
	r.handover.Lock()
	defer r.handover.Unlock()
	var out []string
	var recs []*recorder
	r.mu.Lock()
	for key, sess := range r.sessions {
		if !sess.standby.Load() && sess.floatingAddr() == addr.Unmap() {
			sess.standby.Store(true)
			r.standbys++
			sess.restored = time.Now()
			out = append(out, key)
			if rec := r.recs.take(sess, true); rec != nil {
				recs = append(recs, rec)
			}
		}
	}
	r.mu.Unlock()
	r.recs.complete(recs...)
	slices.Sort(out)
	return out
}
