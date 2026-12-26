package media

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// Media failover: a session on a floating address (package failover) is
// copied to the nodes standing by for that address whenever it changes:
// its ports, where its parties are, its codecs and translations, and its
// SRTP keys with their rollover counters. A standby keeps the copy as a
// session of its own with the same ports, bound before it holds the
// address; when the address moves to it, packets simply start arriving
// and the copy carries the call on. WebRTC sessions are not copied (their
// DTLS association stays with the node), nor recordings and the audio the
// relay plays (hold, ringback).

// Snapshot is a session's media state, enough to carry it on elsewhere.
type Snapshot struct {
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
	Streams      []StreamSnapshot `json:"streams"`
}

// StreamSnapshot is one stream of a Snapshot.
type StreamSnapshot struct {
	MediaLine int                 `json:"media_line,omitempty"` // one-based, absent when it matches the array position
	Audio     bool                `json:"audio,omitempty"`
	Ports     [2]int              `json:"ports"`   // RTP ports facing the caller and the callee (RTCP: +1)
	Peers     [2][2]string        `json:"peers"`   // [party][RTP, RTCP]: where to send ("" unknown)
	Latched   [2][2]bool          `json:"latched"` // learnt from the party's packets
	Clock     map[uint8]int       `json:"clock,omitempty"`
	Formats   map[uint8]sdp.Codec `json:"formats,omitempty"`
	SendFmt   [2]*sdp.Codec       `json:"send_fmt"`
	Xcode     [2]*XcodeSpec       `json:"xcode"`             // translations of each party's media
	SRTP      [2]*SRTPState       `json:"srtp"`              // SRTP with each party
	UDPTL     bool                `json:"udptl,omitempty"`   // T.38 fax: packets have no header to check
	FaxTLS    bool                `json:"fax_tls,omitempty"` // the fax's UDPTL is carried in DTLS (RFC 7345)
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
}

func (c *srtpContext) positions() map[uint32]Rollov {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[uint32]Rollov{}
	for ssrc, st := range c.ssrcs {
		if st.started {
			out[ssrc] = Rollov{ROC: st.roc, High: st.high, RTCPIdx: st.rtcpIdx}
		}
	}
	return out
}

// resume moves the context's SSRCs at least as far as the positions.
func (c *srtpContext) resume(pos map[uint32]Rollov) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for ssrc, p := range pos {
		st := c.state(ssrc)
		idx := uint64(p.ROC)<<16 | uint64(p.High)
		if st.started && uint64(st.roc)<<16|uint64(st.high) >= idx {
			continue
		}
		st.started, st.roc, st.high, st.window = true, p.ROC, p.High, 1
		if p.RTCPIdx > st.rtcpIdx {
			st.rtcpIdx, st.rtcpSet = p.RTCPIdx, true
		}
	}
}

// floatingAddr is the floating address a session is on (invalid: none).
func (s *session) floatingAddr() netip.Addr {
	if s.floatAddr.IsValid() {
		return s.floatAddr
	}
	for _, f := range []Interface{s.ifA, s.ifB} {
		if failover.IsFloating(f.Bind) {
			return f.Bind.Unmap()
		}
	}
	return netip.Addr{}
}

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
	go fn(key, deleted)
}

// ifaceName finds the configured name of an interface.
func (r *Relay) ifaceName(f Interface) string {
	for name, g := range r.ifaces {
		if name != "" && g.Bind == f.Bind {
			return name
		}
	}
	return ""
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
	if sess.webrtc[0] || sess.webrtc[1] {
		return Snapshot{}, false
	}
	s := Snapshot{Key: sess.key, CallID: sess.callID, Addr: addr, IfA: r.ifaceName(sess.ifA), IfB: r.ifaceName(sess.ifB),
		Transcode: sess.transcode, CallerCodecs: sess.callerCodecs, CalleeCodecs: sess.calleeCodecs, SRTP: sess.srtp, Hold: sess.hold, Ringback: sess.ringback,
		Takes: sess.takes, Bridged: sess.bridged, Answered: sess.answered, Held: sess.held}
	for i, st := range sess.streams {
		ss := StreamSnapshot{Audio: st.audio, Ports: [2]int{st.a[0].port, st.b[0].port}, UDPTL: st.udptl.Load(), FaxTLS: st.faxTLS.Load()}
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
	return s, true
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
			if err := st.useSRTP(side, ours, theirs); err != nil {
				return err
			}
			sec := st.sec[side].Load()
			sec.send.resume(s.Send)
			sec.recv.resume(s.Recv)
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
	r.mu.Lock()
	old := r.sessions[snap.Key]
	r.mu.Unlock()
	if old != nil {
		if !old.standby.Load() {
			return ErrLive
		}
		if old.sameLayout(snap) {
			old.mu.Lock()
			defer old.mu.Unlock()
			old.held, old.answered = snap.Held, snap.Answered
			for i, st := range old.streams {
				if err := st.apply(snap.Streams[i]); err != nil {
					return err
				}
				st.kernelSync()
			}
			return nil
		}
		r.DropStandby(snap.Key)
	}
	sess := &session{relay: r, key: snap.Key, callID: snap.CallID, created: time.Now(), ifA: r.iface(snap.IfA), ifB: r.iface(snap.IfB),
		transcode: snap.Transcode, callerCodecs: snap.CallerCodecs, calleeCodecs: snap.CalleeCodecs, srtp: snap.SRTP, hold: snap.Hold, ringback: snap.Ringback,
		takes: snap.Takes, bridged: snap.Bridged, answered: snap.Answered, held: snap.Held, restored: time.Now(), floatAddr: snap.Addr.Unmap()}
	sess.standby.Store(true)
	closeAll := func() {
		for _, st := range sess.streams {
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
	r.mu.Lock()
	if cur := r.sessions[snap.Key]; cur != nil {
		r.mu.Unlock()
		closeAll()
		return ErrLive // made here meanwhile
	}
	r.sessions[snap.Key] = sess
	r.mu.Unlock()
	for _, st := range sess.streams {
		r.indexLegs(st)
		r.start(st)
		st.kernelSync()
	}
	return nil
}

// DropStandby removes a standby copy (the session ended where it runs).
func (r *Relay) DropStandby(key string) {
	r.mu.Lock()
	sess := r.sessions[key]
	r.mu.Unlock()
	if sess != nil && sess.standby.Load() {
		_, _ = r.Delete(context.Background(), key)
	}
}

// Activate makes the standby copies on a floating address live: this node
// now holds the address. It returns their keys.
func (r *Relay) Activate(addr netip.Addr) []string {
	var out []string
	r.mu.Lock()
	for key, sess := range r.sessions {
		if sess.standby.Load() && sess.floatingAddr() == addr.Unmap() {
			sess.standby.Store(false)
			out = append(out, key)
		}
	}
	r.mu.Unlock()
	slices.Sort(out)
	for _, key := range out {
		r.changed(key, false)
	}
	return out
}

// Standby turns the live sessions on a floating address into standby
// copies: another node holds the address now.
func (r *Relay) Standby(addr netip.Addr) []string {
	var out []string
	r.mu.Lock()
	for key, sess := range r.sessions {
		if !sess.standby.Load() && sess.floatingAddr() == addr.Unmap() {
			sess.standby.Store(true)
			sess.restored = time.Now()
			out = append(out, key)
		}
	}
	r.mu.Unlock()
	slices.Sort(out)
	return out
}
