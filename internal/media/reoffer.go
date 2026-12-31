package media

import "net/netip"

// A Reoffer belongs to one in-dialog SIP transaction. Until its answer is
// accepted, keep using the existing sockets, learned destinations, codecs
// and hold audio. In particular, replaying the old SDP on failure would
// lose the address learned from a phone behind NAT.
//
// The caller serializes negotiation and Finish, including local failures.
type Reoffer struct {
	live, draft    *session
	base           int
	version        uint64
	answered, done bool
	// Only a stream with an accepted, nonzero answer changes its media;
	// one the accepted answer refuses (port 0) ends.
	accepted map[int]bool
	offerer  int
}

// prepare runs with the live session locked. The draft uses port numbers
// only. It never reads or sends traffic on established sockets.
func (p *Reoffer) prepare(s *session, fromCaller bool) {
	p.live, p.base, p.version = s, len(s.streams), s.version
	p.accepted = make(map[int]bool)
	if !fromCaller {
		p.offerer = 1
	}
	d := &session{relay: s.relay, key: s.key, callID: s.callID, ifA: s.ifA, ifB: s.ifB,
		transcode: s.transcode, callerCodecs: s.callerCodecs, calleeCodecs: s.calleeCodecs,
		takes: s.takes, bridged: s.bridged, hold: s.hold, srtp: s.srtp, webrtc: s.webrtc,
		answered: true}
	d.setHeld(s.held)
	for _, live := range s.streams {
		st := &stream{line: live.line, audio: live.audio, sdes: live.sdes}
		for i := range 2 {
			st.a[i] = &leg{port: live.a[i].port}
			st.b[i] = &leg{port: live.b[i].port}
			if w := live.web[i]; w != nil {
				w.mu.Lock()
				st.web[i] = &webrtcSide{ufrag: w.ufrag, pwd: w.pwd, webDescription: w.webDescription}
				w.mu.Unlock()
			}
			st.sec[i].Store(live.sec[i].Load())
			st.sendFmt[i].Store(live.sendFmt[i].Load())
		}
		st.clock.Store(live.clock.Load())
		st.formats.Store(live.formats.Load())
		st.setAudioPaused(live.pauseEpoch.Load()&1 != 0)
		st.udptl.Store(live.udptl.Load())
		st.faxTLS.Store(live.faxTLS.Load())
		d.streams = append(d.streams, st)
	}
	p.draft = d
}

// Finish is idempotent. A final failure, a missing answer, a lost race to
// another accepted offer or a call ending mid-negotiation discards the draft.
// When it returns, the nodes that stand by for the session are being told of a
// change (Relay.OnAgreed).
func (p *Reoffer) Finish(success bool) {
	if p.done {
		return
	}
	p.done = true
	if p.draft == nil {
		return
	}
	defer func() { p.live, p.draft = nil, nil }()
	if p.settle(success) {
		p.live.relay.agreed(p.live.key)
	}
}

// settle has the live session go on as the draft says, or drops that. It reports
// whether the session has changed.
func (p *Reoffer) settle(success bool) (commit bool) {
	s, d := p.live, p.draft
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.relay
	r.mu.Lock()
	current := r.sessions[s.key] == s
	r.mu.Unlock()
	commit = success && p.answered && current && s.version == p.version && len(s.streams) == p.base
	var declined []*stream // live streams the accepted answer refused (port 0)
	for i, st := range d.streams {
		if !commit || !p.accepted[st.line] {
			st.setTranscoders(nil, nil)
			if i >= p.base {
				st.closeWebRTC()
				r.releaseSockets(st)
			} else if commit {
				declined = append(declined, s.streams[i])
			}
			continue
		}
		if i >= p.base {
			st.sess = s
			s.streams = append(s.streams, st)
			r.indexLegs(st)
			r.start(st)
		} else {
			live := s.streams[i]
			for side := range 2 {
				for sock := range 2 {
					if ap := st.leg(side, sock).sdp.Load(); ap != nil {
						var signal netip.Addr
						if src := st.leg(side, sock).from.Load(); src != nil {
							signal = src.signal
						}
						r.setPeer(live.iface(side), live.leg(side, sock), ap.Addr(), int(ap.Port()), signal)
					}
				}
				if web := st.web[side]; web != nil {
					if live.web[side] == nil {
						live.web[side] = web
					}
					live.applyWebDescription(side, live.web[side], web.webDescription)
				} else if s.srtp[side] && !d.webrtc[side] {
					live.sec[side].Store(st.sec[side].Load())
				}
				live.sendFmt[side].Store(st.sendFmt[side].Load())
			}
			live.neg, live.sdes = st.neg, st.sdes
			live.clock.Store(st.clock.Load())
			live.formats.Store(st.formats.Load())
			// Fax (T.38) or audio again, as the accepted answer says.
			fax := st.udptl.Load()
			live.setAudioPaused(st.pauseEpoch.Load()&1 != 0)
			live.udptl.Store(fax)
			live.faxTLS.Store(st.faxTLS.Load())
			switch {
			case fax:
				st.setTranscoders(nil, nil)
				live.setTranscoders(nil, nil) // the audio's translation ends with it
			case st.neg != nil && st.neg.answered:
				live.setTranscoders(st.xc[0].Swap(nil), st.xc[1].Swap(nil))
			}
			live.holdPending = st.holdPending
			st = live
		}
		to := 1 - p.offerer
		if st.audio && s.hold[p.offerer] {
			if st.holdPending[to] {
				st.holdPending[to] = false
				if hold, _ := r.audio(); hold != nil {
					st.startGen(to, genHold, hold(), 0)
				}
			} else {
				st.stopGen(to, genHold)
			}
		}
		st.kernelSync()
	}
	if commit {
		for _, st := range declined {
			r.dropStream(s, st, true)
		}
		s.setHeld(d.held)
		s.bridged, s.webrtc = d.bridged, d.webrtc
		s.version++
	}
	return commit
}
