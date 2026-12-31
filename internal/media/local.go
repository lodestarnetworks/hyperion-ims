package media

import "net/netip"

// localAudio replaces only the intermediate UDP hop of an on-net call
// anchored twice on this relay. Both ends must already have learnt the
// exact opposite socket from real traffic. Neither SDP nor a shared Call-ID
// alone is authority to deliver media. A miss uses the normal socket path.
//
// Return the second stream and the side that still needs its normal send.
// Never hold either session lock across a write or wait for an SDP update.
func (p *pumper) localAudio(pkt []byte, src netip.AddrPort) (*stream, int) {
	st := p.st
	if kernelCur.Load() != nil || !st.audio || st.sess == nil || st.sess.callID == "" {
		return nil, 0
	}
	mid := st.leg(p.other, 0)
	to, ok := mid.latched()
	if !ok || to.Addr() != st.iface(p.other).Bind || to.Addr().IsUnspecified() {
		return nil, 0
	}
	entry, ok := p.r.legAt(to)
	if !ok || entry.sock != 0 || entry.st == st || !entry.st.audio || entry.st.line != st.line {
		return nil, 0
	}
	next := entry.st
	first, second := st.sess, next.sess
	if second == nil || first == second || first.callID != second.callID || next.iface(entry.side).Bind != to.Addr() {
		return nil, 0
	}
	if !first.mu.TryRLock() {
		return nil, 0
	}
	defer first.mu.RUnlock()
	if !second.mu.TryRLock() {
		return nil, 0
	}
	defer second.mu.RUnlock()
	if !st.localReady() || !next.localReady() {
		return nil, 0
	}
	receive, exit := next.leg(entry.side, 0), next.leg(1-entry.side, 0)
	from, ok := receive.latched()
	if !ok || from != netip.AddrPortFrom(to.Addr(), uint16(mid.port)) || receive.port != int(to.Port()) {
		return nil, 0
	}
	if peer, ok := mid.latched(); !ok || peer != to {
		return nil, 0
	}
	if peer, ok := p.in.latched(); !ok || peer != src {
		return nil, 0
	}
	end, ok := exit.latched()
	if !ok {
		return nil, 0
	}
	// Only collapse one local hop. Do not shortcut a chain or a loop.
	if _, inner := p.r.legAt(src); inner {
		return nil, 0
	}
	if _, inner := p.r.legAt(end); inner {
		return nil, 0
	}
	// A socket pump may still be processing the last datagram sent over
	// UDP. Both paths update the same sequence and jitter history.
	next.statsFrom(entry.side).accepted(pkt, len(pkt), next, receive.traffic)
	mid.traffic.localPackets.Add(1)
	mid.traffic.packetsOut.Add(1)
	mid.traffic.bytesOut.Add(uint64(len(pkt)))
	return next, 1 - entry.side
}

// Called under the session's read lock. Keep generated, recorded, protected,
// translated, held, retiring and standby media on their original paths.
func (st *stream) localReady() bool {
	s := st.sess
	return !s.retired && !s.standby.Load() && !s.held && s.srtp == [2]bool{} && s.webrtc == [2]bool{} && !st.a[0].closed.Load() && !st.b[0].closed.Load() && st.passive()
}
