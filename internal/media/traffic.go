package media

import "sync/atomic"

// PoolTraffic holds cumulative counters since the built-in relay started.
// Pool uses the same opaque allocator label as Capacity. Sum across pools for
// node totals; an RTP packet passing through two anchors visits both.
type PoolTraffic struct {
	Pool string

	// User-space RTP: accepted on the RTP socket, and successfully written
	// (including injected audio and local hops). Bytes count RTP payloads including headers.
	RTPPacketsIn, RTPBytesIn, RTPPacketsOut, RTPBytesOut uint64
	LocalPackets                                         uint64 // subset delivered directly to another anchoring

	// User-space datagrams including RTCP. SourceDrops covers datagrams
	// from elsewhere than the party. NoPeer covers an unknown or refused
	// peer, or pending WebRTC keys. Read/WriteErrors exclude ordinary
	// socket shutdown.
	SourceDrops, SRTPDrops, NoPeerDrops, WriteErrors, ReadErrors uint64

	// Changes in estimated loss, including downward corrections when late
	// packets arrive. The count of missing packets is gaps minus corrections.
	// Divide deltas of JitterMicros by JitterSamples for packet-weighted mean
	// interarrival jitter in microseconds. Offloaded traffic lacks RTP timing.
	SequenceGaps, LossCorrections, JitterMicros, JitterSamples uint64

	// Kernel forwarding, counted once at the ingress rule when harvested.
	// Includes RTCP and uses skb bytes (including headers), not UDP payload.
	KernelPackets, KernelBytes uint64

	// NonMediaDrops are datagrams from a party that are not media (RTP,
	// RTCP, ZRTP, STUN or DTLS, or UDPTL on a fax stream): neither relayed
	// nor learnt from. DestinationRefused counts media addresses given in
	// SDP that the relay does not send to (policy.go), by the pool of the
	// leg facing that party.
	NonMediaDrops, DestinationRefused uint64
}

// Spread traffic over independent counters chosen once at bind time. A
// packet never looks up its pool, takes a relay lock, or allocates a label.
// Spare space keeps adjacent writers from sharing a 64-byte cache line.
type trafficShard struct {
	packetsIn, bytesIn, packetsOut, bytesOut                     atomic.Uint64
	sourceDrops, srtpDrops, noPeerDrops, writeErrors, readErrors atomic.Uint64
	sequenceGaps, lossCorrections, jitterMicros, jitterSamples   atomic.Uint64
	kernelPackets, kernelBytes                                   atomic.Uint64
	nonMediaDrops, destinationRefused, localPackets              atomic.Uint64
	_                                                            [64]byte
}

type trafficPool [32]trafficShard

// Traffic snapshots the built-in relay without walking calls or locking
// sockets. Fields advance independently while packets are flowing.
func (r *Relay) Traffic() []PoolTraffic {
	out := make([]PoolTraffic, len(r.pools))
	for i, pool := range r.pools {
		p := &out[i]
		p.Pool = pool.label
		for j := range pool.traffic {
			s := &pool.traffic[j]
			p.LocalPackets += s.localPackets.Load()
			p.RTPPacketsIn += s.packetsIn.Load()
			p.RTPBytesIn += s.bytesIn.Load()
			p.RTPPacketsOut += s.packetsOut.Load()
			p.RTPBytesOut += s.bytesOut.Load()
			p.SourceDrops += s.sourceDrops.Load()
			p.SRTPDrops += s.srtpDrops.Load()
			p.NoPeerDrops += s.noPeerDrops.Load()
			p.WriteErrors += s.writeErrors.Load()
			p.ReadErrors += s.readErrors.Load()
			p.SequenceGaps += s.sequenceGaps.Load()
			p.LossCorrections += s.lossCorrections.Load()
			p.JitterMicros += s.jitterMicros.Load()
			p.JitterSamples += s.jitterSamples.Load()
			p.KernelPackets += s.kernelPackets.Load()
			p.KernelBytes += s.kernelBytes.Load()
			p.NonMediaDrops += s.nonMediaDrops.Load()
			p.DestinationRefused += s.destinationRefused.Load()
		}
	}
	return out
}
