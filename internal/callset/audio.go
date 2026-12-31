// Package callset keeps many calls between synthetic phones up at once and
// measures every one of them: whether it lasts until its own phones hang up, and
// what each side hears of the other. It is for trials that take a server away
// under the calls. Nothing is dialled twice: a call that would need a redial is
// a call that was lost.
package callset

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"
)

// A frame is the audio of one packet: 20 ms unless the options say otherwise
// (Options.Packet), and at most maxFrame.
const (
	usualFrame = 20 * time.Millisecond
	maxFrame   = 100 * time.Millisecond
	rtpHeader  = 12
)

// frameSize is what a frame comes to in G.711: 8000 bytes a second.
func frameSize(d time.Duration) int { return int(d / (time.Second / 8000)) }

// clock is the generator's own steady time, in nanoseconds since it started.
// Both ends of a call are here, so that a packet's way takes what the clock says.
type clock struct{ zero time.Time }

func (c clock) now() int64 { return int64(time.Since(c.zero)) }

// marks are the moments of a run that the report is divided by: when a server
// was killed, for one. The first part begins with the run.
type marks struct{ list atomic.Pointer[[]mark] }

type mark struct {
	label string
	at    int64
}

func (m *marks) add(label string, at int64) {
	for {
		old := m.list.Load()
		var list []mark
		if old != nil {
			list = slices.Clone(*old)
		}
		list = append(list, mark{label, at})
		if m.list.CompareAndSwap(old, &list) {
			return
		}
	}
}

func (m *marks) all() []mark {
	if l := m.list.Load(); l != nil {
		return *l
	}
	return nil
}

// part is the part of the run that a moment belongs to: 0 before the first mark.
// A mark that is just being noted may be missed.
func (m *marks) part(at int64) int {
	l := m.all()
	i := len(l)
	for i > 0 && l[i-1].at > at {
		i--
	}
	return i
}

// flow is the audio of a call in one direction. The goroutine that sends it owns
// tx, the one that reads the other phone's socket owns rx.
type flow struct {
	trackIntervals bool
	haveSend       bool
	lastSend       int64
	id             uint32
	size           int   // what each packet has of audio, in bytes,
	every          int64 // and in time
	from, to       *net.UDPConn
	relay          netip.AddrPort // where the sender was told to send
	source         netip.AddrPort // where the receiver was told that its audio comes from
	frame          uint64         // the next one due
	tx             []txPart
	rx             receiver
	heard          atomic.Int64 // when the last packet came
	closed         atomic.Int64 // when the call ended, or was about to
}

// XOR each successfully sent frame on one side and each unique arrival on
// the other. A single omission leaves its frame number and send time.
type packetXOR struct{ frame, sent uint64 }

func (x *packetXOR) add(n uint64, sent int64) {
	x.frame ^= n
	x.sent ^= uint64(sent)
}

type txPart struct {
	sendPairs              uint64
	maxSend                int64
	due, sent, writeErrors uint64
	firstFrame             uint64
	firstDue, maxLateness  int64
	packets                packetXOR
}

func (f *flow) sending(part int) *txPart {
	for len(f.tx) <= part {
		f.tx = append(f.tx, txPart{})
	}
	return &f.tx[part]
}

// send sends the frame that is due, unless this generator comes so late that the
// next one is due as well: that is its own miss, not the network's loss.
func (f *flow) send(due, now int64, part int, buf []byte) {
	n := f.frame
	f.frame++
	tx := f.sending(part)
	if tx.due == 0 {
		tx.firstFrame, tx.firstDue = n, due
	}
	tx.due++
	late := now - due
	tx.maxLateness = max(tx.maxLateness, late)
	if late >= f.every {
		return
	}
	f.write(buf, n, now, part)
	if _, err := f.from.WriteToUDPAddrPort(buf, f.relay); err != nil {
		tx.writeErrors++
		return
	}
	if f.trackIntervals {
		f.sentInterval(tx, now)
	}
	tx.sent++
	tx.packets.add(n, now)
}

// write makes an RTP packet of G.711 whose audio says which frame it is, when it
// was sent and in which part of the run. The rest follows from the frame, so
// that a packet that was changed on its way, or belongs to another call, is seen
// to.
func (f *flow) write(b []byte, n uint64, now int64, part int) {
	b[0], b[1] = 0x80, 8
	binary.BigEndian.PutUint16(b[2:], uint16(n))
	binary.BigEndian.PutUint32(b[4:], uint32(n*uint64(f.size)))
	binary.BigEndian.PutUint32(b[8:], f.id)
	p := b[rtpHeader:]
	binary.BigEndian.PutUint64(p, n)
	binary.BigEndian.PutUint64(p[8:], uint64(now))
	binary.BigEndian.PutUint32(p[16:], uint32(part))
	copy(p[20:], pattern(f.id, n, len(p)-20))
}

// The audio after the frame details is x, x+1, ... modulo 256. Keep one
// read-only ramp long enough for a full frame starting at any byte.
var ramp = func() []byte {
	b := make([]byte, frameSize(maxFrame)+255)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}()

func pattern(id uint32, n uint64, size int) []byte {
	x := int(byte(id) ^ byte(id>>8) ^ byte(n))
	return ramp[x : x+size]
}

// read takes a packet apart again, and reports false for one that is not of this
// flow as it was sent.
func (f *flow) read(b []byte, src netip.AddrPort) (n uint64, sent int64, part int, ok bool) {
	if len(b) != rtpHeader+f.size || src != f.source || b[0]&0xc0 != 0x80 || b[1]&0x7f != 8 {
		return 0, 0, 0, false
	}
	p := b[rtpHeader:]
	n = binary.BigEndian.Uint64(p)
	if binary.BigEndian.Uint16(b[2:]) != uint16(n) || binary.BigEndian.Uint32(b[4:]) != uint32(n*uint64(f.size)) {
		return 0, 0, 0, false
	}
	if !bytes.Equal(p[20:], pattern(f.id, n, len(p)-20)) {
		return 0, 0, 0, false
	}
	return n, int64(binary.BigEndian.Uint64(p[8:])), int(binary.BigEndian.Uint32(p[16:])), true
}

// window is how many frames back a packet that comes late is still told from one
// that comes twice: 40 seconds of the usual ones.
const window = 2048

// receiver counts what one phone hears.
type receiver struct {
	previous  *intervalPoint
	seen      [window / 64]uint64 // the frames that came, of the last window
	highest   uint64
	any       bool
	uncertain bool  // invalid input or an unexpected end of reads
	last      int64 // when a packet last came
	parts     []rxPart
	transit   [transitBins]uint32
}

type rxPart struct {
	intervals              *PacketIntervals
	received, twice, wrong uint64
	reordered              uint64 // unique frames behind the highest one seen
	gap                    int64  // the longest time without a packet that ended in this part
	timelyAt               int64  // first in-order arrival sent in this phase with transit at most 60 ms
	firstSent, firstHeard  int64  // send and receipt of the first unique packet, on the run clock
	late                   LateByTransit
	ingress                *Ingress
	packets                packetXOR
}

// Compare before rounding into the millisecond histogram. The common
// on-time case needs just one comparison.
func (c *LateByTransit) observe(ns int64) {
	const ms = int64(time.Millisecond)
	if ns <= 40*ms {
		return
	}
	c.Over40MS++
	if ns <= 60*ms {
		return
	}
	c.Over60MS++
	if ns <= 100*ms {
		return
	}
	c.Over100MS++
	if ns > 150*ms {
		c.Over150MS++
	}
}

// transitBins holds the time on the way in milliseconds, the last one for all
// that took longer.
const transitBins = 256

func (r *receiver) part(i int) *rxPart {
	for len(r.parts) <= i {
		r.parts = append(r.parts, rxPart{})
	}
	return &r.parts[i]
}

// note notes a packet of the flow. A packet counts in the part in which it was
// sent, and a gap in the one in which it ended.
func (r *receiver) note(n uint64, sent int64, part int, now int64, m *marks) *rxPart {
	p := r.part(part)
	slot, bit := &r.seen[n/64%uint64(len(r.seen))], uint64(1)<<(n%64)
	switch {
	case !r.any || n > r.highest:
		// A delayed queue can satisfy the original arrival test. Keep a
		// separate first arrival with a bounded age, excluding reordered audio
		// and packets read across the next mark.
		if p.timelyAt == 0 && sent >= 0 && now >= sent && now-sent <= int64(60*time.Millisecond) && part > 0 && part == m.part(now) {
			if marks := m.all(); part <= len(marks) && sent >= marks[part-1].at {
				p.timelyAt = now
			}
		}
		for i := r.highest + 1; r.any && i <= n && i-r.highest <= window; i++ {
			r.seen[i/64%uint64(len(r.seen))] &^= 1 << (i % 64)
		}
		r.highest = n
	case r.highest-n >= window || *slot&bit != 0:
		p.twice++
		return nil
	default:
		p.reordered++
	}
	*slot |= bit
	if p.received == 0 {
		p.firstSent, p.firstHeard = sent, now
	}
	p.received++
	p.packets.add(n, sent)
	if sent < 0 || sent > now {
		r.uncertain = true
	}
	transit := now - sent
	p.late.observe(transit)
	r.silence(now, m)
	r.any, r.last = true, now
	r.transit[min(max(transit/int64(time.Millisecond), 0), transitBins-1)]++
	// silence can append a later part and reallocate the slice.
	return &r.parts[part]
}

// silence notes the time since the last packet.
func (r *receiver) silence(now int64, m *marks) {
	if r.any && now > r.last {
		p := r.part(m.part(now))
		p.gap = max(p.gap, now-r.last)
	}
}
