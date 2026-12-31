package callset

// PacketIntervals is optional probe evidence. Count each received interval
// in the phase of its second application read, even across a marker. Sender
// intervals instead use the phase of the second successful send attempt.
// Every duration is in nanoseconds. These maxima need not share endpoints.
type PacketIntervals struct {
	FirstReads    uint64        `json:"first_reads"`
	KernelPairs   uint64        `json:"kernel_pairs"`
	UnknownPairs  uint64        `json:"unknown_pairs"`
	ReversedPairs uint64        `json:"reversed_clock_pairs"`
	MaxKernelNS   int64         `json:"max_kernel_ns"`
	SendPairs     uint64        `json:"send_pairs"`
	MaxSendNS     int64         `json:"max_send_ns"`
	MaxTailNS     int64         `json:"max_tail_ns"`
	Peak          *ReadInterval `json:"peak_read,omitempty"`
}

// ReadInterval describes the two adjacent unique packets separated by
// the longest read interval, excluding the unpaired tail at hangup.
// For "skipped" or "reordered", the attempt spacing must not be mistaken
// for a sender stall. Missing frames or reordering can explain it.
type ReadInterval struct {
	ReadNS   int64         `json:"read_ns"`
	Sequence string        `json:"sequence"`
	Path     *IntervalPath `json:"path,omitempty"`
}

// IntervalPath uses the SAME pair of packets throughout. Changes are
// signed. Read = attempts + change to kernel + change after kernel.
// Kernel = attempts + change to kernel. The first change includes sender
// scheduling after stamping, the network and the entire relay path.
type IntervalPath struct {
	AttemptsNS int64 `json:"attempt_spacing_ns"`
	KernelNS   int64 `json:"kernel_spacing_ns"`
	BeforeNS   int64 `json:"to_kernel_change_ns"`
	AfterNS    int64 `json:"after_kernel_change_ns"`
}

type intervalPoint struct {
	frame             uint64
	sent, stamp, read int64
	valid             bool
}

// The receiver owns both endpoints. Unknown stamps break the chain:
// never bridge across an unmeasured packet or manufacture a zero gap.
func (r *receiver) interval(point intervalPoint, m *marks) {
	p := r.part(m.part(point.read))
	if p.intervals == nil {
		p.intervals = &PacketIntervals{}
	}
	out := p.intervals
	if r.previous == nil {
		r.previous = &intervalPoint{}
		*r.previous = point
		out.FirstReads++
		return
	}
	last := *r.previous
	*r.previous = point
	gap := point.read - last.read
	trusted := last.valid && point.valid
	switch {
	case !trusted:
		out.UnknownPairs++
	case point.stamp < last.stamp:
		trusted = false
		out.ReversedPairs++
	default:
		out.KernelPairs++
		out.MaxKernelNS = max(out.MaxKernelNS, point.stamp-last.stamp)
	}
	if out.Peak != nil && gap <= out.Peak.ReadNS {
		return
	}
	peak := &ReadInterval{ReadNS: gap, Sequence: "consecutive"}
	if point.frame <= last.frame {
		peak.Sequence = "reordered"
	} else if point.frame-last.frame != 1 {
		peak.Sequence = "skipped"
	}
	if trusted {
		kernel := point.stamp - last.stamp
		attempts := point.sent - last.sent
		peak.Path = &IntervalPath{AttemptsNS: attempts, KernelNS: kernel, BeforeNS: kernel - attempts, AfterNS: gap - kernel}
	}
	out.Peak = peak
}

// Executed only by the writer, after a successful send. Count late or
// failed attempts in the existing diagnostics, never as successful writes.
func (f *flow) sentInterval(tx *txPart, at int64) {
	if f.haveSend {
		tx.sendPairs++
		tx.maxSend = max(tx.maxSend, at-f.lastSend)
	}
	f.haveSend, f.lastSend = true, at
}

func (a *PacketIntervals) add(b *PacketIntervals) {
	a.FirstReads += b.FirstReads
	a.KernelPairs += b.KernelPairs
	a.UnknownPairs += b.UnknownPairs
	a.ReversedPairs += b.ReversedPairs
	a.MaxKernelNS = max(a.MaxKernelNS, b.MaxKernelNS)
	a.SendPairs += b.SendPairs
	a.MaxSendNS = max(a.MaxSendNS, b.MaxSendNS)
	a.MaxTailNS = max(a.MaxTailNS, b.MaxTailNS)
	if b.Peak != nil && (a.Peak == nil || b.Peak.ReadNS > a.Peak.ReadNS) {
		peak := *b.Peak
		if peak.Path != nil {
			path := *peak.Path
			peak.Path = &path
		}
		a.Peak = &peak
	}
}

// Mixed-version joins cannot reconstruct observations from percentiles.
func (p *Part) addIntervals(other *PacketIntervals) {
	if p.Intervals == nil || other == nil {
		p.Intervals = nil
		return
	}
	p.Intervals.add(other)
}
