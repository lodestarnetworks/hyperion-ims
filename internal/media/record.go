package media

// Call recording. The relay decodes what each party sends (whatever the
// codec: G.711, G.722, AMR, AMR-WB, Opus, G.729) and writes a stereo WAV:
// the caller on the left channel, the callee on the right. Audio is placed
// by RTP timestamp, so lost or late packets leave silence where they
// belong instead of shifting the rest of the call. While the call lasts the
// file's name ends in partSuffix, and its header lacks the length. Both are put
// right when the call ends, which takes as little time for a long call as for a
// short one: a service that stops with many recorded calls leaves each of them
// ready to play. What a crash leaves is completed later (RecoverRecordings).
//
// Only the recorder waits for the disk, in a goroutine of its own (run). The
// packets reach it through a queue, and the call's signalling only has it begin
// and end.

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// maxRecording bounds one recording. What comes later is left out, and reported.
const maxRecording = 8 * time.Hour

var errTooLong = fmt.Errorf("the rest of it is missing: a recording can last for %d hours", maxRecording/time.Hour)

// recAstray is how far the timestamps of a party may be from the time at which its
// packets come. Networks hold packets up for seconds, and clocks do not run alike.
// What is further away has begun to count anew.
const recAstray = 10 * time.Second

// recQueue is how many packets a recorder keeps while the disk does not answer:
// ten seconds of both parties, at 20 ms each. What comes after that is missing
// from the recording.
const recQueue = 1024

// recGather is how long a recorder lets packets gather, to write them together:
// that costs less, and keeps out of the way of the audio. A process that is
// killed loses as much of the recording.
const recGather = 50 * time.Millisecond

// recDisk is how many recorders have to do with the disk at a time. Each takes up
// a thread for as long as the disk does not answer, and the runtime ends a
// process that needs more than 10,000.
const recDisk = 1000

type recSide struct {
	dec     codec.Codec // nil: none here for the format
	rs      *codec.Resampler
	format  sdp.Codec
	ssrc    uint32
	clock   int // of the timestamps
	ts0     uint32
	base    int64 // sample index of ts0
	started bool
	pcm     []int16
	out     []int16 // said, and not written yet
	at      int64   // sample index of the first of them
	end     int64   // and after the last thing that was said
}

func (s *recSide) close() {
	if s.dec != nil {
		s.dec.Close()
		s.dec = nil
	}
}

type recorder struct {
	node   string
	start  time.Time
	rate   int
	queue  chan *recPacket
	disk   chan struct{} // has room for recDisk
	ended  chan struct{} // closed when the call has ended, or has left
	made   chan struct{} // closed when the file is there, or could not be made (err)
	err    error
	path   atomic.Pointer[string] // the name that the file gets in the end (nil: it is not there yet)
	guess  string                 // and what that is most likely to be
	heard  atomic.Bool            // something is in it: the file stays
	first  func()                 // told when that becomes so
	queued atomic.Int32           // packets that are not in it yet
	lost   func(error)            // told once that something that was said is not in it
	failed atomic.Bool            // it has been told

	// The rest is the goroutine's alone.
	f     *os.File // locked while it is open (openRecording)
	sides [2]recSide
	end   int64 // frames written up to
	buf   []byte
}

// file is the name of the recording once it has ended.
func (rec *recorder) file() string {
	if p := rec.path.Load(); p != nil {
		return *p
	}
	return rec.guess
}

// spoken reports whether something is in the recording, or on its way there.
func (rec *recorder) spoken() bool { return rec.queued.Load() > 0 || rec.heard.Load() }

// recPacket is a packet on its way to the recorder's goroutine.
type recPacket struct {
	side     int
	at       time.Duration // since the recording began
	format   sdp.Codec
	ts, ssrc uint32
	payload  []byte
}

// recPackets are used again, so that a packet costs no memory.
var recPackets = sync.Pool{New: func() any { return new(recPacket) }}

// write records one RTP packet from a party (side 0 the caller). The packet path
// calls it, and it never waits.
func (rec *recorder) write(side int, pkt []byte, format func(pt uint8) (sdp.Codec, bool)) {
	off, end, ok := rtpPayload(pkt)
	if !ok || off >= end {
		return
	}
	c, ok := format(pkt[1] & 0x7f)
	if !ok || !isAudioCodec(c) {
		return // DTMF events, comfort noise, unknown formats
	}
	p := recPackets.Get().(*recPacket)
	p.side, p.at, p.format = side, time.Since(rec.start), c
	p.ts, p.ssrc = binary.BigEndian.Uint32(pkt[4:8]), binary.BigEndian.Uint32(pkt[8:12])
	p.payload = append(p.payload[:0], pkt[off:end]...)
	rec.queued.Add(1)
	select {
	case rec.queue <- p:
	default:
		rec.queued.Add(-1)
		recPackets.Put(p)
		rec.fail(errDiskSlow)
	}
}

var errDiskSlow = errors.New("part of it is missing: the disk does not keep up")

func (rec *recorder) fail(err error) {
	if !rec.failed.Swap(true) && rec.lost != nil {
		rec.lost(err)
	}
}

// run is the recorder's goroutine: it makes the file, writes what the parties say
// and completes the file when the recording has ended. It returns before that
// when the file cannot be made.
func (rec *recorder) run(dir, name string) error {
	rec.err = rec.atDisk(func() error { return rec.open(dir, name) })
	close(rec.made)
	if rec.err != nil {
		return rec.err
	}
	defer rec.f.Close()
	gather := time.NewTimer(0)
	defer gather.Stop()
	next := func() *recPacket {
		select {
		case p := <-rec.queue:
			return p
		default:
			return nil
		}
	}
	for ended := false; !ended; {
		var p *recPacket
		select {
		case p = <-rec.queue:
			if !rec.heard.Load() {
				break // the first one is not to wait: the file is named from then on
			}
			gather.Reset(recGather)
			select {
			case <-gather.C:
			case <-rec.ended:
			}
		case <-rec.ended:
			p, ended = next(), true
		}
		n := int32(0)
		for ; p != nil; p = next() {
			rec.take(p)
			recPackets.Put(p)
			n++
		}
		rec.put(0)
		rec.put(1)
		rec.queued.Add(-n)
	}
	for i := range rec.sides {
		rec.sides[i].close()
	}
	err := rec.atDisk(func() error {
		defer rec.f.Close() // which can take its time, too
		_, err := completeRecording(rec.f, rec.file(), rec.rate, rec.end)
		return err
	})
	if err != nil {
		slog.Warn("a recording could not be completed: that is tried again later", "file", rec.file(), "err", err)
	}
	return nil
}

func (rec *recorder) atDisk(do func() error) error {
	rec.disk <- struct{}{}
	defer func() { <-rec.disk }()
	return do()
}

func (rec *recorder) open(dir, name string) error {
	f, path, err := openRecording(dir, rec.start, name)
	if err != nil {
		return err
	}
	// A disk that is full says so here, and not in the middle of the call.
	if _, err := f.WriteAt(partHeader(rec.rate, rec.node), 0); err != nil {
		_ = os.Remove(f.Name())
		f.Close()
		return err
	}
	rec.f = f
	rec.path.Store(&path)
	return nil
}

// take decodes a packet, and leaves what it says to be written with what comes
// right before and after it.
func (rec *recorder) take(p *recPacket) {
	s, who := &rec.sides[p.side], [2]string{"caller", "callee"}[p.side]
	defer safe.Handle(nil, "call recording", func(any) {
		s.dec = nil
		rec.fail(fmt.Errorf("the %s is not heard any more: the decoder for %s has failed", who, p.format.Name))
	})
	if s.format != p.format {
		s.close()
		s.format = p.format
		var err error
		if s.dec, err = codec.New(codec.Format{Name: p.format.Name, ClockRate: p.format.Rate, Fmtp: p.format.Fmtp}); err == nil {
			if s.rs, err = codec.NewResampler(s.dec.SampleRate(), rec.rate); err != nil {
				s.close()
			}
		}
		if err != nil {
			rec.fail(fmt.Errorf("the %s is not heard: %w", who, err))
		}
	}
	if s.dec == nil {
		return // none here for this codec
	}
	at := rec.place(s, p)
	if at > rec.samples(maxRecording) {
		rec.fail(errTooLong)
		return
	}
	if at < 0 {
		return // from before the recording: it came late
	}
	var err error
	s.pcm, err = s.dec.Decode(p.payload, s.pcm[:0])
	if err != nil || len(s.pcm) == 0 {
		return
	}
	if at != s.at+int64(len(s.out)) || len(s.out) >= rec.rate/2 {
		rec.put(p.side)
	}
	if len(s.out) == 0 {
		s.at = at
	}
	s.out = s.rs.Process(s.pcm, s.out)
	s.end = max(s.end, s.at+int64(len(s.out)))
}

// samples is how many samples a party has in so much time.
func (rec *recorder) samples(d time.Duration) int64 {
	return int64(d) * int64(rec.rate) / int64(time.Second)
}

// place is where in the recording a packet of a party belongs: as far from the
// one before as its timestamp says. That says nothing when the party begins, or
// begins another stream, or changes to a codec whose clock runs at another speed,
// or counts anew (recAstray). Then it is the time at which the packet came. In a
// stream that goes on, that must not be in the middle of what has been said.
func (rec *recorder) place(s *recSide, p *recPacket) int64 {
	now, astray := rec.samples(p.at), rec.samples(recAstray)
	begins := !s.started || p.ssrc != s.ssrc
	if !begins && p.format.Rate == s.clock {
		at := s.base + int64(int32(p.ts-s.ts0))*int64(rec.rate)/int64(s.clock)
		if at >= now-astray && at <= now+astray {
			return at
		}
	}
	s.started, s.ssrc, s.clock, s.ts0, s.base = true, p.ssrc, p.format.Rate, p.ts, now
	if !begins {
		s.base = max(now, s.end)
	}
	return s.base
}

// put writes what a party has said into the file, beside what the other party
// said at that time.
func (rec *recorder) put(side int) {
	s := &rec.sides[side]
	if len(s.out) == 0 {
		return
	}
	size, off, n := 4*len(s.out), wavHeaderLen+4*s.at, 0
	rec.buf = slices.Grow(rec.buf[:0], size)[:size]
	err := rec.atDisk(func() (err error) {
		if s.at < rec.end {
			if n, err = rec.f.ReadAt(rec.buf, off); err != nil && !errors.Is(err, io.EOF) {
				return err
			}
		}
		clear(rec.buf[n:]) // nothing there yet: silence
		for i, v := range s.out {
			binary.LittleEndian.PutUint16(rec.buf[4*i+2*side:], uint16(v))
		}
		_, err = rec.f.WriteAt(rec.buf, off)
		return err
	})
	if err != nil {
		rec.fail(err)
	} else {
		rec.end = max(rec.end, s.at+int64(len(s.out)))
		if !rec.heard.Swap(true) && rec.first != nil {
			rec.first()
		}
	}
	s.out = s.out[:0]
}

const wavHeaderLen = 44

// wavHeader is the header of a stereo WAV of so many frames.
func wavHeader(rate int, frames int64) []byte {
	const most = (math.MaxUint32 - wavHeaderLen) &^ 3 // the header has no room for more
	dataLen := uint32(min(4*frames, most))
	hdr := make([]byte, wavHeaderLen)
	copy(hdr[0:], "RIFF")
	binary.LittleEndian.PutUint32(hdr[4:], 36+dataLen)
	copy(hdr[8:], "WAVEfmt ")
	binary.LittleEndian.PutUint32(hdr[16:], 16)
	binary.LittleEndian.PutUint16(hdr[20:], 1) // PCM
	binary.LittleEndian.PutUint16(hdr[22:], 2) // stereo
	binary.LittleEndian.PutUint32(hdr[24:], uint32(rate))
	binary.LittleEndian.PutUint32(hdr[28:], uint32(rate*4))
	binary.LittleEndian.PutUint16(hdr[32:], 4)
	binary.LittleEndian.PutUint16(hdr[34:], 16)
	copy(hdr[36:], "data")
	binary.LittleEndian.PutUint32(hdr[40:], dataLen)
	return hdr
}

// ---------------------------------------------------------------- relay side

// recordings are the recorders at work in an application's relays. A call has
// one at a time, whichever of its sessions here asked for it first: a phone's
// edge and a carrier's trunk may be on one node, and their floating addresses
// come to it one after the other.
type recordings struct {
	ending atomic.Int64  // how many files are being completed
	disk   chan struct{} // recorder.disk, for all of them

	mu      sync.Mutex // the last one taken, after a session's and the relay's
	dir     string     // where recordings go ("" off)
	rate    int
	all     bool                     // every call is recorded
	calls   map[string]*callRecorder // by Call-ID
	known   map[string][]*session    // by Call-ID: the sessions that know of parts
	told    map[string]*session      // by Call-ID: the one for which OnUnrecorded was told
	stopped bool                     // the service stops: nothing more is recorded
}

func newRecordings() *recordings {
	return &recordings{disk: make(chan struct{}, recDisk), calls: map[string]*callRecorder{}, known: map[string][]*session{}, told: map[string]*session{}}
}

type callRecorder struct {
	*recorder
	sess *session // whose audio it takes
	st   *stream
	// asked are the call's other sessions that are to be recorded, and why. They
	// need nothing more, unless there is no file.
	asked map[*session]string
}

// askLocked notes that another session of the call has asked for the recording.
func (cur *callRecorder) askLocked(sess *session, why string) {
	if sess == cur.sess {
		return
	}
	if cur.asked == nil {
		cur.asked = map[*session]string{}
	}
	cur.asked[sess] = why
}

// newRecorder makes a recorder of a node that is still to run. c is locked.
func (c *recordings) newRecorder(node, name string) *recorder {
	now := time.Now()
	return &recorder{node: node, start: now, rate: c.rate, disk: c.disk, guess: recordingPath(c.dir, now, name, 1),
		queue: make(chan *recPacket, recQueue), ended: make(chan struct{}), made: make(chan struct{})}
}

// ShareRecordings has the relay know the calls that another one, which it
// replaces, is still recording.
func (r *Relay) ShareRecordings(with *Relay) { r.recs = with.recs }

// SetRecording sets where recordings go ("" nowhere: recording is off) and their
// sample rate. When recording is switched off, those that are running end, with
// what was said until then, and no other node goes on with them. It returns how
// many there were.
func (r *Relay) SetRecording(dir string, rate int) (ended int) {
	return r.changeRecording(func(c *recordings) { c.dir, c.rate = dir, recordingRate(rate) })
}

// SetRecordAll sets whether every call is to be recorded here. When that is
// switched off, the recordings end that had no other reason, as above.
func (r *Relay) SetRecordAll(all bool) (ended int) {
	return r.changeRecording(func(c *recordings) { c.all = all })
}

func (r *Relay) changeRecording(set func(*recordings)) (ended int) {
	c := r.recs
	var cut []*callRecorder
	var changed []string
	r.mu.Lock()
	c.mu.Lock()
	dir, all := c.dir, c.all
	set(c)
	over := func(sess *session) bool {
		return allows(dir, all, sess.why) && !allows(c.dir, c.all, sess.why)
	}
	for _, cur := range c.calls {
		if over(cur.sess) {
			c.leaveLocked(cur)
			cut = append(cut, cur)
		}
	}
	for key, sess := range r.sessions {
		if sess.recorded && !sess.standby.Load() && over(sess) {
			sess.recorded = false
			changed = append(changed, key)
		}
	}
	c.mu.Unlock()
	r.mu.Unlock()
	for _, cur := range cut {
		c.complete(cur.recorder)
		cur.st.kernelSync()
	}
	for _, key := range changed {
		r.changed(key, false)
	}
	return len(cut)
}

// allows reports whether a node's settings allow a recording for a reason.
func allows(dir string, all bool, why string) bool {
	return dir != "" && (all || why != RecordAll)
}

func recordingRate(rate int) int {
	if !slices.Contains(recordingRates, rate) {
		return 16000
	}
	return rate
}

var recordingRates = []int{8000, 16000, 48000}

// Why a call is recorded. Where it goes to another node, that one goes on with
// it, except for RecordAll: every node decides for itself whether it records all
// calls.
const (
	RecordAll     = "all"     // its node records every call (media.recording.all)
	RecordRule    = "rule"    // its routing rule asks for it
	RecordAccount = "account" // the settings of its SIP account do
	RecordConsole = "console" // an operator has asked for it
)

// RecordingMark is what a copy of a session says of the recording of its call,
// to the node that takes the session over.
type RecordingMark struct {
	// On: the call is being recorded, for the reason Why. A recorder is at work
	// on the session, or its file could not be made there, or the node's settings
	// do not allow it.
	On  bool   `json:"on,omitempty"`
	Why string `json:"why,omitempty"`
	// Parts are the files so far. The one that is being made there is among them
	// once somebody has been heard: without that, it goes in the end.
	Parts []RecordingPart `json:"parts,omitempty"`
}

// RecordingPart is what one node has recorded of a call.
type RecordingPart struct {
	Node string `json:"node,omitempty"`
	File string `json:"file"`
}

// maxParts bounds how many parts of a recording go with a call that moves again
// and again: the latest ones.
const maxParts = 32

// joinParts adds parts to a list that lacks them. It leaves the list as it is.
func joinParts(list []RecordingPart, more ...RecordingPart) []RecordingPart {
	out := slices.Clone(list)
	for _, p := range more {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out[max(0, len(out)-maxParts):]
}

// ErrNoRecording is returned when recording is not set up or the call has
// no audio here.
var ErrNoRecording = errors.New("media: no recording for this call")

var errRecordingOff = errors.New("recording is off at this node (media.recording.enabled)")

// Record has a live anchoring's audio recorded from now on, for a reason
// (RecordAll and so on, or "" for the one that the node had where the anchoring
// comes from). It does not wait for the disk: when the file cannot be made,
// OnUnrecorded is told. A call that is being recorded here on another of its
// anchorings stays with that.
func (r *Relay) Record(key, why string) error {
	_, err := r.record(key, why, nil)
	return err
}

// StartRecording is Record for an operator, who wants to know the file that the
// recording will be in when the call ends, and whether it could be made. A disk
// that does not answer keeps them waiting for a moment only.
func (r *Relay) StartRecording(key string) (string, error) {
	rec, err := r.record(key, RecordConsole, nil)
	if err != nil {
		return "", err
	}
	select {
	case <-rec.made:
		if rec.err != nil {
			return "", rec.err
		}
	case <-time.After(3 * time.Second):
	}
	return rec.file(), nil
}

// RecordActive resumes the recording decision only on the verified
// generation of a floating leg. An earlier owner may have finished
// between attaching the media handle and starting its recorder.
func (r *Relay) RecordActive(want SessionToken, why string) error {
	_, err := r.record(want.Key, why, &want)
	return err
}

func (r *Relay) record(key, why string, expected *SessionToken) (*recorder, error) {
	r.mu.Lock()
	if expected != nil {
		if cur, ok := r.tokenLocked(key); !ok || cur != *expected {
			r.mu.Unlock()
			return nil, ErrNoRecording
		}
	}
	sess := r.sessions[key]
	r.mu.Unlock()
	if sess == nil {
		return nil, ErrNoRecording
	}
	c := r.recs
	c.mu.Lock()
	why = cmp.Or(why, sess.why, RecordConsole)
	cur, off := c.calls[sess.call()], c.dir == "" && sess.recorded && (c.all || why != RecordAll)
	more := cur != nil && cur.sess.why == RecordAll && why != RecordAll
	if more {
		cur.sess.why = why
	}
	if cur != nil {
		cur.askLocked(sess, why)
	}
	c.mu.Unlock()
	if more {
		cur.sess.relay.changed(cur.sess.key, false) // any node is to go on with it now
	}
	if cur != nil {
		return cur.recorder, nil
	}
	if off {
		r.unrecorded(sess, errRecordingOff) // it was, at the node that it came from
	}
	rec, st := r.begin(sess, why)
	if rec == nil {
		return nil, ErrNoRecording
	}
	if st != nil {
		st.kernelSync()       // recording needs every packet here
		r.changed(key, false) // the nodes that stand by are to go on with it
	}
	return rec, nil
}

// recordAnswered has the recording of a call that rings at several numbers go over
// to the one that has answered: it began at the first of them, and the audio of that
// one is about to end. One that runs at a number that has answered stays there.
func (r *Relay) recordAnswered(sess *session) {
	c := r.recs
	c.mu.Lock()
	cur := c.calls[sess.call()]
	c.mu.Unlock()
	if cur == nil || cur.sess == sess || legOf(cur.sess.key) != legOf(sess.key) {
		return
	}
	cur.sess.mu.Lock()
	answered := cur.sess.answered
	cur.sess.mu.Unlock()
	if answered {
		return
	}
	c.mu.Lock()
	if c.calls[sess.call()] != cur {
		c.mu.Unlock()
		return // it has just ended there, and the next request begins it here
	}
	why := cur.sess.why
	c.leaveLocked(cur)
	c.mu.Unlock()
	c.complete(cur.recorder)
	cur.st.kernelSync()
	_ = r.Record(sess.key, why)
}

// legOf is a session's key without what tells one of a call's several numbers from
// another: scscf|<Call-ID>|orig for scscf|<Call-ID>|orig-<id>.
func legOf(key string) string {
	i := strings.LastIndexByte(key, '|') + 1
	leg, _, _ := strings.Cut(key[i:], "-")
	return key[:i] + leg
}

// call is what names the call that a session belongs to.
func (s *session) call() string { return cmp.Or(s.callID, s.key) }

// begin gives a session's audio a recorder, unless the settings do not allow it,
// the session has ended or gone to another node, or the service stops. When
// another session of the call has been quicker it returns the recorder of that,
// and no stream.
func (r *Relay) begin(sess *session, why string) (*recorder, *stream) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	c, call := r.recs, sess.call()
	c.mu.Lock()
	defer c.mu.Unlock()
	if cur := c.calls[call]; cur != nil {
		cur.askLocked(sess, why)
		return cur.recorder, nil
	}
	i := slices.IndexFunc(sess.streams, func(st *stream) bool { return st.audio })
	if i < 0 || !allows(c.dir, c.all, why) || c.stopped || r.sessions[sess.key] != sess || sess.standby.Load() {
		return nil, nil
	}
	dir, name := c.dir, cmp.Or(safeName(sess.callID), safeName(sess.key))
	rec, st := c.newRecorder(r.Node, name), sess.streams[i]
	rec.lost = func(err error) { r.unrecorded(sess, err) }
	rec.first = func() { r.changed(sess.key, false) } // the copies are to name the file
	c.calls[call] = &callRecorder{recorder: rec, sess: sess, st: st}
	st.rec.Store(rec)
	sess.recorded, sess.unmarked, sess.why = true, false, why
	safe.Go(nil, "call recording", func() { r.keep(sess, st, rec, dir, name) })
	return rec, st
}

// keep runs a recorder until its recording has ended. One that cannot make its
// file goes at once, and the call's next request has another try. So has the node
// that one of the call's sessions goes to: they are all marked.
func (r *Relay) keep(sess *session, st *stream, rec *recorder, dir, name string) {
	err := errors.New("the recorder has failed")
	safe.Run(nil, "call recording", func() { err = rec.run(dir, name) })
	c := r.recs
	c.mu.Lock()
	cur := c.calls[sess.call()]
	mine := cur != nil && cur.recorder == rec
	if mine {
		c.dropLocked(cur)
		for s, why := range cur.asked {
			s.recorded, s.unmarked, s.why = true, false, why
		}
	}
	c.mu.Unlock()
	if !mine {
		if err != nil && len(rec.queue) > 0 {
			slog.Warn("a call that has ended was not recorded", "call", sess.call(), "err", err)
		}
		<-rec.ended // or in a moment: somebody has taken it
		c.ending.Add(-1)
		return
	}
	st.kernelSync()
	for s := range cur.asked {
		s.relay.changed(s.key, false)
	}
	rec.fail(err)
}

// Recorded reports whether the call of a session that came from another node was
// being recorded there. known is false when that node is of an earlier version,
// which does not say.
func (r *Relay) Recorded(key string) (on, known bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	sess := r.sessions[key]
	if sess == nil {
		return false, true
	}
	r.recs.mu.Lock()
	defer r.recs.mu.Unlock()
	return sess.recorded, !sess.unmarked
}

// unrecorded tells OnUnrecorded that a call is not recorded here as it is to be,
// once for the call: every session of it may find so, and again and again. When a
// disk is full, all recorded calls find so at once: nothing here may take longer
// the more calls there are.
func (r *Relay) unrecorded(sess *session, err error) {
	safe.Go(nil, "call not recorded", func() {
		c, call := r.recs, sess.call()
		r.mu.Lock()
		c.mu.Lock()
		news := r.OnUnrecorded != nil && r.sessions[sess.key] == sess && !sess.standby.Load() && c.told[call] == nil
		if news {
			c.told[call] = sess
		}
		c.mu.Unlock()
		r.mu.Unlock()
		if news {
			r.OnUnrecorded(sess.key, err)
		}
	})
}

// mark is what the copy of a session says of its recording.
func (c *recordings) mark(sess *session) *RecordingMark {
	c.mu.Lock()
	defer c.mu.Unlock()
	if sess.unmarked {
		return nil
	}
	m := &RecordingMark{On: sess.recorded, Parts: sess.parts}
	if m.On {
		m.Why = sess.why
	}
	if cur := c.calls[sess.call()]; cur != nil && cur.sess == sess && cur.heard.Load() {
		m.Parts = joinParts(m.Parts, RecordingPart{Node: sess.relay.Node, File: cur.file()})
	}
	return m
}

// learn has a copy of a session go by what the node with the session says of its
// recording. When that is of an earlier version, what was known before holds. The
// session may have been here, and the last thing that was said then may not have
// been in the file yet when it left: that part is known here alone.
func (c *recordings) learn(sess *session, m *RecordingMark) {
	if m == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	sess.recorded, sess.unmarked, sess.why = m.On, false, m.Why
	c.knowsLocked(sess, joinParts(sess.parts, m.Parts...))
}

// learnMore tells a session that is live here what another node says of its
// recording: that there is one, and the parts that it has made, while the two
// could not see each other for example.
func (c *recordings) learnMore(sess *session, m *RecordingMark) {
	if m == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if m.On && (!sess.recorded || sess.why == RecordAll) {
		sess.recorded, sess.unmarked, sess.why = true, false, m.Why
	}
	c.knowsLocked(sess, joinParts(sess.parts, m.Parts...))
}

// knowsLocked has a session know of these parts.
func (c *recordings) knowsLocked(sess *session, parts []RecordingPart) {
	call := sess.call()
	with := slices.DeleteFunc(c.known[call], func(s *session) bool { return s == sess })
	if sess.parts = parts; len(parts) > 0 {
		with = append(with, sess)
	}
	if c.known[call] = with; len(with) == 0 {
		delete(c.known, call)
	}
}

// parts lists all parts of the recording of the call of a session that has ended,
// when the call has been at other nodes (nil: it has not). rec is the session's
// own recorder, which has just stopped. Another session of the call may have been
// recorded, here or before: the phone's edge knows nothing of the call after a
// move, and its session is still there when the leg to the carrier ends.
func (c *recordings) parts(sess *session, rec *recorder) []RecordingPart {
	c.mu.Lock()
	defer c.mu.Unlock()
	parts := sess.parts
	c.knowsLocked(sess, nil)
	if c.told[sess.call()] == sess {
		delete(c.told, sess.call())
	}
	for _, s := range c.known[sess.call()] {
		parts = joinParts(s.parts, parts...)
	}
	if cur := c.calls[sess.call()]; rec == nil && cur != nil {
		rec = cur.recorder
	}
	if len(parts) > 0 && rec != nil && rec.spoken() {
		parts = joinParts(parts, RecordingPart{Node: sess.relay.Node, File: rec.file()})
	}
	return parts
}

// HasParts reports whether a session itself, and not another one of its call, has
// been recorded, here or at another node, and somebody was heard.
func (r *Relay) HasParts(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	sess := r.sessions[key]
	if sess == nil {
		return false
	}
	r.recs.mu.Lock()
	defer r.recs.mu.Unlock()
	cur := r.recs.calls[sess.call()]
	return len(sess.parts) > 0 || cur != nil && cur.sess == sess && cur.spoken()
}

// take has a session's recorder stop, if it has one, and returns it for
// complete. leaves says that the session goes to another node and may come back.
func (c *recordings) take(sess *session, leaves bool) *recorder {
	c.mu.Lock()
	defer c.mu.Unlock()
	cur := c.calls[sess.call()]
	if cur == nil || cur.sess != sess {
		return nil
	}
	if leaves {
		c.leaveLocked(cur)
	} else {
		c.dropLocked(cur)
	}
	return cur.recorder
}

// leaveLocked drops a recorder whose session may live on, and has the session
// remember its file.
func (c *recordings) leaveLocked(cur *callRecorder) {
	c.dropLocked(cur)
	if sess := cur.sess; cur.spoken() {
		c.knowsLocked(sess, joinParts(sess.parts, RecordingPart{Node: sess.relay.Node, File: cur.file()}))
	}
}

func (c *recordings) dropLocked(cur *callRecorder) {
	delete(c.calls, cur.sess.call())
	cur.st.rec.Store(nil)
}

// complete has recorders that have been taken complete their files. Nobody waits
// for the disk: neither the end of a call, nor an address on its way to another
// node.
func (c *recordings) complete(recs ...*recorder) {
	c.ending.Add(int64(len(recs)))
	for _, rec := range recs {
		close(rec.ended)
	}
}

// StopRecordings ends all recordings, as the service stops. It waits until their
// files are complete, but not for longer than wait: a disk that does not answer
// must not hold the service up. It returns how many are left to the next start
// (RecoverRecordings).
func (r *Relay) StopRecordings(wait time.Duration) (left int) {
	c := r.recs
	var recs []*recorder
	c.mu.Lock()
	c.stopped = true
	for _, cur := range c.calls {
		c.dropLocked(cur)
		recs = append(recs, cur.recorder)
	}
	c.mu.Unlock()
	c.complete(recs...)
	for until := time.Now().Add(wait); c.ending.Load() > 0 && time.Now().Before(until); {
		time.Sleep(time.Millisecond)
	}
	return int(c.ending.Load())
}
