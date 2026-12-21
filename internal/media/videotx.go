package media

import (
	"strconv"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/video"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// Video translation: when the parties of a call that may be transcoded
// have no video codec in common (a browser sending VP8, a phone that only
// takes H.264), the relay offers the codecs it translates; if the
// answerer picks one of those, each direction is decoded and re-encoded,
// with keyframe requests (RTCP PLI and FIR) answered by the encoder and
// sent to the sender when the decoder needs one.

// videoCodec reports a payload format that carries pictures (not
// retransmission, redundancy or FEC).
func videoCodec(c sdp.Codec) bool {
	switch strings.ToUpper(c.Name) {
	case "RTX", "RED", "ULPFEC", "FLEXFEC-03", "":
		return false
	}
	return true
}

func translatable(c sdp.Codec) bool {
	ok, _ := video.Supported(c.Name)
	return ok
}

// negotiateVideoOffer adds the video codecs the relay can translate to.
func (st *stream) negotiateVideoOffer(s *sdp.Session, m *sdp.Media, fromCaller bool) error {
	offered := m.Codecs()
	n := &negotiation{fromCaller: fromCaller, offered: offered, added: map[int]bool{}}
	used := map[int]bool{}
	canDecode := false
	has := map[string]bool{}
	for _, c := range offered {
		pt, _ := strconv.Atoi(c.PT)
		used[pt] = true
		has[video.Name(c.Name)] = true
		if videoCodec(c) && translatable(c) {
			canDecode = true
		}
	}
	if canDecode {
		pt := 96
		for _, name := range video.Available() {
			if has[name] {
				continue
			}
			for used[pt] && pt < 127 {
				pt++
			}
			if pt >= 127 {
				break
			}
			used[pt] = true
			addFormat(m, pt, name, 90000, 0, video.DefaultFmtp(name))
			p := strconv.Itoa(pt)
			m.Lines = append(m.Lines, sdp.Line{Type: 'a', Value: "rtcp-fb:" + p + " nack pli"}, sdp.Line{Type: 'a', Value: "rtcp-fb:" + p + " ccm fir"})
			n.added[pt] = true
		}
	}
	st.neg = n
	return nil
}

// negotiateVideoAnswer translates when the answerer chose a codec the
// relay added; otherwise video passes through.
func (st *stream) negotiateVideoAnswer(s *sdp.Session, m *sdp.Media, fromCaller bool) error {
	n := st.neg
	if n == nil || n.fromCaller == fromCaller {
		return nil
	}
	answered := m.Codecs()
	var chosen *sdp.Codec
	for i := range answered {
		if videoCodec(answered[i]) {
			chosen = &answered[i]
			break
		}
	}
	if chosen == nil {
		return nil
	}
	pt, _ := strconv.Atoi(chosen.PT)
	if !n.added[pt] {
		m.RemoveFormats(func(c sdp.Codec) bool {
			p, _ := strconv.Atoi(c.PT)
			return n.added[p]
		})
		st.setTranscoders(nil, nil)
		n.answered, n.transcodes = true, false
		return nil
	}
	var mine *sdp.Codec
	for i := range n.offered {
		if videoCodec(n.offered[i]) && translatable(n.offered[i]) {
			mine = &n.offered[i]
			break
		}
	}
	if mine == nil {
		return ErrNoCodec
	}
	// The receiving party's bandwidth, else a typical video call's.
	kbps := 768
	if b := s.Bandwidth(m, "AS"); b > 0 {
		kbps = b
	}
	m.RemoveFormats(func(sdp.Codec) bool { return true })
	addFormat(m, atoi(mine.PT), mine.Name, 90000, 0, mine.Fmtp)
	m.Lines = append(m.Lines, sdp.Line{Type: 'a', Value: "rtcp-fb:" + mine.PT + " nack pli"}, sdp.Line{Type: 'a', Value: "rtcp-fb:" + mine.PT + " ccm fir"})
	if n.answered && n.transcodes && n.chosenPT == pt && st.xc[0].Load() != nil {
		return nil
	}
	n.answered, n.transcodes, n.chosenPT = true, true, pt
	toAnswerer, err := video.NewTranscoder(video.Format{Name: mine.Name, PT: uint8(atoi(mine.PT)), Fmtp: mine.Fmtp},
		video.Format{Name: chosen.Name, PT: uint8(pt), Fmtp: chosen.Fmtp}, kbps)
	if err != nil {
		return err
	}
	toOfferer, err := video.NewTranscoder(video.Format{Name: chosen.Name, PT: uint8(pt), Fmtp: chosen.Fmtp},
		video.Format{Name: mine.Name, PT: uint8(atoi(mine.PT)), Fmtp: mine.Fmtp}, kbps)
	if err != nil {
		toAnswerer.Close()
		return err
	}
	a := &xcoder{inName: video.Name(mine.Name), outName: video.Name(chosen.Name), video: toAnswerer,
		spec: XcodeSpec{From: *mine, To: *chosen, Video: true, Kbps: kbps}}
	b := &xcoder{inName: video.Name(chosen.Name), outName: video.Name(mine.Name), video: toOfferer,
		spec: XcodeSpec{From: *chosen, To: *mine, Video: true, Kbps: kbps}, pass: offeredPTs(n.offered, videoCodec)}
	if n.fromCaller {
		st.setTranscoders(a, b)
	} else {
		st.setTranscoders(b, a)
	}
	return nil
}
