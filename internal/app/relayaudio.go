package app

import (
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
)

// relayAudio gives the relay its hold announcement, ringback and SRTP
// suites. A file that cannot be read is logged and left out.
func (a *App) relayAudio(r *media.Relay, b config.BuiltinMedia) {
	hold, err := audioSpec(b.HoldAudio, b.HoldRepeat, b.HoldLoop)
	if err != nil {
		a.Log.Warn("hold announcement not loaded", "audio", b.HoldAudio, "err", err)
	}
	ringback, err := audioSpec(b.Ringback, 1, true)
	if err != nil {
		a.Log.Warn("ringback audio not loaded; using the UK ringback tone", "audio", b.Ringback, "err", err)
	}
	r.SetAudio(hold, ringback)
	r.SetSRTPOffer(b.SRTPSuites)
}

// audioSpec turns a tone ("ringback", "tone:425") or a WAV file into a
// source for each use: a tone plays as it is defined (looping tones until
// stopped), a file repeat times or, with loop, until stopped.
func audioSpec(spec string, repeat int, loop bool) (media.AudioSource, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	if _, ok := mrf.Tone(spec); ok {
		return func() mrf.Source { s, _ := mrf.Tone(spec); return s }, nil
	}
	clip, err := mrf.LoadWAV(spec)
	if err != nil {
		return nil, err
	}
	if loop {
		return func() mrf.Source { return mrf.Loop(clip) }, nil
	}
	if repeat < 1 {
		repeat = 1
	}
	return func() mrf.Source {
		srcs := make([]mrf.Source, repeat)
		for i := range srcs {
			srcs[i] = mrf.Clip(clip)
		}
		return mrf.Sequence(srcs...)
	}, nil
}
