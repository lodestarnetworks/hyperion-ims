package tas

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// Only explicitly configured radio stations reach the decoder. Script output
// keeps the FreeSWITCH shout:// spelling; the transport to the station is HTTPS.
func (t *TAS) scriptPlaybackSource(c *Call, spec string) (mrf.Source, error) {
	spec = strings.TrimSpace(spec)
	if !strings.HasPrefix(spec, "shout://") {
		return t.scriptSource(c, spec)
	}
	station := "https://" + strings.TrimPrefix(spec, "shout://")
	u, err := url.Parse(station)
	if err != nil || u.Hostname() == "" || u.User != nil || !slices.Contains(t.Cfg().TAS.Scripts.Radio, station) {
		return nil, errors.New("radio station is not configured in tas.scripts.radio")
	}
	rate := c.ep.Rate()
	return openRadio(c.Ctx, rate, []string{"-protocol_whitelist", "https,tls,tcp", "-tls_verify", "1",
		"-rw_timeout", "8000000", "-f", "mp3", "-i", station})
}

// radioSource delivers decoded 20 ms frames without blocking the RTP sender.
// The small bounded queue also backpressures the decoder. Ending playback,
// pressing a menu digit, or hanging up cancels and reaps the process.
type radioSource struct {
	frames  chan []int16
	stopped chan struct{}
	cancel  context.CancelFunc
	pending []int16
	rate    int
}

func openRadio(parent context.Context, rate int, input []string) (*radioSource, error) {
	if rate < 8000 || rate > 48000 {
		return nil, fmt.Errorf("unsupported radio output rate %d", rate)
	}
	ctx, cancel := context.WithCancel(parent)
	args := []string{"-nostdin", "-hide_banner", "-loglevel", "error", "-threads", "1"}
	args = append(args, input...)
	args = append(args, "-map", "0:a:0", "-vn", "-ac", "1", "-ar", strconv.Itoa(rate), "-f", "s16le", "pipe:1")
	cmd := exec.CommandContext(ctx, "ffmpeg", args...)
	output, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		cancel()
		output.Close()
		return nil, err
	}
	s := &radioSource{frames: make(chan []int16, 10), stopped: make(chan struct{}), cancel: cancel, rate: rate}
	safe.Go(nil, "tas radio decoder", func() { s.decode(ctx, output, cmd.Wait) })
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case frame, ok := <-s.frames:
		if ok {
			s.pending = frame
			return s, nil
		}
		s.close()
		return nil, errors.New("radio decoder returned no audio")
	case <-timer.C:
		s.close()
		return nil, errors.New("radio station startup timed out")
	case <-ctx.Done():
		s.close()
		return nil, ctx.Err()
	}
}

// decode reads the decoder's output into 20 ms frames until it ends or ctx
// does, then reaps the decoder (wait). A panic here ends this stream only,
// as a decoder that fails does, logged and counted: the decoder is stopped
// at once, so the player sees the stream end rather than wait for frames
// that never come, and is reaped.
func (s *radioSource) decode(ctx context.Context, output io.Reader, wait func() error) {
	defer close(s.stopped)
	defer close(s.frames)
	defer wait()
	defer safe.Handle(nil, "tas radio decoder", func(any) { s.cancel() })
	b := make([]byte, 2*(s.rate/50))
	for {
		if _, err := io.ReadFull(output, b); err != nil {
			return
		}
		samples := make([]int16, len(b)/2)
		for i := range samples {
			samples[i] = int16(binary.LittleEndian.Uint16(b[i*2:]))
		}
		select {
		case s.frames <- samples:
		case <-ctx.Done():
			return
		}
	}
}

func (s *radioSource) close() {
	s.cancel()
	<-s.stopped
}

func (s *radioSource) Read(pcm []int16, rate int) int {
	for filled := 0; filled < len(pcm); {
		if len(s.pending) == 0 {
			select {
			case frame, ok := <-s.frames:
				if !ok {
					return filled
				}
				s.pending = frame
				if rate != s.rate {
					s.pending = mrf.Resample(s.pending, s.rate, rate)
				}
			default:
				clear(pcm[filled:])
				return len(pcm)
			}
		}
		n := copy(pcm[filled:], s.pending)
		filled += n
		s.pending = s.pending[n:]
	}
	return len(pcm)
}
