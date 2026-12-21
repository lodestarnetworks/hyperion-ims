package tas

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

func TestRadioDecoderPlaybackAndCleanup(t *testing.T) {
	if _, err := exec.LookPath("ffmpeg"); err != nil {
		t.Skip("ffmpeg is needed for radio playback")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	src, err := openRadio(ctx, 16000, []string{"-f", "lavfi", "-i", "sine=frequency=440:sample_rate=16000"})
	if err != nil {
		t.Fatal(err)
	}
	defer src.close()
	pcm := make([]int16, 320)
	if got := src.Read(pcm, 16000); got != len(pcm) {
		t.Fatalf("first frame has %d samples", got)
	}
	var audible bool
	for _, v := range pcm {
		audible = audible || v != 0
	}
	if !audible {
		t.Fatal("first frame had no audio")
	}
	// Let the queue fill, then exit the menu while the call stays up.
	time.Sleep(250 * time.Millisecond)
	done := make(chan struct{})
	go func() { src.close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("decoder did not terminate on menu exit")
	}
}

func TestRadioUnderrunAndEnd(t *testing.T) {
	s := &radioSource{frames: make(chan []int16, 1), rate: 8000}
	pcm := []int16{1, 2}
	if n := s.Read(pcm, 8000); n != 2 || pcm[0] != 0 || pcm[1] != 0 {
		t.Fatal("a live stream underrun should supply silence")
	}
	s.frames <- []int16{42}
	close(s.frames)
	if n := s.Read(pcm, 8000); n != 1 || pcm[0] != 42 {
		t.Fatal("a closed stream should drain its last samples and end")
	}
}
