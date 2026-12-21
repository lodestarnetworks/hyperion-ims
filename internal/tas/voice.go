package tas

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
)

// Voice turns prompts into audio: a recorded prompt (<prompts_dir>/<id>.wav)
// when there is one, otherwise the configured speech synthesiser, whose
// output is cached on disk, otherwise the built-in voice.
type Voice struct {
	mu     sync.Mutex
	dir    string
	cache  string
	tts    config.TTS
	client *http.Client
	mem    map[string]mrf.Audio
	order  []string
	// noBuiltin turns the built-in voice off; cc and np are the country
	// code and national prefix numbers are read with.
	noBuiltin bool
	cc, np    string
}

// ErrNoSpeech means there is neither a recorded prompt nor a synthesiser.
var ErrNoSpeech = errors.New("tas: no recorded prompt and no speech synthesiser configured")

// NewVoice creates the prompt renderer; cacheDir keeps synthesised speech.
func NewVoice(cacheDir string) *Voice {
	return &Voice{cache: cacheDir, client: &http.Client{}, mem: map[string]mrf.Audio{}}
}

// Configure applies the prompts directory and synthesiser settings.
func (v *Voice) Configure(promptsDir string, tts config.TTS) {
	v.mu.Lock()
	v.dir, v.tts = promptsDir, tts
	v.mu.Unlock()
}

// SetBuiltin turns the built-in voice on or off, and sets how numbers are
// read (country code and national prefix).
func (v *Voice) SetBuiltin(on bool, countryCode, nationalPrefix string) {
	v.mu.Lock()
	v.noBuiltin, v.cc, v.np = !on, countryCode, nationalPrefix
	v.mu.Unlock()
}

// CanSpeak reports whether free text can be spoken.
func (v *Voice) CanSpeak() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.tts.URL != "" || len(v.tts.Command) > 0
}

// Kind says what speaks: "synthesiser", "built-in" or "tones".
func (v *Voice) Kind() string {
	if v.CanSpeak() {
		return "synthesiser"
	}
	v.mu.Lock()
	off := v.noBuiltin
	v.mu.Unlock()
	if off {
		return "tones"
	}
	return "built-in"
}

func (v *Voice) remember(key string, a mrf.Audio) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, ok := v.mem[key]; !ok {
		v.order = append(v.order, key)
	}
	v.mem[key] = a
	for len(v.order) > 256 {
		delete(v.mem, v.order[0])
		v.order = v.order[1:]
	}
}

func (v *Voice) recall(key string) (mrf.Audio, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	a, ok := v.mem[key]
	return a, ok
}

// Prompt returns a recorded prompt.
func (v *Voice) Prompt(id string) (mrf.Audio, bool) {
	v.mu.Lock()
	dir := v.dir
	v.mu.Unlock()
	if dir == "" || id == "" || strings.ContainsAny(id, `/\`) || strings.HasPrefix(id, ".") {
		return mrf.Audio{}, false
	}
	if a, ok := v.recall("prompt:" + id); ok {
		return a, true
	}
	a, err := mrf.LoadWAV(filepath.Join(dir, id+".wav"))
	if err != nil {
		return mrf.Audio{}, false
	}
	v.remember("prompt:"+id, a)
	return a, true
}

// Render returns a prompt by id, or text spoken by the synthesiser.
func (v *Voice) Render(ctx context.Context, id, text string) (mrf.Audio, error) {
	if a, ok := v.Prompt(id); ok {
		return a, nil
	}
	if text == "" {
		return mrf.Audio{}, ErrNoSpeech
	}
	return v.Speak(ctx, text)
}

// Speak says text: with the speech synthesiser when one is configured
// (the built-in voice if it fails), otherwise with the built-in voice when
// it knows every word.
func (v *Voice) Speak(ctx context.Context, text string) (mrf.Audio, error) {
	a, err := v.synthesise(ctx, text)
	if err == nil {
		return a, nil
	}
	v.mu.Lock()
	off := v.noBuiltin
	v.mu.Unlock()
	if !off {
		if a, ok := v.speakBuiltin(text); ok {
			return a, nil
		}
	}
	return mrf.Audio{}, err
}

// synthesise speaks text with the configured synthesiser.
func (v *Voice) synthesise(ctx context.Context, text string) (mrf.Audio, error) {
	v.mu.Lock()
	tts := v.tts
	v.mu.Unlock()
	if tts.URL == "" && len(tts.Command) == 0 {
		return mrf.Audio{}, ErrNoSpeech
	}
	sum := sha256.Sum256([]byte(tts.Voice + "\x00" + tts.URL + "\x00" + tts.Body + "\x00" + strings.Join(tts.Command, " ") + "\x00" + text))
	key := hex.EncodeToString(sum[:16])
	if a, ok := v.recall("tts:" + key); ok {
		return a, nil
	}
	file := filepath.Join(v.cache, key+".wav")
	if a, err := mrf.LoadWAV(file); err == nil {
		v.remember("tts:"+key, a)
		return a, nil
	}
	if err := os.MkdirAll(v.cache, 0o750); err != nil {
		return mrf.Audio{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, tts.Timeout.Duration)
	defer cancel()
	var a mrf.Audio
	var err error
	if len(tts.Command) > 0 {
		a, err = v.command(ctx, tts, text, file)
	} else {
		a, err = v.fetch(ctx, tts, text)
		if err == nil {
			err = a.SaveWAV(file)
		}
	}
	if err != nil {
		return mrf.Audio{}, fmt.Errorf("speech synthesis: %w", err)
	}
	v.remember("tts:"+key, a)
	return a, nil
}

func (v *Voice) fetch(ctx context.Context, tts config.TTS, text string) (mrf.Audio, error) {
	var req *http.Request
	var err error
	if strings.EqualFold(tts.Method, "POST") {
		q := func(s string) string { b, _ := json.Marshal(s); return string(b) }
		body := strings.NewReplacer("{text}", q(text), "{voice}", q(tts.Voice)).Replace(tts.Body)
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, tts.URL, strings.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	} else {
		u := strings.NewReplacer("{text}", url.QueryEscape(text), "{voice}", url.QueryEscape(tts.Voice)).Replace(tts.URL)
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	}
	if err != nil {
		return mrf.Audio{}, err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return mrf.Audio{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return mrf.Audio{}, fmt.Errorf("synthesiser answered %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return mrf.Audio{}, err
	}
	return mrf.ReadWAV(bytes.NewReader(b))
}

func (v *Voice) command(ctx context.Context, tts config.TTS, text, file string) (mrf.Audio, error) {
	tmp := file + ".part.wav"
	defer os.Remove(tmp)
	r := strings.NewReplacer("{text}", text, "{voice}", tts.Voice, "{out}", tmp)
	args := make([]string, len(tts.Command))
	for i, a := range tts.Command {
		args[i] = r.Replace(a)
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return mrf.Audio{}, fmt.Errorf("%s: %v: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	a, err := mrf.LoadWAV(tmp)
	if err != nil {
		return mrf.Audio{}, err
	}
	if err := os.Rename(tmp, file); err != nil {
		_ = a.SaveWAV(file)
	}
	return a, nil
}

// Spell writes a number digit by digit for speech ("0 7 7 0 0").
func Spell(number string) string {
	var b strings.Builder
	for _, r := range strings.TrimPrefix(number, "+") {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		switch r {
		case '*':
			b.WriteString("star")
		case '#':
			b.WriteString("hash")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Count writes "1 new message" / "3 new messages".
func Count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	if n == 0 {
		return "no " + what + "s"
	}
	return fmt.Sprintf("%d %ss", n, what)
}
