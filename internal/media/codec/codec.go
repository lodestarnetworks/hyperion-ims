// Package codec converts RTP payloads to PCM and back for the media relay's
// transcoding. G.711 (PCMA, PCMU) and G.722 are written in Go; AMR, AMR-WB,
// G.729 and Opus use the standard open-source codec libraries
// (opencore-amr, vo-amrwbenc, bcg729, libopus), loaded when first needed, so
// the binary runs without them and transcodes to whatever is installed.
// EVS runs in its AMR-WB interoperable mode through the AMR-WB libraries,
// or in all its modes through a codec plug-in (hyperion_codec.h).
package codec

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Format is an RTP payload format as negotiated in SDP.
type Format struct {
	Name      string // encoding name, upper case: PCMA, PCMU, G722, AMR, AMR-WB, EVS, G729, OPUS
	ClockRate int    // RTP clock rate (G.722 uses 8000 although it samples at 16 kHz)
	Fmtp      string // format parameters from a=fmtp
	// MaxKbps is what the party the encoder sends to is prepared to
	// receive (its b=AS, IP and UDP headers included); 0 when it gave
	// none. A codec with several rates stays within it.
	MaxKbps int
}

// Codec turns one format's RTP payloads into PCM and back. A Codec keeps
// state (prediction, comfort noise) and serves one direction of one call.
type Codec interface {
	// SampleRate is the PCM rate it decodes to and encodes from.
	SampleRate() int
	// FrameSamples is the encoder's frame: Encode takes a multiple of it.
	FrameSamples() int
	// Decode appends the PCM of one RTP payload to out.
	Decode(payload []byte, out []int16) ([]int16, error)
	// Encode returns the RTP payload for len(pcm)/FrameSamples() frames.
	Encode(pcm []int16) ([]byte, error)
	// Close releases the codec.
	Close()
}

// ErrUnsupported is returned for formats this host cannot transcode.
var ErrUnsupported = errors.New("codec: not supported")

// maxFrames is the most 20 ms frames one RTP payload may carry: 240 ms,
// the largest maxptime handsets offer (RFC 4867 section 4.5 and TS 26.114
// bound the frames in a packet by maxptime). Frames that carry no speech
// (NO_DATA) take no room beyond their table of contents entry, so without
// a bound one packet could hold more than a minute of audio to decode and
// translate.
const maxFrames = 12

var errTooManyFrames = fmt.Errorf("codec: more than %d frames in one RTP payload", maxFrames)

// New creates a codec for a format.
func New(f Format) (Codec, error) {
	switch strings.ToUpper(f.Name) {
	case "PCMA":
		return &g711{alaw: true}, nil
	case "PCMU":
		return &g711{}, nil
	case "G722":
		return newG722(), nil
	case "AMR":
		return newAMR(false, f.Fmtp, f.MaxKbps)
	case "AMR-WB":
		return newAMR(true, f.Fmtp, f.MaxKbps)
	case "EVS":
		if pl := pluginFor("EVS"); pl != nil && EVSFull() {
			if c, err := newEVSPlus(f.Fmtp, pl); err == nil {
				return c, nil
			}
		}
		return newEVS(f.Fmtp)
	case "G729":
		return newG729()
	case "OPUS":
		return newOpus()
	}
	return nil, fmt.Errorf("%w: %s", ErrUnsupported, f.Name)
}

// Info describes one codec this host can transcode.
type Info struct {
	Name      string `json:"name"`
	ClockRate int    `json:"clock_rate"`
	Channels  int    `json:"channels,omitempty"` // in the rtpmap (Opus: 2)
	StaticPT  int    `json:"static_pt"`          // -1 for dynamic payload types
	Fmtp      string `json:"fmtp,omitempty"`     // written when the relay offers it
	Source    string `json:"source"`             // "built in" or the library used
}

var catalog = []Info{
	{Name: "AMR-WB", ClockRate: 16000, StaticPT: -1, Fmtp: "mode-change-capability=2;max-red=0"},
	// EVS in its AMR-WB interoperable mode (see evs.go).
	{Name: "EVS", ClockRate: 16000, StaticPT: -1, Fmtp: "evs-mode-switch=1"},
	{Name: "AMR", ClockRate: 8000, StaticPT: -1, Fmtp: "mode-change-capability=2;max-red=0"},
	{Name: "OPUS", ClockRate: 48000, Channels: 2, StaticPT: -1, Fmtp: "useinbandfec=1"},
	{Name: "G722", ClockRate: 8000, StaticPT: 9, Source: "built in"},
	{Name: "PCMA", ClockRate: 8000, StaticPT: 8, Source: "built in"},
	{Name: "PCMU", ClockRate: 8000, StaticPT: 0, Source: "built in"},
	{Name: "G729", ClockRate: 8000, StaticPT: 18, Fmtp: "annexb=no"},
}

// evsOfferFmtp is what Hyperion offers for EVS with a plug-in: the bit-rates
// and bandwidths VoLTE phones use (GSMA IR.92).
const evsOfferFmtp = "br=5.9-24.4;bw=nb-swb"

var (
	availMu sync.Mutex
	availOK bool
	avail   []Info
	missing map[string]string
)

// resetAvailable makes the next Available probe again (plug-ins changed).
func resetAvailable() {
	availMu.Lock()
	availOK = false
	availMu.Unlock()
}

// Available lists the codecs this host can transcode, best quality first.
// Codecs from libraries and plug-ins are probed once.
func Available() []Info {
	availMu.Lock()
	defer availMu.Unlock()
	if !availOK {
		avail, missing = nil, map[string]string{}
		for _, c := range catalog {
			if c.Source == "built in" {
				avail = append(avail, c)
				continue
			}
			if pl := pluginFor(c.Name); pl != nil {
				if err := probePlugin(pl); err == nil {
					c.Source = "plug-in " + pl.Path
					if pl.Version != "" {
						c.Source += " (" + pl.Version + ")"
					}
					if c.Name == "EVS" {
						c.Fmtp = evsOfferFmtp
					}
					avail = append(avail, c)
					continue
				} else {
					missing[c.Name+" plug-in"] = err.Error()
				}
			}
			src, err := probe(c.Name)
			if err != nil {
				missing[c.Name] = err.Error()
				continue
			}
			c.Source = src
			avail = append(avail, c)
		}
		for path, e := range pluginErrors() {
			missing["plug-in "+path] = e
		}
		availOK = true
	}
	return append([]Info(nil), avail...)
}

// Missing explains, for each codec that needs a library, why it is not
// available ("" when it is), and why configured plug-ins did not load.
func Missing() map[string]string {
	Available()
	availMu.Lock()
	defer availMu.Unlock()
	out := map[string]string{}
	for k, v := range missing {
		out[k] = v
	}
	return out
}

// Lookup returns the catalogue entry of a codec this host can transcode.
func Lookup(name string) (Info, bool) {
	for _, c := range Available() {
		if strings.EqualFold(c.Name, name) {
			return c, true
		}
	}
	return Info{}, false
}

// Names lists the available codec names.
func Names() []string {
	var out []string
	for _, c := range Available() {
		out = append(out, c.Name)
	}
	return out
}

// SetLibraryDirs adds directories searched for codec libraries before the
// system paths. Call it before the first Available.
func SetLibraryDirs(dirs []string) {
	libMu.Lock()
	libDirs = append([]string(nil), dirs...)
	libMu.Unlock()
}

var (
	libMu   sync.Mutex
	libDirs []string
)

// LibraryDirs returns the directories searched for codec libraries.
func LibraryDirs() []string { return searchDirs() }

func searchDirs() []string {
	libMu.Lock()
	defer libMu.Unlock()
	return append([]string(nil), libDirs...)
}

// fmtpParams parses "a=1;b=2,3" into lower-case keys.
func fmtpParams(s string) map[string]string {
	out := map[string]string{}
	for _, kv := range strings.Split(s, ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(kv), "=")
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}

// modeSet returns the modes a mode-set parameter (RFC 4867 section 8.1)
// allows among a codec's n speech modes, 0 to n-1, in ascending order: nil
// (every mode) when the parameter is absent or empty. Other values (SID,
// unknown or malformed ones such as "0-8") are left out, because the codec
// libraries take the mode as a table index; a parameter naming no speech
// mode at all is taken as absent, as it was before modes were checked: it
// restricts nothing the codec can send, and refusing the format would lose
// the call over it.
func modeSet(s string, n int) []int {
	var modes []int
	for _, m := range strings.Split(s, ",") {
		if v, err := strconv.Atoi(strings.TrimSpace(m)); err == nil && v >= 0 && v < n && !slices.Contains(modes, v) {
			modes = append(modes, v)
		}
	}
	sort.Ints(modes)
	return modes
}

// Check reports whether this package can honour a format's parameters,
// without loading a codec library: AMR and AMR-WB with CRC, robust sorting
// or interleaving cannot be. Media functions use it to leave such a payload
// format out of what they answer or translate.
func Check(f Format) error {
	p := fmtpParams(f.Fmtp)
	switch strings.ToUpper(f.Name) {
	case "AMR":
		return checkAMR(p)
	case "AMR-WB":
		return checkAMR(p)
	}
	return nil
}

func clamp16(v int32) int16 {
	if v > 32767 {
		return 32767
	}
	if v < -32768 {
		return -32768
	}
	return int16(v)
}
