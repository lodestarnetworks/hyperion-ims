package codec

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Codec plug-ins are shared libraries implementing hyperion_codec.h: a
// codec working on 20 ms frames, with Hyperion doing the payload format
// and signalling around it. They exist for EVS, whose implementations are
// licensed: with an EVS plug-in Hyperion terminates and transcodes EVS in
// its own modes (EVS Primary, up to 128 kbit/s), not only in AMR-WB IO.

// Plugin is a loaded codec plug-in.
type Plugin struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Path    string `json:"path"`
	impl    pluginImpl
}

// pluginImpl makes encoders and decoders.
type pluginImpl interface {
	newEncoder(rate int) (frameEncoder, error)
	newDecoder(rate int) (frameDecoder, error)
}

// encodeParams says how to encode a frame (struct hyperion_encode_params).
type encodeParams struct {
	bitrate   int
	bandwidth int
	io        bool
	caOffset  int
	caHigh    bool
	dtx       bool
}

// Frame flags (HYPERION_FRAME_*).
const (
	frameIO     uint32 = 0x01
	frameLost   uint32 = 0x02
	frameNoData uint32 = 0x04
)

type frameEncoder interface {
	// encode codes one frame into out and returns its size in bits (0:
	// nothing to send) and whether it is an AMR-WB IO frame.
	encode(pcm []int16, p encodeParams, out []byte) (bits int, io bool, err error)
	close()
}

type frameDecoder interface {
	// decode turns one frame (nil when lost or absent, as flags say) into
	// a frame of PCM.
	decode(frame []byte, bits int, flags uint32, pcm []int16) error
	close()
}

var (
	pluginMu   sync.Mutex
	plugins    = map[string]*Plugin{} // by codec name, upper case
	pluginPath = map[string]*Plugin{} // by file, loaded once
	pluginErrs = map[string]string{}  // by file: why it did not load
)

// pluginCodecs are the codecs Hyperion takes from plug-ins.
var pluginCodecs = map[string]bool{"EVS": true}

// LoadPlugins loads codec plug-ins from shared library files (absolute
// paths). A file already loaded is not loaded again; a later plug-in for
// the same codec replaces an earlier one. Files that fail are reported in
// the error and by Missing.
func LoadPlugins(paths []string) error {
	var errs []error
	for _, path := range paths {
		if !filepath.IsAbs(path) {
			errs = append(errs, fmt.Errorf("codec plug-in %q: not an absolute path", path))
			continue
		}
		pluginMu.Lock()
		p, done := pluginPath[path]
		pluginMu.Unlock()
		if !done {
			var err error
			if p, err = loadPluginFile(path); err == nil && !pluginCodecs[p.Name] {
				err = fmt.Errorf("it is a %s codec; plug-ins are used for EVS", p.Name)
			}
			if err != nil {
				pluginMu.Lock()
				pluginErrs[path] = err.Error()
				pluginMu.Unlock()
				resetAvailable()
				errs = append(errs, fmt.Errorf("codec plug-in %s: %w", path, err))
				continue
			}
		}
		registerPlugin(p)
	}
	return errors.Join(errs...)
}

// registerPlugin makes p the implementation of its codec.
func registerPlugin(p *Plugin) {
	pluginMu.Lock()
	plugins[strings.ToUpper(p.Name)] = p
	if p.Path != "" {
		pluginPath[p.Path] = p
		delete(pluginErrs, p.Path)
	}
	pluginMu.Unlock()
	resetAvailable()
}

// UnregisterPlugin stops using the plug-in for a codec (codecs already
// made keep it; the library stays loaded).
func UnregisterPlugin(name string) {
	pluginMu.Lock()
	delete(plugins, strings.ToUpper(name))
	pluginMu.Unlock()
	resetAvailable()
}

func pluginFor(name string) *Plugin {
	pluginMu.Lock()
	defer pluginMu.Unlock()
	return plugins[strings.ToUpper(name)]
}

// Plugins lists the codec plug-ins in use.
func Plugins() []Plugin {
	pluginMu.Lock()
	defer pluginMu.Unlock()
	var out []Plugin
	for _, p := range plugins {
		out = append(out, Plugin{Name: p.Name, Version: p.Version, Path: p.Path})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func pluginErrors() map[string]string {
	pluginMu.Lock()
	defer pluginMu.Unlock()
	out := map[string]string{}
	for k, v := range pluginErrs {
		out[k] = v
	}
	return out
}

// EVSFull reports whether an EVS implementation (a plug-in) is in use:
// EVS is then terminated and transcoded in EVS Primary, not only in
// AMR-WB IO mode.
func EVSFull() bool {
	if pluginFor("EVS") == nil {
		return false
	}
	c, ok := Lookup("EVS")
	return ok && strings.HasPrefix(c.Source, "plug-in")
}

// probePlugin checks that a plug-in works: two frames of silence through
// its encoder and back through its decoder.
func probePlugin(p *Plugin) error {
	c, err := newEVSPlus("", p)
	if err != nil {
		return err
	}
	defer c.Close()
	payload, err := c.Encode(make([]int16, c.FrameSamples()*2))
	if err != nil {
		return err
	}
	if len(payload) == 0 {
		return errors.New("its encoder produced nothing")
	}
	pcm, err := c.Decode(payload, nil)
	if err != nil {
		return err
	}
	if len(pcm) != c.FrameSamples()*2 {
		return fmt.Errorf("its decoder gave %d samples for two frames", len(pcm))
	}
	return nil
}
