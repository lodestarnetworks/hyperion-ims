package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

// recordCall starts recording a live call.
func (s *Server) recordCall(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil || body.Key == "" {
		fail(w, 400, errors.New("give the call's key"))
		return
	}
	if s.App.Env.Cfg().RecordingDir() == "" {
		fail(w, 409, errors.New("recording is off (media.recording.enabled)"))
		return
	}
	ml := s.App.Env.MediaLegOf(body.Key)
	if ml == nil {
		fail(w, 404, errors.New("no live call with anchored media has that key"))
		return
	}
	path, err := ml.Record()
	if err != nil {
		fail(w, 409, err)
		return
	}
	s.App.Env.Emit("call.recording", "system", userOf(r), "Recording of call "+body.Key+" started by "+userOf(r), map[string]any{"file": filepath.Base(path)})
	writeJSON(w, 200, map[string]any{"recording": path})
}

// recording serves a recording (?file= as call records give it), also while
// recording is switched off.
func (s *Server) recording(w http.ResponseWriter, r *http.Request) {
	dir := s.App.Env.Cfg().RecordingStore()
	file := r.URL.Query().Get("file")
	rel, err := filepath.Rel(dir, file)
	if err != nil || filepath.IsAbs(file) == false {
		rel = file
	}
	p, err := media.RecordingPath(dir, rel)
	if err != nil {
		fail(w, 404, err)
		return
	}
	f, err := os.Open(p)
	if err != nil {
		fail(w, 404, errors.New("no such recording (it may still be being written, or have expired)"))
		return
	}
	defer f.Close()
	// A player fetches a recording in ranges: the first one is the access.
	if rg := r.Header.Get("Range"); rg == "" || strings.HasPrefix(rg, "bytes=0-") {
		s.contentAccess(r, "Recording "+filepath.Base(p), filepath.Base(p))
	}
	st, err := f.Stat()
	if err != nil {
		fail(w, 404, errors.New("no such recording"))
		return
	}
	// A forwarded full recording must fit in one API reply. Tell the
	// forwarding handler before it buffers the first 47 MiB. Its usual
	// write limit still protects against a file growing after Stat.
	if rec, ok := w.(*replyRecorder); ok && r.Method == http.MethodGet && r.Header.Get("Range") == "" && st.Size() > maxReply {
		rec.over = true
		return
	}
	w.Header().Set("Content-Type", "audio/wav")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(p)+`"`)
	http.ServeContent(w, r, filepath.Base(p), st.ModTime(), f)
}
