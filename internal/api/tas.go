package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"

	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
)

// Application server: status, subscribers' supplementary services and
// their voicemail.

func (s *Server) tasOr404(w http.ResponseWriter) *tas.TAS {
	if s.App.T == nil {
		fail(w, 404, errors.New("the application server is not enabled (tas.enabled)"))
		return nil
	}
	return s.App.T
}

func (s *Server) tasStatus(w http.ResponseWriter, r *http.Request) {
	if s.App.T == nil {
		writeJSON(w, 200, tas.Status{})
		return
	}
	writeJSON(w, 200, s.App.T.Status())
}

type subscriberView struct {
	Key        string        `json:"key"`
	Services   tas.Services  `json:"services"`
	Explicit   bool          `json:"explicit"` // set for this subscriber (else the defaults)
	Messages   []tas.Message `json:"messages"`
	Greeting   bool          `json:"greeting"`
	LastCaller *tas.LastCall `json:"last_caller,omitempty"`
	// CallCompletion lists the call back requests the subscriber made or
	// is watched for.
	CallCompletion []tas.CCRequest `json:"call_completion"`
	// Faxes is the fax box; FaxUnavailable says why fax cannot run ("").
	Faxes          []tas.FaxRecord `json:"faxes"`
	FaxUnavailable string          `json:"fax_unavailable,omitempty"`
}

func (s *Server) tasSubscribers(w http.ResponseWriter, r *http.Request) {
	t := s.tasOr404(w)
	if t == nil {
		return
	}
	type row struct {
		Key      string `json:"key"`
		Explicit bool   `json:"explicit"`
		New      int    `json:"new"`
		Saved    int    `json:"saved"`
	}
	rows := map[string]*row{}
	for _, k := range t.Store.Keys() {
		rows[k] = &row{Key: k, Explicit: true}
	}
	for k, c := range t.Boxes.Boxes() {
		if rows[k] == nil {
			rows[k] = &row{Key: k}
		}
		rows[k].New, rows[k].Saved = c[0], c[1]
	}
	out := make([]*row, 0, len(rows))
	for _, v := range rows {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	writeJSON(w, 200, map[string]any{"subscribers": out, "defaults": tas.Defaults(s.App.Env.Cfg())})
}

func (s *Server) tasSubscriber(w http.ResponseWriter, r *http.Request) {
	t := s.tasOr404(w)
	if t == nil {
		return
	}
	key := t.Key(r.PathValue("id"))
	svc, explicit := t.Services(key)
	v := subscriberView{Key: key, Services: svc, Explicit: explicit, Messages: t.Boxes.List(key)}
	_, v.Greeting = t.Boxes.Greeting(key)
	if lc, ok := t.LastCaller(key); ok {
		v.LastCaller = &lc
	}
	if v.Messages == nil {
		v.Messages = []tas.Message{}
	}
	v.CallCompletion = t.CCRequests(key)
	v.Faxes = t.Faxes.List(key)
	if v.Faxes == nil {
		v.Faxes = []tas.FaxRecord{}
	}
	v.FaxUnavailable = t.FaxAvailable()
	if !may(r, scopeServices) {
		// The mailbox PIN is a password: keys that only read do not see it.
		v.Services.Voicemail.PIN = ""
	}
	if o := v.Services.Barring.Operator; o != nil && !may(r, scopeAdmin) {
		// The barring password is the operator's, like the other secrets
		// only administrators see. v holds a copy of what is stored.
		o.Password = ""
	}
	writeJSON(w, 200, v)
}

// contentAccess records who fetched a recording, a voicemail message or a
// fax, for the event log.
func (s *Server) contentAccess(r *http.Request, what, subject string) {
	s.App.Env.Emit("audit.content", "system", userOf(r), what+" fetched by "+userOf(r), map[string]any{"item": subject, "remote": r.RemoteAddr})
}

// tasFaxDocument returns a fax as PDF (or ?format=tiff). Fetching it
// changes nothing: the console marks a received fax opened with
// tasFaxRead.
func (s *Server) tasFaxDocument(w http.ResponseWriter, r *http.Request) {
	t := s.tasOr404(w)
	if t == nil {
		return
	}
	key, id := t.Key(r.PathValue("id")), r.PathValue("fax")
	rec, ok := t.Faxes.Get(key, id)
	if !ok {
		fail(w, 404, errors.New("no such fax"))
		return
	}
	var body []byte
	var err error
	ctype, ext := "application/pdf", "pdf"
	if r.URL.Query().Get("format") == "tiff" {
		body, err = t.Faxes.RawTIFF(key, id)
		ctype, ext = "image/tiff", "tif"
	} else {
		body, err = t.Faxes.PDF(key, id)
	}
	if err != nil {
		fail(w, 404, fmt.Errorf("the fax document is not available: %v", err))
		return
	}
	s.contentAccess(r, "Fax "+rec.ID+" of "+key, key+"/"+rec.ID)
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", fmt.Sprintf("inline; filename=\"fax-%s.%s\"", id, ext))
	_, _ = w.Write(body)
}

// tasFaxRead marks a received fax opened.
func (s *Server) tasFaxRead(w http.ResponseWriter, r *http.Request) {
	t := s.tasOr404(w)
	if t == nil {
		return
	}
	key, id := t.Key(r.PathValue("id")), r.PathValue("fax")
	rec, ok := t.Faxes.Get(key, id)
	if !ok {
		fail(w, 404, errors.New("no such fax"))
		return
	}
	if rec.New {
		rec.New = false
		if err := t.Faxes.Put(key, rec); err != nil {
			fail(w, 500, err)
			return
		}
	}
	writeJSON(w, 200, rec)
}

func (s *Server) tasDeleteFax(w http.ResponseWriter, r *http.Request) {
	t := s.tasOr404(w)
	if t == nil {
		return
	}
	if err := t.Faxes.Delete(t.Key(r.PathValue("id")), r.PathValue("fax")); err != nil {
		fail(w, 404, errors.New("no such fax"))
		return
	}
	w.WriteHeader(204)
}

// tasSendFax queues a fax: {"to": number, "document": base64 of a PDF,
// TIFF, PNG, JPEG or GIF}.
func (s *Server) tasSendFax(w http.ResponseWriter, r *http.Request) {
	t := s.tasOr404(w)
	if t == nil {
		return
	}
	var req struct {
		To       string `json:"to"`
		Document []byte `json:"document"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 40<<20)).Decode(&req); err != nil {
		fail(w, 400, err)
		return
	}
	if len(req.Document) == 0 {
		fail(w, 400, errors.New("document is empty"))
		return
	}
	rec, err := t.SendFax(r.PathValue("id"), req.To, req.Document)
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSON(w, 201, rec)
}

// tasCallCompletion lists call completion requests (?subscriber= narrows).
func (s *Server) tasCallCompletion(w http.ResponseWriter, r *http.Request) {
	t := s.tasOr404(w)
	if t == nil {
		return
	}
	key := ""
	if v := r.URL.Query().Get("subscriber"); v != "" {
		key = t.Key(v)
	}
	writeJSON(w, 200, map[string]any{"enabled": s.App.Env.Cfg().TAS.CallCompletion.Enabled, "requests": t.CCRequests(key)})
}

// tasMCID lists the calls identified for subscribers with malicious call
// identification (TS 24.616): who called, a withheld number included. It
// is for administrators: no API key scope reaches it.
func (s *Server) tasMCID(w http.ResponseWriter, r *http.Request) {
	t := s.tasOr404(w)
	if t == nil {
		return
	}
	key := ""
	if v := r.URL.Query().Get("subscriber"); v != "" {
		key = t.Key(v)
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	writeJSON(w, 200, map[string]any{"records": t.MCIDRecords(key, limit)})
}

func (s *Server) tasCancelCallCompletion(w http.ResponseWriter, r *http.Request) {
	t := s.tasOr404(w)
	if t == nil {
		return
	}
	if !t.CCCancel(r.PathValue("id"), "the console") {
		fail(w, 404, errors.New("no such call completion request"))
		return
	}
	w.WriteHeader(204)
}

func (s *Server) tasSetSubscriber(w http.ResponseWriter, r *http.Request) {
	t := s.tasOr404(w)
	if t == nil {
		return
	}
	key := t.Key(r.PathValue("id"))
	var svc tas.Services
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&svc); err != nil {
		fail(w, 400, err)
		return
	}
	if o := svc.Barring.Operator; o != nil && o.Password == "" && !may(r, scopeAdmin) {
		// A key that does not see the barring password saves back what
		// it read without it: the password stays as it was.
		if old, _ := t.Services(key); old.Barring.Operator != nil {
			o.Password = old.Barring.Operator.Password
		}
	}
	if err := t.SaveServices(key, svc); err != nil {
		fail(w, 400, err)
		return
	}
	s.App.Env.Emit("tas.services", "tas", key, "Supplementary services changed for "+key, nil)
	s.tasSubscriber(w, r)
}

func (s *Server) tasResetSubscriber(w http.ResponseWriter, r *http.Request) {
	t := s.tasOr404(w)
	if t == nil {
		return
	}
	key := t.Key(r.PathValue("id"))
	if err := t.Store.Delete(key); err != nil {
		fail(w, 500, err)
		return
	}
	s.App.Env.Emit("tas.services", "tas", key, "Supplementary services back to the defaults for "+key, nil)
	s.tasSubscriber(w, r)
}

func (s *Server) tasMessageAudio(w http.ResponseWriter, r *http.Request) {
	t := s.tasOr404(w)
	if t == nil {
		return
	}
	path, err := t.Boxes.File(t.Key(r.PathValue("id")), r.PathValue("msg"))
	if err != nil {
		fail(w, 404, err)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		fail(w, 404, err)
		return
	}
	defer f.Close()
	key, msg := t.Key(r.PathValue("id")), r.PathValue("msg")
	s.contentAccess(r, "Voicemail message "+msg+" of "+key, key+"/"+msg)
	w.Header().Set("Content-Type", "audio/wav")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.Copy(w, f)
}

func (s *Server) tasDeleteMessage(w http.ResponseWriter, r *http.Request) {
	t := s.tasOr404(w)
	if t == nil {
		return
	}
	if err := t.Boxes.Delete(t.Key(r.PathValue("id")), r.PathValue("msg")); err != nil {
		fail(w, 404, err)
		return
	}
	s.tasSubscriber(w, r)
}

// tasImportFreeSWITCH imports FreeSWITCH voicemail (paths on this host).
func (s *Server) tasImportFreeSWITCH(w http.ResponseWriter, r *http.Request) {
	t := s.tasOr404(w)
	if t == nil {
		return
	}
	var in tas.FSImport
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		fail(w, 400, err)
		return
	}
	rep, err := t.ImportFreeSWITCH(in)
	if err != nil {
		fail(w, 400, err)
		return
	}
	if !in.DryRun {
		s.App.Env.Emit("tas.import", "tas", "", "Voicemail imported from FreeSWITCH", map[string]any{"messages": rep.Messages, "mailboxes": rep.Mailboxes})
	}
	writeJSON(w, 200, rep)
}
