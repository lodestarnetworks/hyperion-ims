package tas

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/smtp"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/fax"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Fax: every subscriber has a fax box, filled by calls to a fax number
// (a subscriber whose services say every call is a fax) and by fax
// machines that reach voicemail, and faxes sent from the console or the
// API. Transfers run over G.711 or, once the call switches, T.38 (either
// side may ask); spandsp does the fax protocol. Received faxes are kept as
// TIFF, shown as PDF, emailed when the subscriber has an address, and
// counted in message waiting (Fax-Message).

// FaxRecord is one fax in a subscriber's fax box.
type FaxRecord struct {
	ID          string `json:"id"`
	Direction   string `json:"direction"` // received or sent
	Remote      string `json:"remote"`    // the other number ("" withheld)
	RemoteIdent string `json:"remote_ident,omitempty"`
	Pages       int    `json:"pages"`
	// Status: receiving, received, queued, sending, sent or failed.
	Status   string    `json:"status"`
	Error    string    `json:"error,omitempty"`
	New      bool      `json:"new,omitempty"` // received and not opened yet
	At       time.Time `json:"at"`
	Ended    time.Time `json:"ended,omitempty"`
	BitRate  int       `json:"bit_rate,omitempty"`
	ECM      bool      `json:"ecm,omitempty"`
	T38      bool      `json:"t38,omitempty"`
	Attempts int       `json:"attempts,omitempty"`
	NextTry  time.Time `json:"next_try,omitempty"`
	Node     string    `json:"node,omitempty"`
}

// Faxes stores fax boxes: <dir>/<subscriber>/index.json and one TIFF per
// fax.
type Faxes struct {
	dir string
	mu  sync.Mutex
	// OnChange runs after a box changes (message waiting).
	OnChange func(key string)
	// OnLocal runs after a change made here ("fax" or "deleted"), for
	// replication.
	OnLocal func(kind, key, id string)
}

// OpenFaxes uses dir for fax boxes.
func OpenFaxes(dir string) (*Faxes, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	return &Faxes{dir: dir}, nil
}

func (f *Faxes) path(key string, parts ...string) string {
	return filepath.Join(append([]string{f.dir, safeKey(key)}, parts...)...)
}

// File is where a fax's TIFF is kept.
func (f *Faxes) File(key, id string) string { return f.path(key, safeKey(id)+".tif") }

func (f *Faxes) loadLocked(key string) []FaxRecord {
	var list []FaxRecord
	if b, err := os.ReadFile(f.path(key, "index.json")); err == nil {
		_ = json.Unmarshal(b, &list)
	}
	return list
}

func (f *Faxes) saveLocked(key string, list []FaxRecord) error {
	if err := os.MkdirAll(f.path(key), 0o750); err != nil {
		return err
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].At.Before(list[j].At) })
	b, _ := json.MarshalIndent(list, "", "  ")
	tmp := f.path(key, "index.json.tmp")
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, f.path(key, "index.json"))
}

func (f *Faxes) hooks(kind, key, id string) {
	if h := f.OnLocal; h != nil {
		safe.Go(nil, "tas fax replication", func() { h(kind, key, id) })
	}
	if h := f.OnChange; h != nil {
		safe.Go(nil, "tas fax change", func() { h(key) })
	}
}

// List returns a box's faxes, oldest first.
func (f *Faxes) List(key string) []FaxRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.loadLocked(key)
}

// Get returns one fax.
func (f *Faxes) Get(key, id string) (FaxRecord, bool) {
	for _, r := range f.List(key) {
		if r.ID == id {
			return r, true
		}
	}
	return FaxRecord{}, false
}

func (f *Faxes) putLocked(key string, r FaxRecord) error {
	list := f.loadLocked(key)
	for i := range list {
		if list[i].ID == r.ID {
			list[i] = r
			return f.saveLocked(key, list)
		}
	}
	return f.saveLocked(key, append(list, r))
}

// Put adds or updates a fax.
func (f *Faxes) Put(key string, r FaxRecord) error {
	f.mu.Lock()
	err := f.putLocked(key, r)
	f.mu.Unlock()
	if err == nil {
		f.hooks("fax", key, r.ID)
	}
	return err
}

// Delete removes a fax and its document.
func (f *Faxes) Delete(key, id string) error {
	f.mu.Lock()
	list := f.loadLocked(key)
	out := list[:0]
	found := false
	for _, r := range list {
		if r.ID == id {
			found = true
			continue
		}
		out = append(out, r)
	}
	var err error
	if found {
		err = f.saveLocked(key, out)
		_ = os.Remove(f.File(key, id))
	}
	f.mu.Unlock()
	if !found {
		return errMailbox
	}
	f.hooks("deleted", key, id)
	return err
}

// Counts returns the numbers of unopened and opened received faxes.
func (f *Faxes) Counts(key string) (newFax, old int) {
	for _, r := range f.List(key) {
		if r.Direction != "received" || r.Status != "received" {
			continue
		}
		if r.New {
			newFax++
		} else {
			old++
		}
	}
	return newFax, old
}

// Boxes lists the subscribers with fax boxes.
func (f *Faxes) Boxes() []string {
	ents, _ := os.ReadDir(f.dir)
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out
}

// Expire removes faxes older than days (0 keeps them).
func (f *Faxes) Expire(days int) int {
	if days <= 0 {
		return 0
	}
	cut := time.Now().AddDate(0, 0, -days)
	n := 0
	for _, box := range f.Boxes() {
		for _, r := range f.List(box) {
			if r.At.Before(cut) && r.Status != "queued" && r.Status != "sending" && f.Delete(box, r.ID) == nil {
				n++
			}
		}
	}
	return n
}

// PutReplicated installs a fax from another node.
func (f *Faxes) PutReplicated(key string, r FaxRecord) error {
	f.mu.Lock()
	err := f.putLocked(key, r)
	f.mu.Unlock()
	if h := f.OnChange; h != nil {
		safe.Go(nil, "tas fax change", func() { h(key) })
	}
	return err
}

// DeleteReplicated removes a fax deleted on another node.
func (f *Faxes) DeleteReplicated(key, id string) error {
	f.mu.Lock()
	list := f.loadLocked(key)
	out := list[:0]
	for _, r := range list {
		if r.ID != id {
			out = append(out, r)
		}
	}
	err := f.saveLocked(key, out)
	_ = os.Remove(f.File(key, id))
	f.mu.Unlock()
	if h := f.OnChange; h != nil {
		safe.Go(nil, "tas fax change", func() { h(key) })
	}
	return err
}

// RawTIFF returns a fax's document.
func (f *Faxes) RawTIFF(key, id string) ([]byte, error) { return os.ReadFile(f.File(key, id)) }

// PutRawTIFF stores a document from another node (nil removes it).
func (f *Faxes) PutRawTIFF(key, id string, b []byte) error {
	p := f.File(key, id)
	if b == nil {
		return os.Remove(p)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// PDF renders a fax as PDF.
func (f *Faxes) PDF(key, id string) ([]byte, error) {
	pages, err := fax.Raster(f.File(key, id))
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	err = fax.WritePDF(&b, pages)
	return b.Bytes(), err
}

// ---------------------------------------------------------------- receiving

func (t *TAS) faxEnabled() bool { return t.Cfg().TAS.Fax.Enabled }

// FaxAvailable explains why fax cannot run here ("" when it can).
func (t *TAS) FaxAvailable() string {
	if !t.faxEnabled() {
		return "fax is off (tas.fax.enabled)"
	}
	if err := fax.Available(); err != nil {
		return err.Error()
	}
	return ""
}

// faxCodecs prefers G.711, which carries fax tones, then the rest.
func (t *TAS) faxCodecs() []string {
	out := []string{"PCMA", "PCMU"}
	if srv := t.Media(); srv != nil {
		for _, c := range srv.Codecs() {
			if c.Name != "PCMA" && c.Name != "PCMU" {
				out = append(out, c.Name)
			}
		}
	}
	return out
}

func (t *TAS) faxIdent(key string) string {
	if id := t.Cfg().TAS.Fax.Ident; id != "" {
		return id
	}
	n := t.callerNumber(t.targetURI(key))
	if len(n) > 20 {
		n = n[len(n)-20:]
	}
	return n
}

// faxReceive receives a fax on a call the TAS answered, into box.
func (t *TAS) faxReceive(c *Call, box string) {
	cfg := t.Cfg().TAS.Fax
	id := "fx" + strconv.FormatInt(time.Now().UnixMilli(), 36) + sip.NewTag()[:6]
	file := t.Faxes.File(box, id)
	if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
		t.Log.Error("fax box unusable", "box", box, "err", err)
		return
	}
	rec := FaxRecord{ID: id, Direction: "received", Remote: c.Caller, Status: "receiving", At: time.Now(), Node: t.Cfg().Node.Name}
	sess, err := fax.Start(c.ep, false, fax.Options{Ident: t.faxIdent(box), RxFile: file, ECM: config.On(cfg.ECM)})
	if err != nil {
		t.Log.Warn("fax unavailable", "err", err)
		_ = c.Say("Faxes cannot be received at the moment.")
		return
	}
	t.Emit("tas.fax", "tas", box, "Receiving a fax from "+orWithheld(c.Caller), map[string]any{"id": id})
	t.faxAttach(c.d, c.ep, sess)
	if config.On(cfg.T38) {
		ctx, d, ep := c.Ctx, c.d, c.ep
		safe.Go(t.Log, "tas fax T.38 offer", func() { t.faxOfferT38(ctx, d, ep, sess, time.Second) })
	}
	select {
	case <-sess.Done():
	case <-c.Ctx.Done():
		sess.Close()
		<-sess.Done()
	}
	res := sess.Result()
	rec.Ended, rec.Pages, rec.BitRate, rec.ECM, rec.T38, rec.RemoteIdent = time.Now(), res.Pages, res.BitRate, res.ECM, res.T38, res.RemoteIdent
	if res.Pages > 0 {
		rec.Status, rec.New = "received", true
		if !res.OK {
			rec.Error = "incomplete: " + res.Error
		}
	} else {
		rec.Status, rec.Error = "failed", res.Error
		_ = os.Remove(file)
	}
	if err := t.Faxes.Put(box, rec); err != nil {
		t.Log.Error("fax not stored", "box", box, "err", err)
	}
	if rec.Status == "received" {
		t.Emit("tas.fax", "tas", box, fmt.Sprintf("Fax received from %s: %d pages", orWithheld(c.Caller), rec.Pages), map[string]any{"id": id, "t38": rec.T38})
		r := rec
		safe.Go(t.Log, "tas fax email", func() { t.emailFax(box, r) })
	} else {
		t.Emit("tas.fax", "tas", box, "Fax from "+orWithheld(c.Caller)+" failed: "+rec.Error, map[string]any{"id": id})
	}
}

// faxAttach answers re-INVITEs during a transfer: a T.38 offer moves it
// to T.38; anything else is answered as usual.
func (t *TAS) faxAttach(d *dialog, ep *mrf.Endpoint, sess *fax.Session) {
	d.reinvite = func(r *proxy.Request) bool {
		s, err := sdp.Parse(r.In.SDP())
		if err != nil {
			return false
		}
		m := fax.ImageMedia(s)
		if m == nil {
			return false
		}
		if !config.On(t.Cfg().TAS.Fax.T38) {
			r.Reply(488, "Not Acceptable Here (T.38 off)", nil)
			return true
		}
		addr, _ := s.Addr(m)
		p := fax.ParseT38(m).Answer(fax.DefaultT38())
		if err := sess.SwitchT38(netip.AddrPortFrom(addr, uint16(m.Port)), p); err != nil {
			r.Reply(488, "Not Acceptable Here", nil)
			return true
		}
		t.answer(r, d, ep.SessionSDP(p.MediaSection(ep.Port(), "")))
		return true
	}
}

// faxOfferT38 asks the far end to move the transfer to T.38 after a
// moment, unless it has already.
func (t *TAS) faxOfferT38(ctx context.Context, d *dialog, ep *mrf.Endpoint, sess *fax.Session, after time.Duration) {
	select {
	case <-time.After(after):
	case <-ctx.Done():
		return
	case <-sess.Done():
		return
	}
	if sess.T38() {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ans, err := t.reinvite(rctx, d, ep.SessionSDP(fax.DefaultT38().MediaSection(ep.Port(), "")))
	if err != nil {
		t.Log.Debug("T.38 not accepted; the fax stays on G.711", "err", err)
		return
	}
	s, err := sdp.Parse(ans)
	if err != nil {
		return
	}
	if m := fax.ImageMedia(s); m != nil {
		addr, _ := s.Addr(m)
		if err := sess.SwitchT38(netip.AddrPortFrom(addr, uint16(m.Port)), fax.ParseT38(m)); err != nil {
			t.Log.Warn("switch to T.38 failed", "err", err)
		}
	}
}

// faxListen listens for a fax machine's calling tone while voicemail
// greets and records; when one is heard the greeting or recording stops
// and heard reports it.
func (t *TAS) faxListen(c *Call) (heard func() bool) {
	cfg := t.Cfg().TAS.Fax
	if !cfg.Enabled || !config.On(cfg.Detect) || fax.Available() != nil {
		return func() bool { return false }
	}
	det := fax.NewCNGDetector(c.ep.Rate())
	ch := make(chan struct{})
	c.faxCh = ch
	var once sync.Once
	c.ep.SetTap(func(pcm []int16) {
		if det.Feed(pcm) {
			once.Do(func() {
				close(ch)
				c.ep.Stop()
			})
		}
	})
	return func() bool {
		select {
		case <-ch:
			c.ep.SetTap(nil)
			return true
		default:
			return false
		}
	}
}

// ---------------------------------------------------------------- sending

// SendFax queues a document (PDF, TIFF, PNG, JPEG or GIF) from a
// subscriber to a number.
func (t *TAS) SendFax(from, to string, doc []byte) (FaxRecord, error) {
	if why := t.FaxAvailable(); why != "" {
		return FaxRecord{}, errors.New(why)
	}
	key := t.Key(from)
	target := strings.TrimSpace(to)
	if !isDialString(target) {
		return FaxRecord{}, errors.New("the number to fax is not valid")
	}
	if e := NumberingOf(t.Cfg()).E164(target); e != "" {
		target = "+" + e
	}
	id := "fx" + strconv.FormatInt(time.Now().UnixMilli(), 36) + sip.NewTag()[:6]
	file := t.Faxes.File(key, id)
	if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
		return FaxRecord{}, err
	}
	pages, err := fax.Prepare(doc, file)
	if err != nil {
		return FaxRecord{}, err
	}
	rec := FaxRecord{ID: id, Direction: "sent", Remote: target, Pages: pages, Status: "queued", At: time.Now(), NextTry: time.Now(), Node: t.Cfg().Node.Name}
	if err := t.Faxes.Put(key, rec); err != nil {
		return FaxRecord{}, err
	}
	t.Emit("tas.fax", "tas", key, fmt.Sprintf("Fax of %d pages to %s queued", pages, target), map[string]any{"id": id})
	t.faxWakeUp()
	return rec, nil
}

func (t *TAS) faxWakeUp() {
	select {
	case t.faxWake <- struct{}{}:
	default:
	}
}

// faxLoop sends queued faxes this node is responsible for. A pass that
// fails ends there, logged and counted, and the next tick or wake runs
// another.
func (t *TAS) faxLoop() {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-t.stop:
			return
		case <-tick.C:
		case <-t.faxWake:
		}
		if !t.faxEnabled() {
			continue
		}
		safe.Run(t.Log, "tas fax queue", t.faxQueue)
	}
}

// faxQueue starts sending the queued faxes this node is responsible for.
func (t *TAS) faxQueue() {
	now := time.Now()
	for _, box := range t.Faxes.Boxes() {
		for _, r := range t.Faxes.List(box) {
			t.faxQueued(box, r, now)
		}
	}
}

// faxQueued starts sending one fax, if it is due here. A panic here (in
// FaxOwner, say) ends this fax's turn only, logged and counted: the pass
// goes on with the next fax, and this one is not left marked as being
// sent here (faxSending).
func (t *TAS) faxQueued(box string, r FaxRecord, now time.Time) {
	marked := false
	defer safe.Handle(t.Log, "tas fax queued", func(any) {
		if marked {
			t.faxMu.Lock()
			delete(t.faxSending, r.ID)
			t.faxMu.Unlock()
		}
	})
	if r.Status == "sending" && r.Node != t.Cfg().Node.Name && t.FaxOwner != nil && t.FaxOwner(r.ID, r.Node) {
		// The node sending it failed: try again here.
		r.Status, r.NextTry = "queued", now
	}
	if r.Status != "queued" || now.Before(r.NextTry) {
		return
	}
	if t.FaxOwner != nil && !t.FaxOwner(r.ID, r.Node) {
		return
	}
	busy := func() bool {
		t.faxMu.Lock()
		defer t.faxMu.Unlock()
		if t.faxSending[r.ID] {
			return true
		}
		t.faxSending[r.ID] = true
		return false
	}()
	if busy {
		return
	}
	marked = true
	r.Status, r.Attempts, r.Node = "sending", r.Attempts+1, t.Cfg().Node.Name
	_ = t.Faxes.Put(box, r)
	safe.Go(t.Log, "tas fax send", func() { t.faxSend(box, r) })
	marked = false // faxSend has the mark now, and clears it when it ends
}

func (t *TAS) faxSend(box string, r FaxRecord) {
	defer func() {
		t.faxMu.Lock()
		delete(t.faxSending, r.ID)
		t.faxMu.Unlock()
	}()
	cfg := t.Cfg().TAS.Fax
	outcome := func(ok bool, why string, res fax.Result) {
		r.Ended = time.Now()
		r.BitRate, r.ECM, r.T38, r.RemoteIdent = res.BitRate, res.ECM, res.T38, res.RemoteIdent
		switch {
		case ok:
			r.Status, r.Error = "sent", ""
			t.Emit("tas.fax", "tas", box, fmt.Sprintf("Fax of %d pages sent to %s", r.Pages, r.Remote), map[string]any{"id": r.ID, "t38": res.T38})
		case r.Attempts <= cfg.Retries:
			r.Status, r.Error, r.NextTry = "queued", why, time.Now().Add(cfg.RetryDelay.Duration)
			t.Emit("tas.fax", "tas", box, fmt.Sprintf("Fax to %s not sent (%s); trying again", r.Remote, why), map[string]any{"id": r.ID})
		default:
			r.Status, r.Error = "failed", why
			t.Emit("tas.fax", "tas", box, fmt.Sprintf("Fax to %s failed: %s", r.Remote, why), map[string]any{"id": r.ID})
		}
		_ = t.Faxes.Put(box, r)
	}
	srv := t.Media()
	if srv == nil {
		outcome(false, "no media resources", fax.Result{})
		return
	}
	ep, err := srv.NewEndpoint()
	if err != nil {
		outcome(false, "no media ports", fax.Result{})
		return
	}
	// A panic before the call is up, when the hang-up deferred below takes
	// it over, releases the endpoint and the call (releaseLeg).
	var leg *dialog
	defer safe.Handle(t.Log, "tas fax send", func(any) { t.releaseLeg("tas fax send", leg, false, ep) })
	ep.Prefer(t.faxCodecs()...)
	leg = t.newDialog("leg")
	leg.ep = ep
	from := t.targetURI(box)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	code, err := t.invite(ctx, leg, "<"+from+">", t.targetURI(r.Remote), from, ep.Offer(), nil)
	cancel()
	if code/100 != 2 {
		leg.end("tas")
		why := map[int]string{486: "busy", 600: "busy", 408: "no answer", 480: "no answer", 487: "no answer", 404: "number not found", 403: "refused", 603: "refused"}[code]
		if why == "" {
			why = fmt.Sprintf("call failed (%d)", code)
		}
		t.Log.Debug("fax call failed", "to", r.Remote, "code", code, "err", err)
		outcome(false, why, fax.Result{})
		return
	}
	defer leg.hangup("")
	if err := ep.Accept(leg.answer); err != nil {
		outcome(false, "no codec in common", fax.Result{})
		return
	}
	key := calls.Key("tas", leg.callID, leg.id)
	t.Calls.Start(&calls.Call{Key: key, CallID: leg.callID, Function: "tas", Leg: "app", Caller: t.callerNumber(from), Callee: r.Remote + " (fax)"})
	t.Calls.Answer(key, "")
	defer t.Calls.End(key, 200, "", "network")
	sess, err := fax.Start(ep, true, fax.Options{Ident: t.faxIdent(box), Header: cfg.Header, TxFile: t.Faxes.File(box, r.ID), ECM: config.On(cfg.ECM)})
	if err != nil {
		outcome(false, err.Error(), fax.Result{})
		return
	}
	t.faxAttach(leg, ep, sess)
	callCtx, stop := context.WithCancel(context.Background())
	defer stop()
	safe.Go(t.Log, "tas fax call watch", func() {
		select {
		case <-leg.ended:
			stop()
		case <-callCtx.Done():
		}
	})
	if config.On(cfg.T38) {
		// The far end usually asks for T.38 itself; ask if it has not.
		safe.Go(t.Log, "tas fax T.38 offer", func() { t.faxOfferT38(callCtx, leg, ep, sess, 6*time.Second) })
	}
	select {
	case <-sess.Done():
	case <-callCtx.Done():
		sess.Close()
		<-sess.Done()
	}
	res := sess.Result()
	outcome(res.OK, res.Error, res)
}

// ---------------------------------------------------------------- email

// emailFax sends a received fax to the subscriber's address as a PDF.
func (t *TAS) emailFax(box string, r FaxRecord) {
	cfg := t.Cfg().TAS.Fax.Email
	svc, _ := t.Services(box)
	to := svc.Fax.Email
	if cfg.SMTP == "" || to == "" {
		return
	}
	pdf, err := t.Faxes.PDF(box, r.ID)
	if err == nil {
		err = sendMail(cfg, to, faxMail(cfg.From, to, box, r, pdf))
	}
	if err != nil {
		t.Log.Warn("fax email failed", "box", box, "to", to, "err", err)
		t.Emit("tas.fax", "tas", box, "Fax email to "+to+" failed: "+err.Error(), map[string]any{"id": r.ID})
		return
	}
	t.Emit("tas.fax", "tas", box, "Fax emailed to "+to, map[string]any{"id": r.ID})
}

func faxMail(from, to, box string, r FaxRecord, pdf []byte) []byte {
	boundary := "hyperion-" + sip.NewTag()
	sender := r.Remote
	if sender == "" {
		sender = "a withheld number"
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: Fax from %s (%d page%s)\r\nDate: %s\r\nMIME-Version: 1.0\r\n",
		from, to, sender, r.Pages, plural(r.Pages), time.Now().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Content-Type: multipart/mixed; boundary=%q\r\n\r\n", boundary)
	fmt.Fprintf(&b, "--%s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n", boundary)
	fmt.Fprintf(&b, "A fax of %d page%s arrived for %s from %s at %s.\r\n", r.Pages, plural(r.Pages), "+"+strings.TrimPrefix(box, "+"), sender, r.At.Format("2 January 2006 15:04"))
	if r.RemoteIdent != "" {
		fmt.Fprintf(&b, "The sending machine identified itself as %s.\r\n", r.RemoteIdent)
	}
	fmt.Fprintf(&b, "\r\n--%s\r\nContent-Type: application/pdf; name=\"fax-%s.pdf\"\r\nContent-Disposition: attachment; filename=\"fax-%s.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n", boundary, r.ID, r.ID)
	enc := base64.StdEncoding.EncodeToString(pdf)
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	b.WriteString(enc + "\r\n--" + boundary + "--\r\n")
	return b.Bytes()
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// sendMail delivers one message, with STARTTLS when the server offers it
// and a login when configured.
func sendMail(cfg config.FaxEmail, to string, msg []byte) error {
	host, _, err := net.SplitHostPort(cfg.SMTP)
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("tcp", cfg.SMTP, 10*time.Second)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	if cfg.Username != "" {
		pass := cfg.Password
		if cfg.PasswordFile != "" {
			b, err := os.ReadFile(cfg.PasswordFile)
			if err != nil {
				return err
			}
			pass = strings.TrimSpace(string(b))
		}
		if err := c.Auth(smtp.PlainAuth("", cfg.Username, pass, host)); err != nil {
			return err
		}
	}
	if err := c.Mail(addrOf(cfg.From)); err != nil {
		return err
	}
	if err := c.Rcpt(addrOf(to)); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// addrOf takes the address out of "Name <addr>".
func addrOf(s string) string {
	if i, j := strings.IndexByte(s, '<'), strings.IndexByte(s, '>'); i >= 0 && j > i {
		return s[i+1 : j]
	}
	return strings.TrimSpace(s)
}
