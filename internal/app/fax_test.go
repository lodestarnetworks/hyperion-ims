package app

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"image/png"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/fax"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// faxDoc is an A4 picture with a few blocks.
func faxDoc(t *testing.T) image.Image {
	img := image.NewGray(image.Rect(0, 0, 850, 1200))
	for y := 0; y < 1200; y++ {
		for x := 0; x < 850; x++ {
			v := uint8(255)
			if (y/40)%4 == 0 && x > 80 && x < 770 || x > 300 && x < 500 && y > 500 && y < 700 {
				v = 0
			}
			img.SetGray(x, y, color.Gray{v})
		}
	}
	return img
}

// faxMachine is a test fax machine behind a handset UA: spandsp on its
// own media endpoint, switching to T.38 when asked.
type faxMachine struct {
	ep    *mrf.Endpoint
	mu    sync.Mutex
	sess  *fax.Session
	ready chan struct{}
	t38   []byte // our answer once T.38 was offered
}

func newFaxMachine(t *testing.T, u *ua.UA, srv *mrf.Server) *faxMachine {
	ep, err := srv.NewEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ep.Close)
	ep.Prefer("PCMA", "PCMU")
	m := &faxMachine{ep: ep, ready: make(chan struct{})}
	u.MediaSDP = func(int) []byte {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.t38 != nil {
			return m.t38
		}
		return ep.Offer()
	}
	u.SetOnReinvite(func(msg *sip.Message) {
		s, err := sdp.Parse(msg.Body)
		if err != nil {
			return
		}
		im := fax.ImageMedia(s)
		if im == nil {
			return
		}
		<-m.ready
		addr, _ := s.Addr(im)
		p := fax.ParseT38(im).Answer(fax.DefaultT38())
		m.mu.Lock()
		m.t38 = ep.SessionSDP(p.MediaSection(ep.Port(), ""))
		sess := m.sess
		m.mu.Unlock()
		if err := sess.SwitchT38(netip.AddrPortFrom(addr, uint16(im.Port)), p); err != nil {
			t.Errorf("switch to T.38: %v", err)
		}
	})
	return m
}

func (m *faxMachine) start(t *testing.T, calling bool, o fax.Options) {
	s, err := fax.Start(m.ep, calling, o)
	if err != nil {
		t.Errorf("fax start: %v", err)
		return
	}
	m.mu.Lock()
	m.sess = s
	m.mu.Unlock()
	close(m.ready)
}

func (m *faxMachine) wait(t *testing.T) fax.Result {
	t.Helper()
	select {
	case <-m.sess.Done():
	case <-time.After(120 * time.Second):
		t.Fatal("the fax machine did not finish")
	}
	return m.sess.Result()
}

func waitFax(t *testing.T, a *App, box, status string) tas.FaxRecord {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		for _, r := range a.T.Faxes.List(box) {
			if r.Status == status {
				return r
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s fax in %s's box: %+v", status, box, a.T.Faxes.List(box))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func startFaxTAS(t *testing.T) (*App, func(imsi string) (*ua.UA, *net.UDPConn), *mrf.Server) {
	t.Helper()
	if err := fax.Available(); err != nil {
		t.Skip(err)
	}
	a, newUE := startTAS(t, func(cfg *config.Config) { cfg.TAS.Fax.Enabled = true })
	srv, err := mrf.NewServer("127.0.0.1", "", 29600, 29699)
	if err != nil {
		t.Fatal(err)
	}
	return a, newUE, srv
}

// TestTASFaxNumber: Bob's number is a fax number. Alice's fax machine
// calls on G.711; the TAS answers, asks for T.38 and receives two pages
// into Bob's fax box, shown as PDF.
func TestTASFaxNumber(t *testing.T) {
	a, newUE, srv := startFaxTAS(t)
	alice, _ := newUE("001010000000001")
	newUE("001010000000002")
	setServices(t, a, bobPhone, func(s *tas.Services) { s.Fax.Receive = true })
	m := newFaxMachine(t, alice, srv)
	doc := filepath.Join(t.TempDir(), "doc.tif")
	pages := append(fax.FromImage(faxDoc(t)), fax.FromImage(faxDoc(t))...)
	if err := fax.WriteTIFF(doc, pages); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	dlg, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	if err := m.ep.Accept(res.Body); err != nil {
		t.Fatal(err)
	}
	m.start(t, true, fax.Options{Ident: "+" + alicePhone, TxFile: doc})
	r := m.wait(t)
	if !r.OK || r.Pages != 2 || !r.T38 {
		t.Fatalf("sending machine: %+v", r)
	}
	rec := waitFax(t, a, bobPhone, "received")
	if rec.Pages != 2 || !rec.T38 || !rec.New || rec.Remote != "+"+alicePhone || rec.RemoteIdent != "+"+alicePhone {
		t.Fatalf("fax record %+v", rec)
	}
	pdf, err := a.T.Faxes.PDF(bobPhone, rec.ID)
	if err != nil || !bytes.HasPrefix(pdf, []byte("%PDF")) || bytes.Count(pdf, []byte("/Type /Page ")) != 2 {
		t.Fatalf("PDF: %v (%d bytes)", err, len(pdf))
	}
	_, _ = alice.Hangup(ctx, dlg)
}

// TestTASFaxOnVoicemail: a fax machine reaches Bob's voicemail; the
// calling tone is heard and the fax lands in Bob's fax box instead of a
// message.
func TestTASFaxOnVoicemail(t *testing.T) {
	a, newUE, srv := startFaxTAS(t)
	alice, _ := newUE("001010000000001")
	newUE("001010000000002")
	setServices(t, a, bobPhone, func(s *tas.Services) { s.Forwarding.Unconditional = "voicemail" })
	m := newFaxMachine(t, alice, srv)
	doc := filepath.Join(t.TempDir(), "doc.tif")
	if err := fax.WriteTIFF(doc, fax.FromImage(faxDoc(t))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	_, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	if err := m.ep.Accept(res.Body); err != nil {
		t.Fatal(err)
	}
	m.start(t, true, fax.Options{Ident: "+" + alicePhone, TxFile: doc})
	if r := m.wait(t); !r.OK || r.Pages != 1 {
		t.Fatalf("sending machine: %+v", r)
	}
	if rec := waitFax(t, a, bobPhone, "received"); rec.Pages != 1 {
		t.Fatalf("fax record %+v", rec)
	}
	if msgs := a.T.Boxes.List(bobPhone); len(msgs) != 0 {
		t.Fatalf("a voicemail message was left: %+v", msgs)
	}
}

// TestTASFaxSend: Bob sends a picture to Carol's fax machine from the API
// side; the TAS calls, moves the call to T.38 and the record says sent.
func TestTASFaxSend(t *testing.T) {
	a, newUE, srv := startFaxTAS(t)
	newUE("001010000000002")
	carol, _ := newUE("001010000000003")
	m := newFaxMachine(t, carol, srv)
	rx := filepath.Join(t.TempDir(), "rx.tif")
	carol.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		ans, err := m.ep.Answer(inv.Body)
		if err != nil {
			return 488, nil
		}
		go m.start(t, false, fax.Options{Ident: "+" + carolPhone, RxFile: rx})
		return 200, ans
	})
	var png1 bytes.Buffer
	_ = png.Encode(&png1, faxDoc(t))
	rec, err := a.T.SendFax(bobPhone, "+"+carolPhone, png1.Bytes())
	if err != nil || rec.Status != "queued" || rec.Pages != 1 {
		t.Fatalf("send: %v %+v", err, rec)
	}
	sent := waitFaxSlow(t, a, bobPhone, "sent", 120*time.Second)
	if !sent.T38 || sent.RemoteIdent != "+"+carolPhone {
		t.Fatalf("sent record %+v", sent)
	}
	if r := m.wait(t); !r.OK || r.Pages != 1 {
		t.Fatalf("receiving machine: %+v", r)
	}
	if pages, err := fax.Raster(rx); err != nil || len(pages) != 1 {
		t.Fatalf("received document: %v %d", err, len(pages))
	}
}

func waitFaxSlow(t *testing.T, a *App, box, status string, d time.Duration) tas.FaxRecord {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		for _, r := range a.T.Faxes.List(box) {
			if r.Status == status {
				return r
			}
			if r.Status == "failed" {
				t.Fatalf("fax failed: %+v", r)
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("no %s fax: %+v", status, a.T.Faxes.List(box))
	return tas.FaxRecord{}
}
