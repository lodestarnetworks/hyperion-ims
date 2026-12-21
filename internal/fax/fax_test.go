package fax

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
)

// testPage is a 1728-dot page with stripes and blocks.
func testPage(lines int) Page {
	p := Page{Width: faxWidth, Height: lines, XRes: faxXRes, YRes: faxYRes, Stride: faxWidth / 8}
	p.Bits = make([]byte, p.Stride*lines)
	for y := 0; y < lines; y++ {
		for x := 0; x < faxWidth; x++ {
			black := (y/20)%2 == 0 && (x/40)%3 == 0 || (x > 600 && x < 900 && y > 100 && y < 200)
			if black {
				p.Bits[y*p.Stride+x/8] |= 0x80 >> (x % 8)
			}
		}
	}
	return p
}

// same compares a sent page with a received one, below the page header
// line the sender adds.
func same(a, b Page) float64 {
	if a.Width != b.Width || b.Height < a.Height {
		return 0
	}
	top := (b.Height - a.Height) * b.Stride
	diff := 0
	for i := range a.Bits {
		x := a.Bits[i] ^ b.Bits[top+i]
		for ; x != 0; x &= x - 1 {
			diff++
		}
	}
	return 1 - float64(diff)/float64(a.Width*a.Height)
}

func pair(t *testing.T, srv *mrf.Server) (*mrf.Endpoint, *mrf.Endpoint) {
	a, err := srv.NewEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	b, err := srv.NewEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	a.Prefer("PCMA", "PCMU")
	b.Prefer("PCMA", "PCMU")
	ans, err := b.Answer(a.Offer())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Accept(ans); err != nil {
		t.Fatal(err)
	}
	if a.Codec() != "PCMA" {
		t.Fatalf("codec %s", a.Codec())
	}
	return a, b
}

func transfer(t *testing.T, srv *mrf.Server, t38 bool, ecm bool) {
	dir := t.TempDir()
	tx, rx := filepath.Join(dir, "tx.tif"), filepath.Join(dir, "rx.tif")
	sent := testPage(600)
	if err := WriteTIFF(tx, []Page{sent, testPage(300)}); err != nil {
		t.Fatal(err)
	}
	a, b := pair(t, srv)
	snd, err := Start(a, true, Options{Ident: "+441234567890", Header: "Hyperion test", TxFile: tx, ECM: ecm})
	if err != nil {
		t.Fatal(err)
	}
	rcv, err := Start(b, false, Options{Ident: "+449876543210", RxFile: rx, ECM: ecm})
	if err != nil {
		t.Fatal(err)
	}
	if t38 {
		at := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(a.Port()))
		bt := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(b.Port()))
		if err := snd.SwitchT38(bt, DefaultT38()); err != nil {
			t.Fatal(err)
		}
		if err := rcv.SwitchT38(at, DefaultT38()); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	for _, s := range []*Session{snd, rcv} {
		select {
		case <-s.Done():
		case <-time.After(150 * time.Second):
			t.Fatalf("no end after %v", time.Since(start))
		}
	}
	rs, rr := snd.Result(), rcv.Result()
	t.Logf("t38=%v ecm=%v: %v; sender %+v; receiver %+v", t38, ecm, time.Since(start).Round(time.Millisecond), rs, rr)
	if !rs.OK || !rr.OK || rs.Pages != 2 || rr.Pages != 2 || rr.T38 != t38 {
		t.Fatalf("sender %+v receiver %+v", rs, rr)
	}
	if rr.RemoteIdent != "+441234567890" {
		t.Fatalf("remote ident %q", rr.RemoteIdent)
	}
	pages, err := Raster(rx)
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 2 {
		t.Fatalf("%d pages received", len(pages))
	}
	if s := same(sent, pages[0]); s < 0.99 {
		t.Fatalf("page 1 differs: %.3f alike (%dx%d)", s, pages[0].Width, pages[0].Height)
	}
	var pdf bytes.Buffer
	if err := WritePDF(&pdf, pages); err != nil || !bytes.HasPrefix(pdf.Bytes(), []byte("%PDF-1.4")) || pdf.Len() < 500 {
		t.Fatalf("PDF: %v (%d bytes)", err, pdf.Len())
	}
}

// TestFax sends two pages from one fax terminal to another, over G.711
// audio (V.17/V.29 modems) and over T.38 with UDPTL redundancy, with and
// without error correction, and compares what arrived.
func TestFax(t *testing.T) {
	if err := Available(); err != nil {
		t.Skip(err)
	}
	srv, err := mrf.NewServer("127.0.0.1", "", 29400, 29499)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("audio", func(t *testing.T) { transfer(t, srv, false, false) })
	t.Run("t38", func(t *testing.T) { transfer(t, srv, true, false) })
	t.Run("t38-ecm", func(t *testing.T) { transfer(t, srv, true, true) })
}

// A T.38 tick can deliver a phase E code and then report that the
// terminal stopped. Delay cleanup until both events have happened.
func TestT38CompletionOrder(t *testing.T) {
	const stopped = "the T.38 session ended"
	for _, code := range []int{0, 1} {
		s := &Session{ep: &mrf.Endpoint{}, done: make(chan struct{}), t38: true}
		s.mu.Lock()
		s.phaseE(code)
		if !s.ended.Load() {
			s.mu.Unlock()
			t.Fatalf("phase E code %d was not claimed before the callback returned", code)
		}
		s.finish(-1, stopped)
		s.mu.Unlock()

		select {
		case <-s.Done():
		case <-time.After(2 * time.Second):
			t.Fatalf("cleanup stalled after phase E code %d", code)
		}
		if got := s.Result(); got.Code != code || got.OK != (code == 0) || !got.T38 {
			t.Fatalf("phase E code %d replaced: %+v", code, got)
		}
	}

	// No phase E at shutdown is still a failure. A late callback cannot
	// turn an already abandoned transfer into a success.
	s := &Session{ep: &mrf.Endpoint{}, done: make(chan struct{}), t38: true}
	s.finish(-1, stopped)
	s.phaseE(0)
	if got := s.Result(); got.OK || got.Code != -1 || got.Error != stopped {
		t.Fatalf("terminal shutdown lost: %+v", got)
	}
}

// TestUDPTLRecovery: lost datagrams come back from the next one's
// redundancy, in order; duplicates are dropped.
func TestUDPTLRecovery(t *testing.T) {
	tx, rx := newUDPTL(3, 400), newUDPTL(3, 400)
	var pkts [][]byte
	for i := 0; i < 6; i++ {
		pkts = append(pkts, tx.pack([]byte{byte(i), 0xAA, byte(i)}))
	}
	var got []int
	for _, i := range []int{0, 1, 4, 4, 5} { // 2 and 3 lost, 4 twice
		ifps, err := rx.unpack(pkts[i])
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range ifps {
			if int(p.seq) != int(p.data[0]) {
				t.Fatalf("seq %d carries %d", p.seq, p.data[0])
			}
			got = append(got, int(p.seq))
		}
	}
	want := []int{0, 1, 2, 3, 4, 5}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v", got)
		}
	}
}

// TestPrepare: a picture becomes A4 fax pages in a TIFF spandsp accepts.
func TestPrepare(t *testing.T) {
	img := image.NewGray(image.Rect(0, 0, 850, 1200))
	for y := 0; y < 1200; y++ {
		for x := 0; x < 850; x++ {
			v := uint8(255)
			if x > 100 && x < 300 && y > 100 && y < 300 {
				v = 0
			}
			img.SetGray(x, y, color.Gray{v})
		}
	}
	var b bytes.Buffer
	_ = png.Encode(&b, img)
	out := filepath.Join(t.TempDir(), "doc.tif")
	n, err := Prepare(b.Bytes(), out)
	if err != nil || n != 1 {
		t.Fatalf("prepare: %d %v", n, err)
	}
	if err := Available(); err != nil {
		return
	}
	pages, err := Raster(out)
	if err != nil || len(pages) != 1 || pages[0].Width != faxWidth {
		t.Fatalf("raster: %v %+v", err, len(pages))
	}
	// 1200 rows at 850 wide is about 2364 fax lines: one A4 page cut.
	if h := pages[0].Height; h < 2000 || h > a4Lines {
		t.Fatalf("height %d", h)
	}
	if _, err := Prepare([]byte("%PDF-1.4 nothing"), out); err == nil {
		if _, lerr := os.Stat("/usr/bin/pdftoppm"); lerr != nil {
			t.Fatal("a PDF was accepted without pdftoppm")
		}
	}
}
