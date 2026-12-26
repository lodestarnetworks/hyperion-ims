package fax

import (
	"bytes"
	"image"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// whitePNG is a white picture of w by h pixels, as small as PNG makes it.
func whitePNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewGray(image.Rect(0, 0, w, h))
	for i := range img.Pix {
		img.Pix[i] = 255
	}
	var b bytes.Buffer
	if err := (&png.Encoder{CompressionLevel: png.BestCompression}).Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestPrepareNarrowPicture: a picture is scaled to the fax width, so a
// narrow one is magnified many times over: 1x100 pixels (a few dozen
// bytes) made 73 pages. Pictures under 200 pixels wide are refused
// (MSG-05).
func TestPrepareNarrowPicture(t *testing.T) {
	for _, tc := range []struct{ w, h int }{{1, 100}, {150, 2000}} {
		if n, err := Prepare(whitePNG(t, tc.w, tc.h), filepath.Join(t.TempDir(), "out.tif")); err == nil {
			t.Fatalf("a %dx%d picture made %d pages", tc.w, tc.h, n)
		}
	}
	// A4 at 100 dpi, and a narrow strip still wide enough: one page each.
	for _, tc := range []struct{ w, h int }{{827, 1169}, {200, 100}} {
		if n, err := Prepare(whitePNG(t, tc.w, tc.h), filepath.Join(t.TempDir(), "out.tif")); err != nil || n != 1 {
			t.Fatalf("a %dx%d picture: %d pages, %v", tc.w, tc.h, n, err)
		}
	}
}

// TestPrepareHugePicture: the size a picture declares is checked before
// it is decoded or anything is made for it. A 1x1,000,000 PNG of a few
// kilobytes asked for 3.6 TB of fax lines, and the process ran out of
// memory (MSG-05).
func TestPrepareHugePicture(t *testing.T) {
	for _, tc := range []struct{ w, h int }{{1, 1_000_000}, {200, 30000}, {8000, 8000}} {
		doc := whitePNG(t, tc.w, tc.h)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		n, err := Prepare(doc, filepath.Join(t.TempDir(), "out.tif"))
		runtime.ReadMemStats(&after)
		if err == nil {
			t.Fatalf("a %dx%d picture made %d pages", tc.w, tc.h, n)
		}
		if a := after.TotalAlloc - before.TotalAlloc; a > 1<<20 {
			t.Fatalf("a %dx%d picture: %d bytes allocated before it was refused", tc.w, tc.h, a)
		}
	}
}

// tiffPage is a white page of w by h dots at fax resolution.
func tiffPage(w, h int) Page {
	stride := (w + 7) / 8
	return Page{Width: w, Height: h, XRes: faxXRes, YRes: faxYRes, Stride: stride, Bits: make([]byte, stride*h)}
}

// TestPrepareTIFFBudget: a TIFF page is made a fax page like a picture is,
// within the same budget: one 8 dots wide and 40000 long would have been
// 8 million fax lines (MSG-05).
func TestPrepareTIFFBudget(t *testing.T) {
	if err := Available(); err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	in := filepath.Join(dir, "in.tif")
	for _, pages := range [][]Page{
		{tiffPage(8, 40000)},
		{tiffPage(faxWidth, 40000), tiffPage(faxWidth, 40000), tiffPage(faxWidth, 40000), tiffPage(faxWidth, 40000), tiffPage(faxWidth, 40000), tiffPage(faxWidth, 40000)},
	} {
		if err := WriteTIFF(in, pages); err != nil {
			t.Fatal(err)
		}
		doc, err := os.ReadFile(in)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := Prepare(doc, filepath.Join(dir, "out.tif")); err == nil {
			t.Fatalf("%d pages from a TIFF of %d", n, len(pages))
		}
	}
	// Standard pages pass through as they are.
	if err := WriteTIFF(in, []Page{tiffPage(faxWidth, a4Lines), tiffPage(faxWidth, a4Lines)}); err != nil {
		t.Fatal(err)
	}
	doc, _ := os.ReadFile(in)
	if n, err := Prepare(doc, filepath.Join(dir, "out.tif")); err != nil || n != 2 {
		t.Fatalf("%d pages, %v", n, err)
	}
}

// TestRasterLimits: reading a TIFF stops at a page or byte limit before
// the page past it is made, and a page's own size is checked from its
// header (MSG-05).
func TestRasterLimits(t *testing.T) {
	if err := Available(); err != nil {
		t.Skip(err)
	}
	in := filepath.Join(t.TempDir(), "in.tif")
	if err := WriteTIFF(in, []Page{tiffPage(faxWidth, 100), tiffPage(faxWidth, 100), tiffPage(faxWidth, 100)}); err != nil {
		t.Fatal(err)
	}
	page := int64(faxWidth / 8 * 100)
	for _, tc := range []struct {
		lim  rasterLimits
		read int
		ok   bool
	}{
		{rasterLimits{pages: 3, bytes: 3 * page}, 3, true},
		{rasterLimits{pages: 2, bytes: 3 * page}, 2, false},
		{rasterLimits{pages: 3, bytes: 3*page - 1}, 2, false},
	} {
		read := 0
		err := rasterEach(in, tc.lim, func(Page) error { read++; return nil })
		if (err == nil) != tc.ok || read != tc.read {
			t.Fatalf("%+v: read %d pages, %v", tc.lim, read, err)
		}
	}
	if pages, err := Raster(in); err != nil || len(pages) != 3 {
		t.Fatalf("Raster: %d pages, %v", len(pages), err)
	}
	// A page that says it is 10000x40000 (50 MB) with almost nothing in it.
	big := Page{Width: 10000, Height: 40000, XRes: faxXRes, YRes: faxYRes, Stride: 1250, Bits: make([]byte, 1250)}
	if err := WriteTIFF(in, []Page{big}); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := Raster(in)
	runtime.ReadMemStats(&after)
	if err == nil || after.TotalAlloc-before.TotalAlloc > 1<<20 {
		t.Fatalf("%v, %d bytes allocated", err, after.TotalAlloc-before.TotalAlloc)
	}
}

// TestPDFTimeout: pdftoppm is stopped when it takes too long over a
// document; it was waited for however long it took (MSG-05).
func TestPDFTimeout(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pdftoppm"), []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	defer func(d time.Duration) { pdfTimeout = d }(pdfTimeout)
	pdfTimeout = 300 * time.Millisecond
	start := time.Now()
	_, err := Prepare([]byte("%PDF-1.4 slow"), filepath.Join(t.TempDir(), "out.tif"))
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
}

// TestPDFLimits: pdftoppm renders at most 100 pages, each cropped, within
// an address-space limit (MSG-05).
func TestPDFLimits(t *testing.T) {
	dir := t.TempDir()
	rec := filepath.Join(dir, "rec")
	script := "#!/bin/sh\necho \"$(ulimit -v) $*\" > " + rec + "\n"
	if err := os.WriteFile(filepath.Join(dir, "pdftoppm"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if _, err := Prepare([]byte("%PDF-1.4 empty"), filepath.Join(t.TempDir(), "out.tif")); err == nil {
		t.Fatal("pages from nothing")
	}
	b, err := os.ReadFile(rec)
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	for _, want := range []string{"1048576 -png -mono", " -l 100 ", " -x 0 -y 0 -W 4096 -H 8192 "} {
		if !strings.Contains(got, want) {
			t.Fatalf("pdftoppm ran as %q, without %q", got, want)
		}
	}
}

// TestPreparePDF: a PDF is rendered by pdftoppm, within its limits, to as
// many fax pages as it has.
func TestPreparePDF(t *testing.T) {
	if _, err := exec.LookPath("pdftoppm"); err != nil {
		t.Skip("no pdftoppm")
	}
	page := tiffPage(faxWidth, a4Lines)
	for y := 100; y < 300; y++ {
		for x := 20; x < 40; x++ {
			page.Bits[y*page.Stride+x] = 0xFF
		}
	}
	var pdf bytes.Buffer
	if err := WritePDF(&pdf, []Page{page, page}); err != nil {
		t.Fatal(err)
	}
	if n, err := Prepare(pdf.Bytes(), filepath.Join(t.TempDir(), "out.tif")); err != nil || n != 2 {
		t.Fatalf("%d pages, %v", n, err)
	}
}
