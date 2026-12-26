package fax

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/gif"  // uploads
	_ "image/jpeg" // uploads
	_ "image/png"  // uploads
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Page is one fax page as a bitmap: Stride bytes per row, most
// significant bit first, 1 for black.
type Page struct {
	Width, Height int
	XRes, YRes    float64 // dots per inch
	Stride        int
	Bits          []byte
}

// Fax page geometry: A4 width at 204 dpi, fine resolution.
const (
	faxWidth = 1728
	faxXRes  = 204
	faxYRes  = 196
	a4Lines  = 2292 // 297 mm at 196 lines per inch
)

// ---------------------------------------------------------------- TIFF

// WriteTIFF writes pages as an uncompressed bilevel TIFF that spandsp can
// send (MinIsWhite, resolution in dots per inch).
func WriteTIFF(path string, pages []Page) error {
	if len(pages) == 0 {
		return errors.New("fax: no pages")
	}
	var b bytes.Buffer
	b.Write([]byte{'I', 'I', 42, 0, 0, 0, 0, 0}) // little endian; first IFD set below
	le := binary.LittleEndian
	type entry struct {
		tag, typ uint16
		count    uint32
		value    uint32
	}
	prevNext := 4 // where the offset of the next IFD goes
	for i, p := range pages {
		// Image data, then the two resolutions (RATIONAL), then the IFD.
		dataOff := b.Len()
		b.Write(p.Bits)
		if b.Len()%2 == 1 {
			b.WriteByte(0)
		}
		xOff := b.Len()
		binary.Write(&b, le, [2]uint32{uint32(p.XRes + 0.5), 1})
		yOff := b.Len()
		binary.Write(&b, le, [2]uint32{uint32(p.YRes + 0.5), 1})
		ifd := b.Len()
		buf := b.Bytes()
		le.PutUint32(buf[prevNext:], uint32(ifd))
		entries := []entry{
			{254, 4, 1, 2},                                  // NewSubfileType: page
			{256, 4, 1, uint32(p.Width)},                    // ImageWidth
			{257, 4, 1, uint32(p.Height)},                   // ImageLength
			{258, 3, 1, 1},                                  // BitsPerSample
			{259, 3, 1, 1},                                  // Compression: none
			{262, 3, 1, 0},                                  // Photometric: MinIsWhite
			{266, 3, 1, 1},                                  // FillOrder: MSB first
			{273, 4, 1, uint32(dataOff)},                    // StripOffsets
			{277, 3, 1, 1},                                  // SamplesPerPixel
			{278, 4, 1, uint32(p.Height)},                   // RowsPerStrip
			{279, 4, 1, uint32(len(p.Bits))},                // StripByteCounts
			{282, 5, 1, uint32(xOff)},                       // XResolution
			{283, 5, 1, uint32(yOff)},                       // YResolution
			{284, 3, 1, 1},                                  // PlanarConfiguration
			{296, 3, 1, 2},                                  // ResolutionUnit: inch
			{297, 3, 2, uint32(i) | uint32(len(pages))<<16}, // PageNumber
		}
		binary.Write(&b, le, uint16(len(entries)))
		for _, e := range entries {
			binary.Write(&b, le, e.tag)
			binary.Write(&b, le, e.typ)
			binary.Write(&b, le, e.count)
			if e.typ == 3 && e.count == 1 {
				binary.Write(&b, le, [2]uint16{uint16(e.value), 0})
			} else {
				binary.Write(&b, le, e.value)
			}
		}
		prevNext = b.Len()
		binary.Write(&b, le, uint32(0))
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b.Bytes(), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ---------------------------------------------------------------- PDF

// WritePDF renders pages as a PDF, each page its real size.
func WritePDF(w io.Writer, pages []Page) error {
	if len(pages) == 0 {
		return errors.New("fax: no pages")
	}
	var out bytes.Buffer
	var offsets []int
	obj := func(body string, stream []byte) int {
		offsets = append(offsets, out.Len())
		n := len(offsets)
		fmt.Fprintf(&out, "%d 0 obj\n%s", n, body)
		if stream != nil {
			out.WriteString("\nstream\n")
			out.Write(stream)
			out.WriteString("\nendstream")
		}
		out.WriteString("\nendobj\n")
		return n
	}
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	// Objects 1 and 2 are the catalog and the page tree; pages follow.
	obj("<< /Type /Catalog /Pages 2 0 R >>", nil)
	offsets = append(offsets, 0) // the page tree, written last
	var kids []string
	for _, p := range pages {
		var z bytes.Buffer
		zw, _ := zlib.NewWriterLevel(&z, zlib.BestCompression)
		_, _ = zw.Write(p.Bits)
		_ = zw.Close()
		img := obj(fmt.Sprintf("<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceGray /BitsPerComponent 1 /Decode [1 0] /Filter /FlateDecode /Length %d >>",
			p.Width, p.Height, z.Len()), z.Bytes())
		xr, yr := p.XRes, p.YRes
		if xr <= 0 {
			xr = faxXRes
		}
		if yr <= 0 {
			yr = faxYRes
		}
		wpt, hpt := float64(p.Width)*72/xr, float64(p.Height)*72/yr
		content := fmt.Sprintf("q %.2f 0 0 %.2f 0 0 cm /Im Do Q", wpt, hpt)
		c := obj(fmt.Sprintf("<< /Length %d >>", len(content)), []byte(content))
		pg := obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /XObject << /Im %d 0 R >> >> /Contents %d 0 R >>",
			wpt, hpt, img, c), nil)
		kids = append(kids, fmt.Sprintf("%d 0 R", pg))
	}
	offsets[1] = out.Len()
	fmt.Fprintf(&out, "2 0 obj\n<< /Type /Pages /Kids [%s] /Count %d >>\nendobj\n", strings.Join(kids, " "), len(kids))
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, o := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xref)
	_, err := w.Write(out.Bytes())
	return err
}

// ---------------------------------------------------------------- documents to send

// What a document to send may cost. A picture is judged by its header
// before it is decoded, and no bitmap is made for more fax lines than
// maxPages A4 pages hold.
const (
	maxPages = 100
	maxRows  = maxPages * a4Lines
	// minWidth: a narrower picture is magnified more than eightfold to the
	// fax width, so that a few bytes of PNG made thousands of fax lines.
	minWidth = 200
	// maxSide and maxPixels bound a picture's size, maxDecoded the memory
	// decoding it takes.
	maxSide    = 40000
	maxPixels  = 32 << 20
	maxDecoded = 192 << 20
	// maxPageBytes bounds one TIFF page's bitmap.
	maxPageBytes = 16 << 20
)

var errTooLong = fmt.Errorf("fax: more than %d pages", maxPages)

// faxRows is how many fax lines a picture of sw by sh square pixels makes
// at the fax width, squeezing a nearly A4 one to one page.
func faxRows(sw, sh int) int64 {
	scale := float64(faxWidth) / float64(sw)
	f := float64(sh) * scale * faxYRes / faxXRes
	if f >= 1<<40 {
		return 1 << 40
	}
	rows := max(int64(f), 1)
	if rows > a4Lines && rows <= a4Lines*106/100 {
		// An A4 (or nearly A4) picture: one page, squeezed a little.
		rows = a4Lines
	}
	return rows
}

// FromImage turns a picture into A4 fax pages: scaled to the fax width,
// thresholded to black and white, cut into A4 lengths. A picture that
// would make more than 100 pages makes none.
func FromImage(img image.Image) []Page {
	pages, _ := fromImage(img, maxRows)
	return pages
}

// fromImage is FromImage for a picture that may make at most budget fax
// lines, which is checked before any bitmap is made.
func fromImage(img image.Image, budget int64) ([]Page, error) {
	bnd := img.Bounds()
	sw, sh := bnd.Dx(), bnd.Dy()
	if sw <= 0 || sh <= 0 {
		return nil, nil
	}
	n := faxRows(sw, sh)
	if n > budget {
		return nil, errTooLong
	}
	rows := int(n)
	scale := float64(faxWidth) / float64(sw)
	// Luminance of each source pixel, sampled at each fax dot.
	stride := (faxWidth + 7) / 8
	var pages []Page
	for top := 0; top < rows; top += a4Lines {
		h := min(a4Lines, rows-top)
		bits := make([]byte, stride*h)
		for y := 0; y < h; y++ {
			sy := bnd.Min.Y + int(float64(top+y)*float64(sh)/float64(rows))
			for x := 0; x < faxWidth; x++ {
				sx := bnd.Min.X + int(float64(x)/scale)
				g := color.GrayModel.Convert(img.At(sx, sy)).(color.Gray)
				if g.Y < 128 {
					bits[y*stride+x/8] |= 0x80 >> (x % 8)
				}
			}
		}
		pages = append(pages, Page{Width: faxWidth, Height: h, XRes: faxXRes, YRes: faxYRes, Stride: stride, Bits: bits})
	}
	return pages, nil
}

// checkPicture refuses, from its header, a picture that would take too
// much memory to decode or make too many pages.
func checkPicture(format string, c image.Config) error {
	w, h := c.Width, c.Height
	switch {
	case w <= 0 || h <= 0:
		return errors.New("fax: the picture is empty")
	case w < minWidth:
		return fmt.Errorf("fax: the picture is %d pixels wide; it needs at least %d", w, minWidth)
	case w > maxSide || h > maxSide || int64(w)*int64(h) > maxPixels ||
		int64(w)*int64(h)*decodeCost(format, c.ColorModel) > maxDecoded:
		return fmt.Errorf("fax: the picture (%dx%d) is too large; scale it to about %d pixels wide", w, h, faxWidth)
	case faxRows(w, h) > maxRows:
		return errTooLong
	}
	return nil
}

// decodeCost is about how many bytes decoding takes per pixel: the image,
// and for a JPEG (which may be progressive) 4 bytes for each coefficient
// of each component as well.
func decodeCost(format string, m color.Model) int64 {
	per, comps := int64(8), int64(4)
	switch m {
	case color.GrayModel, color.AlphaModel:
		per, comps = 1, 1
	case color.Gray16Model, color.Alpha16Model:
		per, comps = 2, 1
	case color.YCbCrModel:
		per, comps = 3, 3
	case color.RGBAModel, color.NRGBAModel, color.CMYKModel:
		per = 4
	default:
		if _, ok := m.(color.Palette); ok {
			per = 1
		}
	}
	if format == "jpeg" {
		per += 4 * comps
	}
	return per
}

// rasterLimits bounds what reading a TIFF may take: pages, and bitmap
// bytes over all of them (each page also within maxPageBytes).
type rasterLimits struct {
	pages int
	bytes int64
}

// receivedLimits bound a received fax read whole (to make its PDF).
var receivedLimits = rasterLimits{pages: 500, bytes: 128 << 20}

// Raster reads every page of a bilevel TIFF (any compression libtiff
// knows, such as the T.4/T.6 of received faxes) into bitmaps with 1 for
// black, up to 500 pages and 128 MiB of bitmaps.
func Raster(path string) ([]Page, error) {
	var pages []Page
	if err := rasterEach(path, receivedLimits, func(p Page) error {
		pages = append(pages, p)
		return nil
	}); err != nil {
		return nil, err
	}
	return pages, nil
}

// ErrNoPDF is returned for a PDF when pdftoppm (poppler-utils) is not
// installed.
var ErrNoPDF = errors.New("fax: sending PDF documents needs pdftoppm (install poppler-utils); send TIFF, PNG or JPEG instead")

// Prepare turns a document (PDF, TIFF, PNG, JPEG or GIF) into the TIFF
// file spandsp sends, and returns its page count.
func Prepare(doc []byte, outTIFF string) (int, error) {
	var pages []Page
	var rows int64
	// add takes a source page's fax pages, while the document stays
	// within maxPages pages.
	add := func(p []Page, err error) error {
		if err != nil {
			return err
		}
		for _, pg := range p {
			rows += int64(pg.Height)
		}
		pages = append(pages, p...)
		if len(pages) > maxPages || rows > maxRows {
			return errTooLong
		}
		return nil
	}
	switch {
	case bytes.HasPrefix(doc, []byte("%PDF")):
		if err := pdfPages(doc, filepath.Dir(outTIFF), func(img image.Image) error {
			// Rendered at fax resolution: scale only the width to 1728.
			return add(fromImage(stretch{img}, maxRows-rows))
		}); err != nil {
			return 0, err
		}
	case bytes.HasPrefix(doc, []byte("II*\x00")) || bytes.HasPrefix(doc, []byte("MM\x00*")):
		tmp := outTIFF + ".in.tif"
		if err := os.WriteFile(tmp, doc, 0o640); err != nil {
			return 0, err
		}
		defer os.Remove(tmp)
		if err := rasterEach(tmp, rasterLimits{pages: maxPages, bytes: maxPages * maxPageBytes}, func(p Page) error {
			return add(refit(p, maxRows-rows))
		}); err != nil {
			return 0, err
		}
	default:
		c, format, err := image.DecodeConfig(bytes.NewReader(doc))
		if err != nil {
			return 0, errors.New("fax: the document is not a PDF, TIFF, PNG, JPEG or GIF")
		}
		if err := checkPicture(format, c); err != nil {
			return 0, err
		}
		img, _, err := image.Decode(bytes.NewReader(doc))
		if err != nil {
			return 0, errors.New("fax: the document is not a PDF, TIFF, PNG, JPEG or GIF")
		}
		if err := add(fromImage(img, maxRows)); err != nil {
			return 0, err
		}
	}
	if len(pages) == 0 {
		return 0, errors.New("fax: the document has no pages")
	}
	return len(pages), WriteTIFF(outTIFF, pages)
}

// refit makes a TIFF page a standard fax page (1728 dots at 204 dpi), of
// at most budget fax lines.
func refit(p Page, budget int64) ([]Page, error) {
	if p.Width == faxWidth && (p.YRes == faxYRes || p.YRes == 98) {
		if int64(p.Height) > budget {
			return nil, errTooLong
		}
		return []Page{p}, nil
	}
	return fromImage(bitmapImage{p}, budget)
}

// bitmapImage shows a Page as an image (for rescaling).
type bitmapImage struct{ p Page }

func (b bitmapImage) ColorModel() color.Model { return color.GrayModel }
func (b bitmapImage) Bounds() image.Rectangle {
	// Square the dots so the page keeps its proportions.
	return image.Rect(0, 0, b.p.Width, b.p.Height)
}
func (b bitmapImage) At(x, y int) color.Color {
	if b.p.Bits[y*b.p.Stride+x/8]&(0x80>>(x%8)) != 0 {
		return color.Gray{0}
	}
	return color.Gray{255}
}

// pdfTimeout bounds how long pdftoppm may take over a document.
var pdfTimeout = 2 * time.Minute

// A rendered page is cropped to pdfMaxWidth by pdfMaxHeight dots (20 by
// 41 inches at fax resolution): what pdftoppm allocates follows the size
// a page declares. pdfMemory bounds its address space.
const (
	pdfMaxWidth  = 4096
	pdfMaxHeight = 8192
	pdfMemory    = 1 << 30
)

// pdfPages renders the first maxPages pages of a PDF with pdftoppm at fax
// resolution and gives each to page, in order.
func pdfPages(doc []byte, dir string, page func(image.Image) error) error {
	tool, err := exec.LookPath("pdftoppm")
	if err != nil {
		return ErrNoPDF
	}
	work, err := os.MkdirTemp(dir, "pdf-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	in := filepath.Join(work, "in.pdf")
	if err := os.WriteFile(in, doc, 0o600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), pdfTimeout)
	defer cancel()
	name, args := tool, []string{"-png", "-mono", "-rx", "204", "-ry", "196", "-l", strconv.Itoa(maxPages),
		"-x", "0", "-y", "0", "-W", strconv.Itoa(pdfMaxWidth), "-H", strconv.Itoa(pdfMaxHeight), in, filepath.Join(work, "p")}
	if sh, err := exec.LookPath("sh"); err == nil {
		// The shell sets the limit (in KiB) and becomes pdftoppm.
		name, args = sh, append([]string{"-c", `ulimit -v "$1" 2>/dev/null; shift; exec "$@"`, "sh", strconv.Itoa(pdfMemory >> 10), tool}, args...)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second
	if out, err := cmd.CombinedOutput(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("fax: pdftoppm took more than %v over the document", pdfTimeout)
		}
		return fmt.Errorf("fax: pdftoppm: %v %s", err, strings.TrimSpace(string(out)))
	}
	names, _ := filepath.Glob(filepath.Join(work, "p-*.png"))
	sort.Strings(names)
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			return err
		}
		c, format, err := image.DecodeConfig(bytes.NewReader(b))
		if err != nil {
			return err
		}
		if c.Width <= 0 || c.Height <= 0 || c.Width > maxSide || c.Height > maxSide ||
			int64(c.Width)*int64(c.Height)*decodeCost(format, c.ColorModel) > maxDecoded {
			return fmt.Errorf("fax: a PDF page rendered at %dx%d", c.Width, c.Height)
		}
		img, _, err := image.Decode(bytes.NewReader(b))
		if err != nil {
			return err
		}
		if err := page(img); err != nil {
			return err
		}
	}
	return nil
}

// stretch presents an image rendered at 204x196 dpi as square-dot pixels
// so FromImage keeps the page length.
type stretch struct{ image.Image }

func (s stretch) Bounds() image.Rectangle {
	b := s.Image.Bounds()
	return image.Rect(0, 0, b.Dx(), b.Dy()*faxXRes/faxYRes)
}
func (s stretch) At(x, y int) color.Color {
	b := s.Image.Bounds()
	return s.Image.At(b.Min.X+x, b.Min.Y+y*faxYRes/faxXRes)
}
