package media

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/fax"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
)

// TestRelayCarriesT38: a fax between two of this server's own fax
// sessions over T.38, through the relay. Their UDPTL (with redundancy)
// passes the framing check whole, and the page arrives.
func TestRelayCarriesT38(t *testing.T) {
	if testing.Short() {
		t.Skip("a fax takes about 20 seconds")
	}
	if err := fax.Available(); err != nil {
		t.Skipf("no fax engine here: %v", err)
	}
	r := relay(t)
	srv, err := mrf.NewServer("127.0.0.1", "", 46400, 46419)
	if err != nil {
		t.Fatal(err)
	}
	a, err := srv.NewEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := srv.NewEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	image := func(port int) []byte {
		return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"+
			"m=image %d udptl t38\r\na=T38FaxVersion:0\r\na=T38FaxRateManagement:transferredTCF\r\na=T38FaxUdpEC:t38UDPRedundancy\r\n", port))
	}
	ctx := context.Background()
	defer r.Delete(ctx, "fax")
	offer, err := r.Offer(ctx, SDP{Key: "fax", FromCaller: true, Body: image(a.Port())})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := r.Answer(ctx, SDP{Key: "fax", Body: image(b.Port())})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tx, rx := filepath.Join(dir, "tx.tif"), filepath.Join(dir, "rx.tif")
	page := fax.Page{Width: 1728, Height: 200, XRes: 204, YRes: 196, Stride: 216, Bits: make([]byte, 216*200)}
	for y := 0; y < page.Height; y += 8 {
		for x := 0; x < page.Stride; x += 3 {
			page.Bits[y*page.Stride+x] = 0xF0
		}
	}
	if err := fax.WriteTIFF(tx, []fax.Page{page}); err != nil {
		t.Fatal(err)
	}
	snd, err := fax.Start(a, true, fax.Options{Ident: "+441632960001", TxFile: tx})
	if err != nil {
		t.Fatal(err)
	}
	rcv, err := fax.Start(b, false, fax.Options{Ident: "+441632960002", RxFile: rx})
	if err != nil {
		t.Fatal(err)
	}
	// Each sends to the relay, at the address the SDP it got gives.
	if err := snd.SwitchT38(target(t, answer), fax.DefaultT38()); err != nil {
		t.Fatal(err)
	}
	if err := rcv.SwitchT38(target(t, offer), fax.DefaultT38()); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*fax.Session{snd, rcv} {
		select {
		case <-s.Done():
		case <-time.After(150 * time.Second):
			t.Fatal("the transfer did not end")
		}
	}
	if rs, rr := snd.Result(), rcv.Result(); !rs.OK || !rr.OK || rr.Pages != 1 || !rr.T38 {
		t.Fatalf("sender %+v, receiver %+v", rs, rr)
	}
	if n := nonMediaDrops(r); n != 0 {
		t.Fatalf("%d of the fax's datagrams were not relayed", n)
	}
}
