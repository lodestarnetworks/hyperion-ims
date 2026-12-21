package sh

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
)

// TestShAgainstHSS: UDR for identities and repository data, PUR storing
// repository data, against an HSS that answers Sh.
func TestShAgainstHSS(t *testing.T) {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	hss := d.NewNode(d.Config{OriginHost: "hss.test", OriginRealm: "test", AllowUnknownPeers: true, Logger: log})
	app := d.AppSpec{ID: d.AppSh, Vendor: d.Vendor3GPP}
	var mu sync.Mutex
	repo := ""
	ans := func(req *d.Message) *d.Message {
		return req.Answer().Add(d.VendorSpecificApplicationID.Group(d.VendorID.U32(d.Vendor3GPP), d.AuthApplicationID.U32(d.AppSh)), d.AuthSessionState.U32(1))
	}
	hss.Handle(app, d.CmdUserData, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		impu := req.Find(d.UserIdentity).Child(d.PublicIdentity).String()
		if impu != "tel:+447700900101" {
			return ans(req).Experimental(d.Vendor3GPP, 5001)
		}
		mu.Lock()
		r := repo
		mu.Unlock()
		doc := `<?xml version="1.0"?><Sh-Data><PublicIdentifiers><IMSPublicIdentity>sip:+447700900101@ims.test</IMSPublicIdentity>` +
			`<IMSPublicIdentity>tel:+447700900101</IMSPublicIdentity><MSISDN>447700900101</MSISDN></PublicIdentifiers>` + r +
			`<Extension><IMSPrivateUserIdentity>001010000000001@ims.test</IMSPrivateUserIdentity></Extension></Sh-Data>`
		return ans(req).Result(d.ResultSuccess).Add(d.ShUserData.Raw([]byte(doc)))
	})
	hss.Handle(app, d.CmdProfileUpdate, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		data := string(req.Find(d.ShUserData).Bytes())
		i, j := strings.Index(data, "<RepositoryData>"), strings.Index(data, "</RepositoryData>")
		mu.Lock()
		repo = data[i : j+len("</RepositoryData>")]
		mu.Unlock()
		return ans(req).Result(d.ResultSuccess)
	})
	addr, err := hss.Listen("tcp", "127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	hss.Start()
	defer hss.Close(context.Background())
	as := d.NewNode(d.Config{OriginHost: "tas.test", OriginRealm: "test", Logger: log,
		Peers:  []d.PeerConfig{{Host: "hss.test", Realm: "test", Address: addr.String(), Transport: "tcp", Connect: true}},
		Routes: []d.Route{{Realm: "test", Peers: []string{"hss.test"}}}})
	as.Advertise(app)
	as.Start()
	defer as.Close(context.Background())
	for i := 0; as.OpenPeers() == 0; i++ {
		if i > 100 {
			t.Fatal("Sh peer did not open")
		}
		time.Sleep(20 * time.Millisecond)
	}
	c := &Client{Node: as, DestRealm: "test"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	x, err := c.UDR(ctx, "tel:+447700900101", []uint32{IMSPublicIdentity, MSISDN, IMSPrivateUserIdentity}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(x.PublicIdentities) != 2 || x.MSISDNs[0] != "447700900101" || x.Private()[0] != "001010000000001@ims.test" {
		t.Fatalf("UDR: %+v", x)
	}
	if err := c.PUR(ctx, "tel:+447700900101", "hyperion-mmtel", 1, `<services>{"cw":true}</services>`); err != nil {
		t.Fatal(err)
	}
	x, err = c.UDR(ctx, "tel:+447700900101", []uint32{RepositoryData}, "hyperion-mmtel")
	if err != nil {
		t.Fatal(err)
	}
	if data, seq, ok := x.RepositoryFor("hyperion-mmtel"); !ok || seq != 1 || !strings.Contains(data, `"cw":true`) {
		t.Fatalf("repository data %q %d %v", data, seq, ok)
	}
	if _, err := c.UDR(ctx, "tel:+447700900199", []uint32{MSISDN}, ""); err == nil {
		t.Fatal("unknown user answered")
	}
}
