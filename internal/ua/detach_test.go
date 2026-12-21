package ua

import (
	"net/netip"
	"testing"
)

func TestDetachRemovesOnlyOriginalEndpoint(t *testing.T) {
	tr := &Transport{local: netip.MustParseAddrPort("127.0.0.1:31000"), uas: map[string]*UA{}}
	cfg := Config{IMSI: "desk", Domain: "fixture.invalid", NoAuth: true}
	first, err := New(tr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	next, err := New(tr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	first.Detach()
	if tr.uas[cfg.IMSI] != next {
		t.Fatal("removed a replacement handler")
	}
	next.Detach()
	next.Detach()
	if len(tr.uas) != 0 || tr.Sent.Load() != 0 || tr.closed.Load() {
		t.Fatal("not a local-only detach")
	}
}
