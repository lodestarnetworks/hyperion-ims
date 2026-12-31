package n5

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
)

func TestN5ResourceRecovery(t *testing.T) {
	peer := &fakePCF{}
	cfg := Config{PCF: startPCF(t, peer), NotifyURI: "http://127.0.0.1:10001"}
	a, b := New(cfg, nil), New(cfg, nil)
	ctx := context.Background()
	req := rx.AAR{UE: netip.MustParseAddr("192.0.2.10"), Signalling: true}
	sid, res, err := a.AAR(ctx, &req)
	if err != nil || !res.Success() {
		t.Fatalf("create: %v %v", res, err)
	}
	resource := a.Resource(sid)
	for _, unsafe := range []string{"", "https://different.test/npcf-policyauthorization/v1/app-sessions/s1", resource + "/x", resource + "%2f", resource + "?query"} {
		if b.Restore(sid, unsafe) {
			t.Fatal("bound a foreign resource")
		}
	}
	if !b.Restore(sid, resource) || b.Restore(sid, resource) {
		t.Fatal("restore should succeed once")
	}
	req.SessionID, req.Update = sid, true
	if _, res, err = b.AAR(ctx, &req); err != nil || !res.Success() {
		t.Fatalf("patch %v %v", res, err)
	}
	if err := b.STR(ctx, sid, 1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.AAR(ctx, &req); err == nil {
		t.Fatal("stale update recreated a deleted resource")
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if len(peer.created) != 1 || peer.patched != 1 || peer.deleted != 1 || b.Sessions() != 0 {
		t.Fatalf("unexpected create/update/release %d/%d/%d", len(peer.created), peer.patched, peer.deleted)
	}
}

// TestN5TakeOver: a node goes on with a session that another node of its cluster
// has had, also at a PCF that the BSF named there. From a disk it takes no such
// session, and none at another PCF where one is configured.
func TestN5TakeOver(t *testing.T) {
	peer := &fakePCF{}
	pcf := startPCF(t, peer)
	const sid = "n5-1234567890abcdef12345678"
	resource := pcf + "/npcf-policyauthorization/v1/app-sessions/s1"
	node := func(pcf, bsf string) *Client {
		return New(Config{PCF: pcf, BSF: bsf, NotifyURI: "http://127.0.0.1:10001"}, nil)
	}
	b := node("", "http://bsf.test")
	if b.Restore(sid, resource) {
		t.Error("took a session at any PCF from a disk")
	}
	for _, unsafe := range []string{"", "ftp" + resource[len("http"):], pcf + "/other/s1", resource + "/x", "http://user@" + resource[len("http://"):] + "?q"} {
		if b.TakeOver(sid, unsafe) {
			t.Errorf("took %q", unsafe)
		}
	}
	if node("http://another.test", "").TakeOver(sid, resource) || node("", "").TakeOver(sid, resource) || !node(pcf, "").TakeOver(sid, resource) {
		t.Error("where a PCF is configured, sessions are at that one")
	}
	if !b.TakeOver(sid, resource) || b.TakeOver(sid, resource) {
		t.Fatal("it takes the session once")
	}
	if err := b.STR(context.Background(), sid, 1); err != nil {
		t.Fatal(err)
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if peer.deleted != 1 || b.Sessions() != 0 {
		t.Errorf("%d released, %d left", peer.deleted, b.Sessions())
	}
}

// TestN5NotifiedBeforeTakeOver: what the PCF says of a session reaches the node that
// has just taken the address over before the session does. It waits for that, and no
// longer than one may be on its way.
func TestN5NotifiedBeforeTakeOver(t *testing.T) {
	const pcf, sid = "http://pcf.test", "n5-1234567890abcdef12345678"
	for _, what := range []struct{ path, body string }{{"terminate", "{}"}, {"notify", `{"evNotifs":[{"event":"QOS_NOTIF"}]}`}} {
		b := New(Config{PCF: pcf, NotifyURI: "http://127.0.0.1:10001"}, nil)
		told := make(chan string, 4)
		b.OnAbort = func(sid string, _ uint32) { told <- sid }
		b.OnReAuth = func(sid string, _ []uint32) { told <- sid }
		var late atomic.Bool
		b.Late = late.Load
		tell := func(sid string) {
			w := httptest.NewRecorder()
			b.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/n5/"+sid+"/"+what.path, strings.NewReader(what.body)))
			if w.Code != http.StatusNoContent {
				t.Errorf("%s: answered %d", what.path, w.Code)
			}
		}
		tell(sid) // nothing can be on its way
		late.Store(true)
		time.AfterFunc(50*time.Millisecond, func() { b.TakeOver(sid, pcf+"/npcf-policyauthorization/v1/app-sessions/s1") })
		tell(sid)
		select {
		case got := <-told:
			if got != sid || len(told) > 0 {
				t.Errorf("%s: told of %q, and %d times more", what.path, got, len(told))
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: what the PCF said before the session came was lost", what.path)
		}
		time.AfterFunc(50*time.Millisecond, func() { late.Store(false) })
		tell("n5-another")
	}
}

func FuzzRestoreSession(f *testing.F) {
	const base = "http://pcf.test"
	f.Add("n5-1234567890abcdef12345678", base+"/npcf-policyauthorization/v1/app-sessions/1")
	f.Add("n5-", "/../")
	f.Fuzz(func(t *testing.T, sid, resource string) {
		c := New(Config{PCF: base}, nil)
		if c.Restore(sid, resource) && (c.Resource(sid) != resource || c.Restore(sid, resource)) {
			t.Fatal("ambiguous binding")
		}
	})
}
