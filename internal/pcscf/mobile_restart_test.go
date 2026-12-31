package pcscf

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func mobileRestartProxy(h Handover) *PCSCF {
	p := &PCSCF{Env: core.NewEnv(config.Default(), slog.New(slog.DiscardHandler), nil, nil, nil),
		ues: newTable(), stop: make(chan struct{})}
	h.Name = func(id string) string { return id }
	p.ShareWith(h)
	return p
}

func mobileRestartPhone(src string, expires time.Time) savedUE {
	return savedUE{UE: UE{Contact: "sip:alice@" + src, Src: netip.MustParseAddrPort(src), Proto: "UDP",
		IMPI: "alice@ims.test", Registered: time.Now(), Expires: expires}}
}

func TestMobileRestartFinalSave(t *testing.T) {
	for _, tc := range []struct {
		name string
		want int
	}{{"empty", 0}, {"departing holder", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "phones.json")
			calls := 0
			p := mobileRestartProxy(Handover{OnFinalSave: func(data []byte) {
				calls++
				disk, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(data, disk) {
					t.Fatalf("callback did not receive the published snapshot: %v", err)
				}
				var list []savedUE
				if err := json.Unmarshal(data, &list); err != nil || len(list) != tc.want {
					t.Fatalf("saved %d registrations, want %d: %v", len(list), tc.want, err)
				}
			}})
			if tc.want != 0 {
				p.installRestored([]savedUE{mobileRestartPhone("192.0.2.1:5060", time.Now().Add(time.Hour))})
			}
			p.TakePhones(0)
			if err := p.SaveFile(path); err != nil || calls != 0 {
				t.Fatalf("periodic save invoked callback %d times: %v", calls, err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			p.LeavePhones(true)
			p.Stop(path)
			before, err := os.Stat(path)
			if err != nil || calls != 1 {
				t.Fatalf("final save invoked callback %d times: %v", calls, err)
			}
			// A periodic tick that lost the snapshot lock to Stop.
			if err := p.SaveFile(path); err != nil {
				t.Fatal(err)
			}
			if after, err := os.Stat(path); err != nil || !os.SameFile(before, after) || calls != 1 {
				t.Fatal("late periodic save replaced the final snapshot")
			}
		})
	}
}

func TestMobileRestartNoFinalSave(t *testing.T) {
	h := Handover{OnFinalSave: func([]byte) { t.Fatal("certified an unpublished snapshot") }}
	p := mobileRestartProxy(h)
	p.installRestored([]savedUE{mobileRestartPhone("192.0.2.1:5060", time.Now().Add(time.Hour))})
	p.Stop(filepath.Join(t.TempDir(), "waiting.json")) // no election yet
	p = mobileRestartProxy(h)
	p.TakePhones(0)
	p.Stop(t.TempDir()) // rename cannot replace a directory
}

func TestMobileRestartAcceptSaved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "phones.json")
	accept := false
	var checked []byte
	p := mobileRestartProxy(Handover{AcceptSaved: func(data []byte) bool {
		checked = data
		return accept
	}})
	if n, err := p.LoadFile(path); err != nil || n != 0 || checked != nil {
		t.Fatal("expected no snapshot on first start")
	}
	load := func(data []byte) (int, error) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		checked = nil
		n, err := p.LoadFile(path)
		if !bytes.Equal(checked, data) {
			t.Fatal("did not check the exact snapshot bytes")
		}
		return n, err
	}
	var syntax *json.SyntaxError
	if _, err := load([]byte("invalid")); err == nil || errors.As(err, &syntax) {
		t.Fatal("decoded rejected snapshot")
	}
	now := time.Now()
	data, err := json.Marshal([]savedUE{
		mobileRestartPhone("192.0.2.1:5060", now.Add(-time.Second)),
		mobileRestartPhone("192.0.2.2:5060", now.Add(time.Hour)),
		mobileRestartPhone("192.0.2.3:5060", now.Add(time.Hour)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := load(data); err == nil || n != 0 || p.StandbyPhones() != 0 {
		t.Fatal("rejected phones entered the standby table")
	}
	accept = true
	if n, err := load(data); err != nil || n != 2 || p.StandbyPhones() != 2 {
		t.Fatalf("expected only the two unexpired phones on standby, got %d: %v", n, err)
	}
	// Let one of the two contacts expire while the election is pending.
	expired := contactKey("sip:alice@192.0.2.2:5060")
	p.hand.copies.byContact[expired].Expires = now
	if _, n := p.TakePhones(0); n != 1 || p.ues.byContact[expired] != nil || len(p.ues.byIP) != 1 ||
		len(p.ues.subs["alice@ims.test"].phones) != 1 || !p.PhonesUntold() {
		t.Fatal("takeover did not retain exactly the live contact")
	}
}

func TestMobileRestartAbortKeepsOnlyLive(t *testing.T) {
	edge := newSharedEdge(t)
	edge.hand.AcceptSaved = func([]byte) bool { return true }
	edge.installRestored([]savedUE{
		mobileRestartPhone("192.0.2.20:5060", time.Now().Add(time.Hour)),
	})
	other := newSharedEdge(t)
	other.TakePhones(0)
	const src = "198.51.100.8:5060"
	const contact = "sip:bob@" + src
	const id = "bob@ims.test"
	other.register(src, contact, id, 600)
	edge.hears(t, other.toldOf("of "+id))
	if _, n := edge.TakePhones(0); n != 2 {
		t.Fatalf("before acquisition failure got %d phones", n)
	}
	edge.AbortTakePhones()
	if !edge.PhonesAway() || edge.StandbyPhones() != 1 {
		t.Fatal("failed attempt lost a live copy or kept a disk contact")
	}
	if _, n := edge.TakePhones(0); n != 1 || len(edge.UEs(id)) != 1 || len(edge.UEs("alice@ims.test")) != 0 {
		t.Fatalf("retry lost the live phone or revived the saved one (%d active)", n)
	}
}

// The serving core can confirm a withdrawal just after the edge gives
// up its addresses. The departed table must not certify the old contact.
func TestMobileRestartLateWithdrawal(t *testing.T) {
	p := mobileRestartProxy(Handover{OnFinalSave: func(data []byte) {
		if string(data) != "null" && string(data) != "[]" {
			t.Error("certified a withdrawn registration after leaving the address")
		}
	}})
	phone := mobileRestartPhone("192.0.2.1:5060", time.Now().Add(time.Hour))
	p.installRestored([]savedUE{phone})
	p.TakePhones(0)
	p.LeavePhones(true)
	p.removeUEsOf(phone.Src.Addr(), contactKey(phone.Contact), phone.IMPI)
	p.Stop(filepath.Join(t.TempDir(), "phones.json"))
}

func TestMobileRestartRegisterInFlight(t *testing.T) {
	for _, when := range []string{"before", "after", "pending"} {
		t.Run(when, func(t *testing.T) {
			saves, done := 0, 0
			p := mobileRestartProxy(Handover{OnFinalSave: func([]byte) { saves++ }})
			p.TakePhones(0)
			req := &proxy.Request{OnDone: func(*sip.Message) { done++ }}
			if !p.trackRestartRegister(req) || !p.RestartPending() {
				t.Fatal("registration absent from restart check")
			}
			if when == "before" {
				req.OnDone(nil)
			}
			p.LeavePhones(true)
			if p.trackRestartRegister(&proxy.Request{}) {
				t.Fatal("let another registration through after shutdown")
			}
			if when == "after" {
				req.OnDone(nil)
			}
			if p.RestartPending() != (when != "before") {
				t.Fatal("incorrect eligibility at shutdown")
			}
			p.Stop(filepath.Join(t.TempDir(), "phones.json"))
			if when == "pending" {
				req.OnDone(nil)
			}
			if done != 1 || (saves == 1) != (when == "before") {
				t.Fatalf("done=%d saves=%d", done, saves)
			}
		})
	}
	old := mobileRestartProxy(Handover{})
	old.TakePhones(0)
	old.LeavePhones(true)
	req := &proxy.Request{}
	if !old.trackRestartRegister(req) || req.OnDone != nil || old.RestartPending() {
		t.Fatal("changed disabled behaviour")
	}
}
