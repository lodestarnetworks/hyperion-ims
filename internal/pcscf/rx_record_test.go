package pcscf

import (
	"context"
	"encoding/json"
	"errors"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type recordPolicy struct {
	reply    chan rx.Result
	released chan string
}

func (f *recordPolicy) AAR(ctx context.Context, a *rx.AAR) (string, rx.Result, error) {
	select {
	case r := <-f.reply:
		if r.Code == 0 {
			return "", r, errors.New("transport failure")
		}
		return "test-policy-session", r, nil
	case <-ctx.Done():
		return "", rx.Result{}, ctx.Err()
	}
}
func (f *recordPolicy) STR(ctx context.Context, sid string, cause uint32) error {
	f.released <- sid
	return nil
}

func TestRxCallEvidence(t *testing.T) {
	for _, tc := range []struct {
		mode string
		code uint32
		want string
	}{
		{"reject", 5012, "5012"}, {"transport", 0, "error"}, {"authorised", 2001, "2001"}, {"late", 2001, "pending"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			m := &recordPolicy{make(chan rx.Result, 1), make(chan string, 2)}
			ct := calls.NewTable(4, "")
			p := &PCSCF{Env: core.NewEnv(config.Default(), slog.Default(), nil, events.NewBus(8), ct), Rx: m}
			key := "leg"
			ct.Start(&calls.Call{Key: key, Function: "pcscf", Leg: "orig"})
			ct.Answer(key, "tag")
			offer := bearerTestSDP(netip.MustParseAddr("192.0.2.1"), 50010)
			answer := bearerTestSDP(netip.MustParseAddr("192.0.2.2"), 49170)
			p.aar(key, nil, "", offer, answer, true, "")
			if ct.Live()[0].RxInitial != "pending" {
				t.Fatal("missing pending result")
			}
			if tc.mode == "late" {
				ct.End(key, 200, "OK", "caller")
				ct.Start(&calls.Call{Key: key, Function: "pcscf", Leg: "orig"})
			}
			m.reply <- rx.Result{Code: tc.code}
			wait := func(accept func(calls.Call) bool) {
				deadline := time.Now().Add(time.Second)
				for !accept(ct.Live()[0]) {
					if time.Now().After(deadline) {
						t.Fatal("missing policy outcome")
					}
					time.Sleep(time.Millisecond)
				}
			}
			if tc.mode != "late" {
				wait(func(c calls.Call) bool { return c.RxInitial == tc.want })
				if tc.mode == "authorised" {
					if ct.Value(key, "rx") != "test-policy-session" {
						t.Fatal("no Rx session")
					}
					p.aar(key, nil, "", offer, answer, true, "test-policy-session")
					m.reply <- rx.Result{Code: 5012}
					wait(func(c calls.Call) bool { return c.RxUpdate == "5012" })
				}
				ct.End(key, 200, "OK", "caller")
			}
			if tc.code == 2001 {
				select {
				case got := <-m.released:
					if got != "test-policy-session" {
						t.Fatal("wrong release")
					}
				case <-time.After(time.Second):
					t.Fatal("orphan session")
				}
			}
			if tc.mode == "late" && (ct.Live()[0].RxInitial != "" || ct.Value(key, "rx") != nil) {
				t.Fatal("late answer attached to the next call")
			}
			r := ct.Recent(1, "")[0]
			if r.RxInitial != tc.want || r.Rx != (tc.mode == "authorised") || len(m.released) != 0 {
				t.Fatalf("bad call record or release %+v", r)
			}
			raw, _ := json.Marshal(r)
			if strings.Contains(string(raw), "test-policy-session") || strings.Contains(string(raw), "transport failure") {
				t.Fatal("unnecessary detail in record")
			}
		})
	}
}
