package ua

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func TestRegisterObserved(t *testing.T) {
	fixture, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fixture.Close()
	tr, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	probe, err := New(tr, Config{IMSI: "999700000000001", Domain: "lab.invalid", Password: "fixture", PCSCF: fixture.Local()})
	if err != nil {
		t.Fatal(err)
	}
	var received atomic.Int32
	fixture.SetHandler(func(req *sip.Message) {
		switch received.Add(1) {
		case 1:
			return // no response until the first retransmission
		case 2:
			fixture.Respond(req, 401, "Unauthorized", "fixture", sip.Header{Name: sip.HdrWWWAuthenticate, Value: `Digest realm="lab.invalid", nonce="fixture", algorithm=MD5`})
		case 3:
			fixture.Respond(req, 200, "OK", "fixture")
		default:
			fixture.Respond(req, 503, "Unavailable", "fixture")
		}
	})
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	var stats RegistrationStats
	if err := probe.RegisterObserved(ctx, 3600, &stats); err != nil || stats != (RegistrationStats{Datagrams: 3, Challenges: 1}) {
		t.Fatalf("retransmission and challenge: %+v, %v", stats, err)
	}
	if err := probe.RegisterObserved(ctx, 3600, &stats); err == nil || stats != (RegistrationStats{Datagrams: 1, Refused: true}) {
		t.Fatalf("refusal should not inherit previous counts: %+v, %v", stats, err)
	}
	if err := probe.Register(ctx, 3600); err == nil {
		t.Fatal("unobserved REGISTER ignored refusal")
	}

	// An attempted UDP write against a closed socket is not a send.
	tr.Close()
	short, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := probe.RegisterObserved(short, 3600, &stats); !errors.Is(err, ErrTimeout) || stats != (RegistrationStats{WriteErrors: 1}) {
		t.Fatalf("incorrect send or timeout accounting: %+v, %v", stats, err)
	}
}
