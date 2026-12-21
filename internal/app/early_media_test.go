package app

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestCarrierEarlyMedia: a handset calling out through a carrier hears
// the carrier's ringing. Carriers ring with a 183 and their own audio, no
// 180; a VoLTE handset plays network audio before the answer only when
// P-Early-Media says it may, and rings by itself only on a 180. On
// the edge proxy the Pixel got Carrier's 183 without the header and its user
// heard nothing for the 26 seconds the call rang. The carrier's own
// header is not believed either way.
func TestCarrierEarlyMedia(t *testing.T) {
	carrier := newCarrier(t)
	hss := &fakeHSS{}
	hss.start(t)
	off := false
	_, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.Routing.Trunks = []config.Trunk{
			{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp", DialFormat: "e164", CLIFormat: "e164"},
			{ID: "muted", Name: "Carrier, early media off", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp", DialFormat: "e164", CLIFormat: "e164", EarlyMedia: &off},
		}
		cfg.Routing.Rules = []config.Rule{
			{ID: "london", Name: "London", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating", Number: "^4420"}, Action: "route", Trunks: []string{"carrier"}},
			{ID: "cardiff", Name: "Cardiff", Enabled: true, Priority: 110, Match: config.Match{Direction: "originating", Number: "^4429"}, Action: "route", Trunks: []string{"muted"}},
		}
	})
	alice := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := alice.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []*sip.Message
	alice.OnProvisional = func(m *sip.Message) {
		mu.Lock()
		seen = append(seen, m)
		mu.Unlock()
	}
	// call rings the number and returns the provisional responses the
	// handset got with the given code.
	call := func(number string, code int) []*sip.Message {
		t.Helper()
		mu.Lock()
		seen = nil
		mu.Unlock()
		dlg, res, err := alice.InviteBody(ctx, "tel:+"+number, "application/sdp", preconditionSDP(41100), voLTEHeaders...)
		if err != nil {
			t.Fatalf("call to %s: %v %+v", number, err, res)
		}
		if _, err := alice.Hangup(ctx, dlg); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		var out []*sip.Message
		for _, m := range seen {
			if m.StatusCode == code {
				out = append(out, m)
			}
		}
		if len(out) == 0 {
			t.Fatalf("the handset got no %d for the call to %s (got %d provisional responses)", code, number, len(seen))
		}
		return out
	}
	rings := func(early time.Duration, ringOnly bool, headers ...sip.Header) {
		carrier.mu.Lock()
		carrier.early, carrier.ringOnly, carrier.earlyHeaders = early, ringOnly, headers
		carrier.mu.Unlock()
	}

	// As Carrier rings: 183 with its media, and nothing about early media.
	rings(150*time.Millisecond, false)
	for _, m := range call("442079460000", 183) {
		if got := m.Values(sip.HdrPEarlyMedia); len(got) != 1 || got[0] != "sendrecv" {
			t.Errorf("183 with the carrier's media: P-Early-Media %v, want sendrecv", got)
		}
		if !strings.Contains(string(m.Body), "m=audio") {
			t.Errorf("the 183 reached the handset without the carrier's media:\n%s", m.Body)
		}
	}
	// What the carrier says about it is not passed on: it is outside the
	// network, and the network decides.
	rings(150*time.Millisecond, false, sip.Header{Name: sip.HdrPEarlyMedia, Value: "inactive"})
	for _, m := range call("442079460000", 183) {
		if got := m.Values(sip.HdrPEarlyMedia); len(got) != 1 || got[0] != "sendrecv" {
			t.Errorf("183 from a carrier that said inactive: P-Early-Media %v, want the network's sendrecv alone", got)
		}
	}
	// A carrier that only says it is ringing sends nothing to hear: the
	// handset rings by itself, whatever the carrier claims.
	rings(150*time.Millisecond, true, sip.Header{Name: sip.HdrPEarlyMedia, Value: "sendrecv"})
	for _, m := range call("442079460000", 180) {
		if m.Has(sip.HdrPEarlyMedia) {
			t.Errorf("180 without media: P-Early-Media %v, want none", m.Values(sip.HdrPEarlyMedia))
		}
	}
	// A trunk with early_media: false: the 183 passes, unauthorised.
	rings(150*time.Millisecond, false)
	for _, m := range call("442920180123", 183) {
		if m.Has(sip.HdrPEarlyMedia) {
			t.Errorf("early_media off: P-Early-Media %v, want none", m.Values(sip.HdrPEarlyMedia))
		}
	}
}
