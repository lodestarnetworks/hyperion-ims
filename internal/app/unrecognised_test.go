package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestUnrecognisedEarlyMedia uses a registered simulated mobile, a fake
// HSS and trunk, actual PCMA RTP through the P-CSCF and a test rater.
func TestUnrecognisedEarlyMedia(t *testing.T) {
	carrier := newCarrier(t)
	carrier.mu.Lock()
	carrier.reject = 404
	carrier.mu.Unlock()
	dir := t.TempDir()
	log := filepath.Join(dir, "rating.log")
	rater := filepath.Join(dir, "rating")
	if err := os.WriteFile(rater, []byte("#!/bin/sh\necho \"$@\" >> "+log+"\ncase \"$1\" in\n  authorize) printf 'ALLOW\\tgrant\\t30\\n' ;;\n  complete) echo OK ;;\nesac\n"), 0755); err != nil {
		t.Fatal(err)
	}
	a, newUE := startTAS(t, func(cfg *config.Config) {
		on := true
		cfg.TAS.BuiltinVoice = &on
		cfg.TAS.Rating = config.Rating{For: "all", Command: []string{rater}}
		cfg.PCSCF.Media, cfg.SCSCF.Media = "builtin", "builtin"
		cfg.Media.Builtin.Address = "127.0.0.1"
		cfg.Media.Builtin.PortMin, cfg.Media.Builtin.PortMax = 34000, 34999
		cfg.Routing.FallbackToRules = false
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp", AnchorMedia: true, DialFormat: "e164", CLIFormat: "e164"}}
		cfg.Routing.Rules = []config.Rule{
			{ID: "london", Name: "London", Enabled: true, Priority: 10, Match: config.Match{Direction: "originating", Number: "^4420"}, Action: "route", Trunks: []string{"carrier"}},
			{ID: "elsewhere", Name: "Other", Enabled: true, Priority: 90, Match: config.Match{Direction: "originating"}, Action: "reject", Code: 484, Reason: "UK destination or complete relay number required"},
		}
	})
	alice, rtp := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	call := func(target string, status int, wantEarly, reliable bool) {
		t.Helper()
		var early *sip.Message
		alice.OnProvisional = func(m *sip.Message) {
			if m.StatusCode != 183 || early != nil {
				return
			}
			early = m
			if !reliable {
				return
			}
			if !m.HasOption(sip.HdrRequire, "100rel") || m.Get(sip.HdrRSeq) == "" {
				t.Fatal("missing reliable provisional headers")
			}
			n, _, _ := m.CSeq()
			d := &ua.Dialog{CallID: m.CallID(), Local: m.Get(sip.HdrFrom), Remote: m.Get(sip.HdrTo), Target: sip.StripAngle(m.Get(sip.HdrContact)), CSeq: int(n), RouteSet: m.Values(sip.HdrRecordRoute)}
			slices.Reverse(d.RouteSet)
			for _, tc := range []struct {
				rack   string
				status int
			}{{"0 0 INVITE", 481}, {fmt.Sprintf("%s %d INVITE", m.Get(sip.HdrRSeq), n), 200}} {
				resp, err := alice.Send(ctx, d, sip.MethodPrack, "", nil, sip.Header{Name: sip.HdrRAck, Value: tc.rack})
				if err != nil || resp == nil || resp.StatusCode != tc.status {
					t.Fatalf("PRACK %s: %v %+v", tc.rack, err, resp)
				}
			}
		}
		headers := slices.Clone(voLTEHeaders)
		if reliable {
			headers = append(headers, sip.Header{Name: sip.HdrRequire, Value: "100rel"})
		}
		_, r, err := alice.InviteBody(ctx, target, "application/sdp", preconditionSDP(alice.MediaPort), headers...)
		if err == nil || r == nil || r.StatusCode != status {
			t.Fatalf("call to %s wanted %d, got %v %+v", target, status, err, r)
		}
		if wantEarly != (early != nil) {
			t.Fatalf("unexpected early media for %s (want %v)", target, wantEarly)
		}
		if early != nil && (early.Get(sip.HdrPEarlyMedia) != "sendonly" || !strings.Contains(string(early.Body), "PCMA/8000") || early.ToTag() == "" || early.ToTag() != r.ToTag()) {
			t.Fatalf("invalid early dialog %+v, final %+v", early, r)
		}
		eventuallyApp(t, "release of announcement and media", func() bool {
			return a.T.Media().Active() == 0 && a.T.Status().Calls == 0 && a.Env.Calls.LiveCount() == 0
		})
	}
	call("tel:+447700900199", 404, true, true)
	pcma, err := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	if err != nil {
		t.Fatal(err)
	}
	defer pcma.Close()
	pcm, packets := receiveCodec(rtp, pcma, 8, 200*time.Millisecond)
	loud := 0
	for _, v := range pcm {
		if v > 800 || v < -800 {
			loud++
		}
	}
	if packets < 120 || loud < 2000 {
		t.Fatalf("missing spoken early RTP: %d packets, %d non-quiet samples", packets, loud)
	}
	t.Logf("received %d PCMA packets with %d non-quiet samples", packets, loud)
	call("tel:+447700900102", 480, false, false) // known, unregistered
	call("tel:01632960;phone-context="+testDomain, 484, true, false)
	call("tel:+35312345678", 484, false, false)
	call("tel:+442079460000", 404, true, false)
	carrier.mu.Lock()
	carrier.reject = 486
	carrier.mu.Unlock()
	call("tel:+442079460000", 486, false, false)
	eventuallyApp(t, "three zero-second rating completions", func() bool {
		b, _ := os.ReadFile(log)
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if len(lines) != 6 {
			return false
		}
		finished := 0
		for _, l := range lines {
			if strings.HasPrefix(l, "complete ") && strings.HasSuffix(l, " 0") {
				finished++
			}
		}
		return finished == 3
	})
}

func TestUnrecognisedCancelled(t *testing.T) {
	a, newUE := startTAS(t, func(cfg *config.Config) {
		on := true
		cfg.TAS.BuiltinVoice = &on
		cfg.Routing.FallbackToRules = false
	})
	alice, _ := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const target = "tel:+447700900199"
	var sent time.Time
	alice.OnProvisional = func(m *sip.Message) {
		if m.StatusCode != 183 || !sent.IsZero() {
			return
		}
		n, _, _ := m.CSeq()
		c := proxy.NewRequest(sip.MethodCancel, target, m.Get(sip.HdrFrom), "<"+target+">", m.CallID(), int(n))
		c.Prepend(sip.HdrVia, m.First(sip.HdrVia))
		c.Add(sip.HdrRoute, "<sip:"+alice.Cfg.PCSCF.String()+";lr>")
		for _, route := range alice.ServiceRoute {
			c.Add(sip.HdrRoute, route)
		}
		sent = time.Now()
		if err := alice.T.Send(c, alice.Cfg.PCSCF); err != nil {
			t.Fatal(err)
		}
	}
	_, res, err := alice.Call(ctx, target)
	if err == nil || res == nil || res.StatusCode != 487 || sent.IsZero() || time.Since(sent) > time.Second {
		t.Fatalf("CANCEL during announcement: %v, %+v after %v", err, res, time.Since(sent))
	}
	eventuallyApp(t, "release of cancelled announcement", func() bool {
		return a.T.Media().Active() == 0 && a.T.Status().Calls == 0 && a.Env.Calls.LiveCount() == 0
	})
}

// A carrier may use 404 even for a routing failure. Verify cause
// selection across the trunk and playback to an AMR-WB mobile.
func TestUnrecognisedWideband(t *testing.T) {
	if _, ok := codec.Lookup("AMR-WB"); !ok {
		t.Skip("AMR-WB libraries unavailable")
	}
	carrier := newCarrier(t)
	carrier.tr.SetHandler(func(m *sip.Message) {
		if m.Method != sip.MethodInvite {
			return
		}
		code, reason := 604, "Q.850;cause=1"
		if strings.Contains(m.RequestURI, "442079460003") {
			code, reason = 404, "Q.850;cause=3"
		}
		carrier.tr.Respond(m, code, sip.ReasonPhrase(code), "trunk", sip.Header{Name: sip.HdrReason, Value: reason})
	})
	a, newUE := startTAS(t, func(cfg *config.Config) {
		on := true
		cfg.TAS.BuiltinVoice = &on
		cfg.TAS.Media.Codecs = []string{"AMR-WB", "AMR", "PCMA"}
		cfg.PCSCF.Media, cfg.SCSCF.Media = "builtin", "builtin"
		cfg.Media.Builtin.Address = "127.0.0.1"
		cfg.Media.Builtin.PortMin, cfg.Media.Builtin.PortMax = 34000, 34999
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp", AnchorMedia: true, Transcode: true, Codecs: []string{"PCMA"}, DialFormat: "e164", CLIFormat: "e164"}}
		cfg.Routing.Rules = []config.Rule{{ID: "london", Name: "London", Enabled: true, Match: config.Match{Direction: "originating", Number: "^4420"}, Action: "route", Trunks: []string{"carrier"}}}
	})
	alice, rtp := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	var early *sip.Message
	alice.OnProvisional = func(m *sip.Message) {
		if m.StatusCode == 183 {
			early = m
		}
	}
	call := func(target string, code int, reason string) {
		t.Helper()
		_, res, err := alice.InviteBody(ctx, target, "application/sdp", handsetSDP(alice.MediaPort, "sendrecv"), voLTEHeaders...)
		if err == nil || res == nil || res.StatusCode != code || res.Get(sip.HdrReason) != reason {
			t.Fatalf("wanted %d %s, got %v %+v", code, reason, err, res)
		}
	}
	call("tel:+442079460003", 404, "Q.850;cause=3")
	if early != nil {
		t.Fatal("played a number announcement on a routing failure")
	}
	call("tel:+442079460001", 604, "Q.850;cause=1")
	if early == nil || !strings.Contains(string(early.Body), "AMR-WB/16000") {
		t.Fatalf("missing wideband progress: %+v", early)
	}
	decoder, err := codec.New(codec.Format{Name: "AMR-WB", Fmtp: amrFmtp})
	if err != nil {
		t.Fatal(err)
	}
	defer decoder.Close()
	pcm, packets := receiveCodec(rtp, decoder, 104, 200*time.Millisecond)
	loud := 0
	for _, v := range pcm {
		if v > 800 || v < -800 {
			loud++
		}
	}
	if packets < 120 || loud < 4000 {
		t.Fatalf("missing AMR-WB announcement: %d packets, %d non-quiet samples", packets, loud)
	}
	t.Logf("received %d AMR-WB packets with %d non-quiet samples", packets, loud)
	eventuallyApp(t, "release of wideband announcement", func() bool {
		return a.T.Media().Active() == 0 && a.T.Status().Calls == 0 && a.Env.Calls.LiveCount() == 0 && len(a.relay.Load().Sessions()) == 0
	})
}
