package tas

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/events"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// notPlain are URIs the URI parser takes that no request line may carry
// (sip.PlainRequestURI): forwarding would read the URI between a '<' and
// the next '>' in them.
var notPlain = []string{
	"sip:carol@example.com;x=<sip:192.0.2.1:5060>",
	`sip:carol@example.com;x="<sip:192.0.2.1>"`,
	"tel:+447700900123;x=<sip:192.0.2.1>",
}

// TestForwardingTargetsPlain (R7-TAS-TARGETS): a forwarding target or a
// flexible alerting member that is a URI becomes the Request-URI of a
// forwarded INVITE, so one that is not plain is refused wherever it is
// written: the console and API (Validate, Store.Set), Ut, a member list.
// One stored before, or replicated from an older node, does not stop the
// subscriber's other settings from changing.
func TestForwardingTargetsPlain(t *testing.T) {
	for _, v := range notPlain {
		if _, err := sip.ParseURI(v); err != nil {
			t.Fatalf("%q: the URI parser refuses it (%v): the test needs one it takes", v, err)
		}
		for field, set := range map[string]func(*Services){
			"unconditional":  func(s *Services) { s.Forwarding.Unconditional = v },
			"busy":           func(s *Services) { s.Forwarding.Busy = v },
			"no answer":      func(s *Services) { s.Forwarding.NoAnswer = v },
			"not reachable":  func(s *Services) { s.Forwarding.NotReachable = v },
			"alerting group": func(s *Services) { s.Alerting.Members = []string{"+447700900123", v} },
		} {
			s := Services{OIR: "off"}
			set(&s)
			if err := s.Validate(); err == nil {
				t.Errorf("%s %q: accepted", field, v)
			}
		}
	}
	ok := Services{OIR: "off"}
	ok.Forwarding.Unconditional = "sip:carol@example.com;user=phone"
	ok.Forwarding.Busy = "tel:+447700900123"
	ok.Alerting.Members = []string{"sip:dave@example.com", "tel:+447700900124", "07700900125"}
	if err := ok.Validate(); err != nil {
		t.Fatalf("plain targets: %v", err)
	}

	server := testUtDocument(t)
	if err := server.Store.Set("test", ok); err != nil {
		t.Fatal(err)
	}
	bad := ok.Clone()
	bad.Forwarding.Unconditional = notPlain[0]
	if err := server.Store.Set("test", bad); err == nil {
		t.Fatal("Store.Set took a target that is not plain")
	}
	escaped := strings.NewReplacer("<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(notPlain[1])
	if got := requestUtDocument(server, "PUT", cdivNode, strings.Replace(cdivRule, "TARGET", escaped, 1), nil); got.Code != 409 {
		t.Fatalf("CDIV over Ut to %q: status %d, want 409: %s", notPlain[1], got.Code, got.Body)
	}
	if s, _ := server.Services("test"); s.Forwarding.Unconditional != ok.Forwarding.Unconditional {
		t.Fatalf("forwarding after the refused changes: %+v", s.Forwarding)
	}

	// Stored by an older node: the subscriber's other settings still change,
	// over the API and over Ut, and it stays as it is (skipped where it is
	// used: TestPlainTargetSkipped); another that is not plain is refused.
	old := ok.Clone()
	old.Forwarding.Busy = notPlain[0]
	old.Alerting.Members = []string{notPlain[2]}
	if err := server.Store.SetReplicated("test", old); err != nil {
		t.Fatal(err)
	}
	changed := old.Clone()
	changed.CallWaiting = !old.CallWaiting
	if err := server.Store.Set("test", changed); err != nil {
		t.Fatalf("another setting beside a stored target that is not plain: %v", err)
	}
	if got := requestUtDocument(server, "PUT", "communication-waiting/@active", "false", nil); got.Code != 200 {
		t.Fatalf("call waiting over Ut beside a stored target that is not plain: status %d: %s", got.Code, got.Body)
	}
	if s, _ := server.Services("test"); s.Forwarding.Busy != notPlain[0] || len(s.Alerting.Members) != 1 || s.Alerting.Members[0] != notPlain[2] {
		t.Fatalf("stored targets after other changes: %+v %+v", s.Forwarding, s.Alerting)
	}
	again, _ := server.Services("test")
	again.Forwarding.NoAnswer = notPlain[1]
	if err := server.Store.Set("test", again); err == nil {
		t.Fatal("Store.Set took a new target that is not plain beside a stored one")
	}
}

// TestPlainTargetSkipped (R7-TAS-TARGETS, R8-TAS-LOGCAP): where a
// forwarding target or an alerting member is used, one that is not a plain
// URI is skipped. Each skip is counted, and the warning comes at most once
// in ten seconds, however often it comes up.
func TestPlainTargetSkipped(t *testing.T) {
	c := config.Default()
	c.ApplyDefaults()
	var logged bytes.Buffer
	s := &TAS{Env: core.NewEnv(c, slog.New(slog.NewTextHandler(&logged, nil)), nil, events.NewBus(16), nil)}
	for i := 0; i < 3; i++ {
		for _, key := range []string{"447700900001", "447700900002"} {
			if s.plainTarget("cdiv", key, notPlain[0], s.targetURI(notPlain[0])) {
				t.Fatalf("%q used", notPlain[0])
			}
		}
	}
	if !s.plainTarget("cdiv", "447700900001", "07700900123", s.targetURI("07700900123")) ||
		!s.plainTarget("fa", "447700900001", "sip:carol@example.com", s.targetURI("sip:carol@example.com")) {
		t.Fatal("a plain target skipped")
	}
	if n := strings.Count(logged.String(), "forwarding target not used"); n != 1 {
		t.Fatalf("logged %d times, want once in ten seconds:\n%s", n, logged.String())
	}
	if n := s.M.Sessions.With("tas", "cdiv", "target_not_plain").Value(); n != 6 {
		t.Fatalf("%d skips counted, want 6", n)
	}
}
