package tas

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// savedEachWay changes the call waiting setting of the subscriber "test",
// stored as given (as an older node replicates it, unchecked), in each
// way a subscriber or the operator can: the API (Store.Set), the console
// (SaveServices), Ut and a service code, each on a store of its own. It
// returns each way's error and the settings it left.
func savedEachWay(t *testing.T, stored Services) map[string]struct {
	err   error
	after Services
} {
	t.Helper()
	want := !stored.CallWaiting
	ways := map[string]func(server *TAS) error{
		"Store.Set": func(server *TAS) error {
			s, _ := server.Services("test")
			s.CallWaiting = want
			return server.Store.Set("test", s)
		},
		"the console": func(server *TAS) error {
			s, _ := server.Services("test")
			s.CallWaiting = want
			return server.SaveServices("test", s)
		},
		"Ut": func(server *TAS) error {
			if got := requestUtDocument(server, "PUT", "communication-waiting/@active", strconv.FormatBool(want), nil); got.Code != 200 {
				return fmt.Errorf("status %d: %s", got.Code, got.Body)
			}
			return nil
		},
		"a service code": func(server *TAS) error {
			code := "#43#"
			if want {
				code = "*43#"
			}
			if text, _ := server.mmi(served{key: "test"}, code); strings.Contains(text, "could not be changed") {
				return errors.New(text)
			}
			return nil
		},
	}
	results := map[string]struct {
		err   error
		after Services
	}{}
	for way, save := range ways {
		server := testUtDocument(t)
		if err := server.Store.SetReplicated("test", stored); err != nil {
			t.Fatal(err)
		}
		err := save(server)
		after, _ := server.Services("test")
		if err == nil && after.CallWaiting != want {
			err = errors.New("call waiting did not change")
		}
		results[way] = struct {
			err   error
			after Services
		}{err, after}
	}
	return results
}

// TestStoredTargetsGrandfathered (R8-TAS-GRANDFATHER): a forwarding target
// or flexible alerting member the stored settings hold is taken as it is,
// before it is parsed. Older code checked alerting members by prefix
// alone, so 'sip:', 'sip:bob@' and 'tel:' could be stored or replicated,
// and the subscriber's other settings must still change over the API, the
// console, Ut and service codes. A new value like them is refused.
func TestStoredTargetsGrandfathered(t *testing.T) {
	for _, member := range []string{"sip:", "sip:bob@", "tel:"} {
		if _, err := sip.ParseURI(member); err == nil {
			t.Fatalf("%q: the URI parser takes it: the test needs one it refuses", member)
		}
		server := testUtDocument(t)
		stored := Defaults(server.Cfg())
		stored.Alerting.Members = []string{"+447700900123", member}
		for way, res := range savedEachWay(t, stored) {
			if res.err != nil {
				t.Errorf("stored member %q: call waiting through %s: %v", member, way, res.err)
			} else if !slices.Equal(res.after.Alerting.Members, stored.Alerting.Members) {
				t.Errorf("stored member %q: members after a change through %s: %q", member, way, res.after.Alerting.Members)
			}
		}

		if err := server.Store.SetReplicated("test", stored); err != nil {
			t.Fatal(err)
		}
		s, _ := server.Services("test")
		s.Alerting.Members = append(s.Alerting.Members, "sip:carol@")
		if err := server.Store.Set("test", s); err == nil {
			t.Errorf("stored member %q: a new member the parser refuses was taken", member)
		}
		s, _ = server.Services("test")
		s.Forwarding.NoAnswer = notPlain[0]
		if err := server.Store.Set("test", s); err == nil {
			t.Errorf("stored member %q: a new target that is not plain was taken", member)
		}
	}
}

// TestStoredTargetNormalised (R8-TAS-GRANDFATHER): the console, Ut and
// service codes write the forwarding targets' numbers with their '+' when
// they save any setting (normalizeForwarding), so a numeric sip: target
// stored without it comes back rewritten. It is still the target the
// subscriber had: neither the plain-URI rule nor barring the subscriber
// has been given since refuses the change (barring is checked when a call
// is diverted). A new target is checked as ever.
func TestStoredTargetNormalised(t *testing.T) {
	for _, tc := range []struct {
		what, target string
		barred       bool
	}{
		{"a target that is not plain", "sip:447700900123@example.com;user=phone;x=<sip:192.0.2.1>", false},
		{"a premium-rate target barred since", "sip:449012345678@example.com;user=phone", true},
	} {
		stored := Defaults(testUtDocument(t).Cfg())
		stored.Forwarding.Busy = tc.target
		stored.Barring.Premium = tc.barred
		for way, res := range savedEachWay(t, stored) {
			if res.err != nil {
				t.Errorf("%s: call waiting through %s: %v", tc.what, way, res.err)
			} else if got := res.after.Forwarding.Busy; got != tc.target && got != sip.PlusIdentity(tc.target) {
				t.Errorf("%s: the target after a change through %s: %q", tc.what, way, got)
			}
		}
	}

	server := testUtDocument(t)
	svc := Defaults(server.Cfg())
	svc.Barring.Premium = true
	if err := server.Store.Set("test", svc); err != nil {
		t.Fatal(err)
	}
	if got := requestUtDocument(server, "PUT", cdivNode, strings.Replace(cdivRule, "TARGET", "sip:449012345678@example.com;user=phone", 1), nil); got.Code != 409 {
		t.Fatalf("CDIV over Ut to a premium-rate number: status %d, want 409: %s", got.Code, got.Body)
	}
	svc, _ = server.Services("test")
	svc.Forwarding.Busy = "sip:447700900123@example.com;user=phone;x=<sip:192.0.2.1>"
	if err := server.SaveServices("test", svc); err == nil {
		t.Fatal("the console saved a new target that is not plain")
	}
}
