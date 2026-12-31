package tas

import (
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
)

func TestTransferIdentifiers(t *testing.T) {
	var calls proxiedTable
	pc := &proxiedCall{pd: &proxy.Dialog{CallID: "test"}, s: served{key: "alice"}, caller: true}
	pc.pd.Caller.To = "<sip:a@example.test>;tag=A"
	pc.pd.Callee.To = "<sip:b@example.test>;tag=B"
	calls.put("test|o", pc)
	const good = "test;to-tag=B;from-tag=A"
	if calls.consultation("alice", good) != pc || calls.consultation("bob", good) != nil {
		t.Fatal("wrong owner of consultation")
	}
	for _, bad := range []string{
		"test", "test;from-tag=A", "test;to-tag=B", "test;to-tag=A;from-tag=B",
		"test;to-tag=b;from-tag=A", "test;from-tag=old;to-tag=B",
		good + ";TO-TAG=B", good + ";from-tag=old", good + ";early-only",
	} {
		if calls.consultation("alice", bad) != nil {
			t.Errorf("selected a consultation for %q", bad)
		}
	}
	pc.caller = false
	if calls.consultation("alice", good) != nil || calls.consultation("alice", "test;FROM-TAG=B;to-tag=A") != pc {
		t.Fatal("incoming consultation did not require the served user's local tag as From")
	}
	for _, bad := range []string{"", "%XX", "test%0a", "test&Replaces=second"} {
		if _, _, _, err := parseReferTo("<sip:a@example.test?Replaces=" + bad + ">"); err == nil {
			t.Errorf("accepted malformed Replaces %q", bad)
		}
	}
}

func FuzzTransferIdentifiers(f *testing.F) {
	f.Add("test;to-tag=B;from-tag=A")
	f.Add("test;from-tag=A;to-tag=B;To-tag=old")
	f.Add("test%0a")
	f.Add("test;to-tag=B;foo=\";from-tag=A\"")
	f.Fuzz(func(t *testing.T, replaces string) {
		var calls proxiedTable
		calls.consultation("alice", replaces)
		_, _, _, _ = parseReferTo("<sip:a@example.test?Replaces=" + replaces + ">")
	})
}
