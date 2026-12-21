package tas

import (
	"strings"
	"testing"
)

// TS 22.030 Table B.1 puts the basic service group in SIB and the
// no-reply timer in SIC. Omitting the group keeps its empty field.
func TestMMINoReplyTimer(t *testing.T) {
	for _, tc := range []struct {
		code string
		want int
	}{
		{"**61*+447700900103**25#", 25},
		{"**61*+447700900103*11*30#", 30},
		{"**61*+447700900103*11#", 15},
		{"*61*+447700900103*25#", 15},
		{"**61*+447700900103*11*#", 15},
		{"**61*+447700900103**5#", 5},
		{"**61*+447700900103**180#", 180},
		{"**004*+447700900103**20#", 20},
		{"**002*+447700900103*11*25#", 25},
	} {
		t.Run(tc.code, func(t *testing.T) {
			server := testUtDocument(t)
			s := served{key: "447700900101"}
			initial := Defaults(server.Cfg())
			initial.Forwarding.NoReplySeconds = 15
			if err := server.Store.Set(s.key, initial); err != nil {
				t.Fatal(err)
			}
			reply, handled := server.mmi(s, tc.code)
			svc, _ := server.Services(s.key)
			f := svc.Forwarding
			if !handled || f.NoAnswer != "+447700900103" || f.NoReplySeconds != tc.want {
				t.Fatalf("%q returned %q, saved destination %q and timer %d, want %d", tc.code, reply, f.NoAnswer, f.NoReplySeconds, tc.want)
			}
		})
	}
}

func TestMMIRejectInvalidNoReplyTimer(t *testing.T) {
	server := testUtDocument(t)
	s := served{key: "447700900101"}
	initial := Defaults(server.Cfg())
	initial.Forwarding = Forwarding{NoAnswer: "voicemail", NoReplySeconds: 15}
	if err := server.Store.Set(s.key, initial); err != nil {
		t.Fatal(err)
	}
	before, _ := server.Services(s.key)
	for _, code := range []string{"**004*+447700900103*11*25x#", "**61*+447700900103**181#", "**002*+447700900103**4#"} {
		reply, handled := server.mmi(s, code)
		after, _ := server.Services(s.key)
		if !handled || reply != "The setting could not be changed." || after.Forwarding != before.Forwarding || after.Updated != before.Updated {
			t.Fatalf("%s returned %q, forwarding now %+v", code, reply, after.Forwarding)
		}
	}
}

// Only forwarding on no reply is active. Both groups include that rule.
func TestMMIForwardingGroupQuery(t *testing.T) {
	server := testUtDocument(t)
	s := served{key: "447700900101"}
	svc := Defaults(server.Cfg())
	svc.Forwarding = Forwarding{NoAnswer: "+447700900103", NoReplySeconds: 25}
	if err := server.Store.Set(s.key, svc); err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{"*#61#", "*#002#", "*#004#"} {
		reply, handled := server.mmi(s, code)
		if !handled || !strings.Contains(reply, svc.Forwarding.NoAnswer) {
			t.Errorf("%s hid the active no-answer destination: %q", code, reply)
		}
	}
}

func TestMMIForwardingGroupScope(t *testing.T) {
	server := testUtDocument(t)
	s := served{key: "447700900101"}
	svc := Defaults(server.Cfg())
	svc.Forwarding = Forwarding{
		Unconditional: "+447700900102", Busy: "+447700900103",
		NoAnswer: "+447700900104", NotReachable: "voicemail", NoReplySeconds: 15,
	}
	if err := server.Store.Set(s.key, svc); err != nil {
		t.Fatal(err)
	}
	voice := ukVoice(t)
	check := func(code, want string) {
		t.Helper()
		reply, handled := server.mmi(s, code)
		if !handled || reply != want {
			t.Fatalf("%s returned %q, want %q", code, reply, want)
		}
		if _, ok := voice.speakBuiltin(reply); !ok {
			t.Errorf("built-in voice cannot say %q", reply)
		}
	}
	const conditions = "When busy is on, to +447700900103. When not answered is on, to +447700900104. When unreachable is on, to voicemail."
	check("*#002#", "Call forwarding. Always is on, to +447700900102. "+conditions)
	check("*#004#", "Call forwarding. "+conditions)
	check("#004#", "Call forwarding conditional forwarding is off.")
	check("*#004#", "Call forwarding conditional forwarding is off.")
	check("*#21#", "Call forwarding always is on, to +447700900102.")
	check("*61#", "Call forwarding when not answered is on, to voicemail.")
	if got, _ := server.Services(s.key); got.Forwarding.NoReplySeconds != 15 {
		t.Errorf("reactivation changed no-reply timer to %d", got.Forwarding.NoReplySeconds)
	}
	check("**002*+447700900105**25#", "Call forwarding all forwarding is on, to +447700900105.")
	check("*#002#", "Call forwarding all forwarding is on, to +447700900105.")
	check("*#67#", "Call forwarding when busy is on, to +447700900105.")
}

func TestMMIForwardingGroupReplyLength(t *testing.T) {
	server := testUtDocument(t)
	s := served{key: "447700900101"}
	svc := Defaults(server.Cfg())
	svc.Forwarding = Forwarding{
		Unconditional: "+123456789012345", Busy: "+123456789012346",
		NoAnswer: "+123456789012347", NotReachable: "+123456789012348",
	}
	check := func(always string) {
		t.Helper()
		if err := server.Store.Set(s.key, svc); err != nil {
			t.Fatal(err)
		}
		reply, handled := server.mmi(s, "*#002#")
		if !handled || len([]rune(reply)) > ussdMaxText {
			t.Fatalf("group reply does not fit USSD: %q", reply)
		}
		for _, target := range []string{always, svc.Forwarding.Busy, svc.Forwarding.NoAnswer, svc.Forwarding.NotReachable} {
			if !strings.Contains(reply, target) {
				t.Errorf("group reply missing %q: %q", target, reply)
			}
		}
	}
	check(svc.Forwarding.Unconditional)
	svc.Forwarding.Unconditional = "sip:long-address-for-forwarding@example.org"
	check("*#21#")
}
