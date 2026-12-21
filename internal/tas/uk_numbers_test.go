package tas

import "testing"

func TestUKForwardingTarget(t *testing.T) {
	server := testUtDocument(t)
	for _, tc := range []struct{ input, want string }{
		{"tel:447700900101", "tel:+447700900101"},
		{"tel:+447700900101", "tel:+447700900101"},
		{"sip:447700900101@ims.example;user=phone", "sip:+447700900101@ims.example;user=phone"},
		{"sip:447700900101@ims.example", "sip:447700900101@ims.example"},
		{"tel:447700900101;phone-context=private.example", "tel:447700900101;phone-context=private.example"},
		{"tel:1571", "tel:1571"},
		{"tel:12025550123", "tel:12025550123"},
	} {
		if got := server.targetURI(tc.input); got != tc.want {
			t.Errorf("forwarding target %q = %q, want %q", tc.input, got, tc.want)
		}
		if got := server.cdivTarget(tc.input); got != tc.want {
			t.Errorf("Ut target %q = %q, want %q", tc.input, got, tc.want)
		}
	}
	const key = "447700900101"
	if server.Key("tel:"+key) != key || server.Key("tel:+"+key) != key || appCallee("echo", key) != "echo (+447700900101)" {
		t.Fatal("subscriber key and public call label must use their respective formats")
	}
	if got := appCallee("echo", "sip:447700900101@ims.example"); got != "echo (sip:447700900101@ims.example)" {
		t.Errorf("unexpected SIP user rewrite %q", got)
	}
}

func TestUKForwardingMMI(t *testing.T) {
	server := testUtDocument(t)
	s := served{key: "447700900101"}
	for _, code := range []string{"**21*447700900102#", "*#21#"} {
		if reply, handled := server.mmi(s, code); !handled || reply != "Call forwarding always is on, to +447700900102." {
			t.Fatalf("%s returned %q", code, reply)
		}
	}
	svc, _ := server.Services(s.key)
	svc.Forwarding.Busy = "tel:447700900103"
	if err := server.Store.Set(s.key, svc); err != nil {
		t.Fatal(err)
	}
	if reply, handled := server.mmi(s, "*#67#"); !handled || reply != "Call forwarding when busy is on, to +447700900103." {
		t.Fatalf("query of old forwarding URI returned %q", reply)
	}
}
