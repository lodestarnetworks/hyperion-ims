package config

import "testing"

func TestN5RecoveryConfiguration(t *testing.T) {
	r := Rx{Enabled: true, N5Recovery: true, Interface: "n5", PCF: "https://pcf.test"}
	for _, raw := range []string{"https://pcf.test:443", "https://pcf.test/", "http://127.0.0.1:7777", "http://[::1]:7777"} {
		next := r
		next.PCF = raw
		if _, err := next.AccessPools(); err != nil || !r.PolicyRestartRequired(next) {
			t.Fatalf("bad peer guard %v", err)
		}
	}
	for _, raw := range []string{"", "http://pcf.test", "http://localhost", "https://user:secret@pcf.test", "https://pcf.test/path", "https://pcf.test?", "https://pcf.test#"} {
		next := r
		next.PCF = raw
		if _, err := next.AccessPools(); err == nil {
			t.Fatal("accepted unsafe direct PCF")
		}
	}
	for _, change := range []func(*Rx){
		func(n *Rx) { n.Interface = "rx" }, func(n *Rx) { n.Enabled = false }, func(n *Rx) { n.BSF = "https://bsf.test" },
		func(n *Rx) { n.N5RecoveryLimit = -1 }, func(n *Rx) { n.N5RecoveryLimit = 4097 },
	} {
		next := r
		change(&next)
		if _, err := next.AccessPools(); err == nil {
			t.Fatal("unsafe recovery configuration")
		}
	}
	original := r
	original.N5Recovery = false
	original.PCF = "http://pcf.test"
	if _, err := original.AccessPools(); err != nil || original.PolicyRestartRequired(original) || !original.PolicyRestartRequired(r) || !r.PolicyRestartRequired(original) {
		t.Fatal("legacy mode or enable guard")
	}
}
