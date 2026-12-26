package config

import (
	"strings"
	"testing"
)

func TestMediaPolicy(t *testing.T) {
	c, err := Parse([]byte("ims:\n  domain: ims.example\nmedia:\n  policy:\n    learn: nat\n    local: [\"192.0.2.1:16384-32767\", \"[2001:db8::1]:20000-20099\"]\n    deny: [10.9.0.0/16, 10.8.0.1]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil && strings.Contains(err.Error(), "media.policy") {
		t.Fatalf("a valid policy refused: %v", err)
	}
	if p := c.Media.Policy; p.Learn != "nat" || len(p.Local) != 2 || len(p.Deny) != 2 {
		t.Fatalf("policy %+v", p)
	}
	for _, s := range []string{"learn: everything", "local: [\"192.0.2.1:80-90\"]", "local: [\"192.0.2.1\"]", "local: [\"192.0.2.1:3000-2000\"]", "deny: [nowhere]"} {
		c, err := Parse([]byte("ims:\n  domain: ims.example\nmedia:\n  policy:\n    " + s + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "media.policy") {
			t.Errorf("%s: not refused (%v)", s, err)
		}
	}
	a, lo, hi, err := ParseMediaRange("[2001:db8::1]:20000-20099")
	if err != nil || a.String() != "2001:db8::1" || lo != 20000 || hi != 20099 {
		t.Fatalf("%v %d %d %v", a, lo, hi, err)
	}
}
