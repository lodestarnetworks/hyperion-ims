package config

import (
	"strings"
	"testing"
)

func TestRequireTrunkRelay(t *testing.T) {
	c := Default()
	c.Routing.Trunks = []Trunk{{ID: "lab", Enabled: true, Address: "carrier.test"}}
	c.ApplyDefaults()
	data, err := c.Marshal()
	if err != nil || strings.Contains(string(data), "require_media_relay") {
		t.Fatalf("legacy yaml changed: %v", err)
	}
	c.Routing.Trunks[0].RequireMediaRelay = true
	for _, tc := range []struct {
		mode            string
		anchored, valid bool
	}{{"none", true, false}, {"builtin", false, false}, {"builtin", true, true}, {"rtpengine", true, true}} {
		c.SCSCF.Media = tc.mode
		c.Routing.Trunks[0].AnchorMedia = tc.anchored
		var problems Problems
		c.validateMedia(func(format string, args ...any) {
			if strings.Contains(format, "require_media_relay") {
				problems = append(problems, format)
			}
		})
		if tc.valid != (len(problems) == 0) {
			t.Fatalf("%+v: %v", tc, problems)
		}
	}
	data, err = c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Parse(data)
	if err != nil || len(restored.Routing.Trunks) != 1 || !restored.Routing.Trunks[0].RequireMediaRelay {
		t.Fatalf("lost relay policy after reload: %v", err)
	}
}
