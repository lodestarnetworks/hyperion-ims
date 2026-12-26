package rx

import (
	"testing"

	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
)

// An emergency session names its service to the PCRF (Service-URN), which
// gives its bearers emergency priority; other sessions carry none.
func TestServiceURN(t *testing.T) {
	c := &Client{Node: d.NewNode(d.Config{OriginHost: "pcscf.test", OriginRealm: "test"}), DestRealm: "test"}
	m := c.request(&AAR{Media: media(t), ServiceURN: "sos.police"}, "s1")
	a := m.Find(d.ServiceURN)
	if a == nil || string(a.Data) != "sos.police" {
		t.Fatalf("Service-URN %v, want sos.police", a)
	}
	if c.request(&AAR{Media: media(t)}, "s2").Find(d.ServiceURN) != nil {
		t.Fatal("Service-URN on a session that is not an emergency")
	}
}
