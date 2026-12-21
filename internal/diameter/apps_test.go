package diameter

import "testing"

// TestPeerApplicationNames checks the names operators give a peer's
// applications in the configuration ("Cx Ro", "Rx", "4").
func TestPeerApplicationNames(t *testing.T) {
	for _, c := range []struct {
		list []string
		id   uint32
		want bool
	}{
		{[]string{"Cx", "Ro"}, AppCreditControl, true},
		{[]string{"ro"}, AppCreditControl, true},
		{[]string{"Gy"}, AppCreditControl, true},
		{[]string{"4"}, AppCreditControl, true},
		{[]string{"Cx"}, AppCreditControl, false},
		{[]string{"Cx", "Ro"}, AppCx, true},
		{[]string{"Rx"}, AppCx, false},
		{[]string{"*"}, AppRx, true},
	} {
		if got := appAllowed(c.list, c.id); got != c.want {
			t.Errorf("appAllowed(%v, %d) = %v, want %v", c.list, c.id, got, c.want)
		}
	}
}
