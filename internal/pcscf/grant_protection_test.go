package pcscf

import (
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"testing"
)

func TestGrantProtection(t *testing.T) {
	m := &sip.Message{Method: sip.MethodRegister, Recv: &sip.RecvInfo{Proto: "UDP"}}
	check := func(protected, hasSA bool, want string) {
		t.Helper()
		if got := grantProtection(m, protected, hasSA); got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	}
	check(false, false, "unprotected_no_offer")
	check(false, true, "unprotected_no_offer")
	m.Add(sip.HdrSecurityClient, "ipsec-3gpp")
	check(false, true, "unprotected_with_offer")
	check(true, false, "protected_port_without_sa")
	check(true, true, "ipsec")
	m.Recv.Secure = true
	check(false, false, "tls")
}
