package pcscf

import (
	"bytes"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
)

func savedProtectedPhone() savedUE {
	u := mobileRestartPhone(protectedPhone+":6100", time.Now().Add(time.Hour))
	u.SA = &ipsec.SA{UE: u.Src.Addr(), PCSCF: netip.MustParseAddr("192.0.2.10"), Kernel: true,
		PortUC: 6100, PortUS: 6101, SPIUC: 31001, SPIUS: 31002, PortPC: 5100, PortPS: 5101, SPIPC: 4100, SPIPS: 4101,
		Alg: "hmac-sha-1-96", EAlg: "aes-cbc"}
	return u
}

func TestMobileRestartNoDowngrade(t *testing.T) {
	e := protectedEdge(t)
	e.hand.AcceptSaved = func([]byte) bool { return true }
	reject := func(why string, u savedUE) {
		t.Helper()
		if len(e.installRestored([]savedUE{u})) != 0 || e.StandbyPhones() != 0 || e.IPsec.Count() != 0 {
			t.Errorf("%s: retained a contact or reserved SPIs without protection", why)
		}
	}
	u := savedProtectedPhone()
	reject("disabled manager", u)
	u.SA.Kernel = false
	reject("never installed", u)
	u.RetiringSA, u.SA = u.SA, nil
	reject("only an expired retiring association", u)
	u.NextSA, u.RetiringSA, u.AssociationUntil = u.RetiringSA, nil, u.Expires
	reject("only a pending association", u)
	e.hand.AcceptSaved = nil
	if len(e.installRestored([]savedUE{savedProtectedPhone()})) != 1 {
		t.Fatal("ordinary restore with a disabled manager changed")
	}
}

func TestKernelMobileRestart(t *testing.T) {
	if os.Getenv("HYPERION_IPSEC_NETNS") != "1" {
		t.Skip("needs root in a dedicated network namespace (HYPERION_IPSEC_NETNS=1)")
	}
	e := protectedEdge(t)
	e.IPsec.Disabled = false
	e.hand.AcceptSaved = func([]byte) bool { return true }
	u := savedProtectedPhone()
	installed := *u.SA
	installed.Kernel = false
	installed.IK, installed.CK = bytes.Repeat([]byte{7}, 16), bytes.Repeat([]byte{8}, 16)
	if err := e.IPsec.Install(&installed); err != nil || !installed.Kernel {
		t.Fatalf("install: %v", err)
	}
	defer e.IPsec.Remove(&installed)
	reject := func(why string, u savedUE) {
		t.Helper()
		if len(e.installRestored([]savedUE{u})) != 0 || e.StandbyPhones() != 0 || e.IPsec.Count() != 0 {
			t.Fatalf("restored a phone despite %s", why)
		}
	}
	wrong := savedProtectedPhone()
	wrong.Src = netip.MustParseAddrPort("198.51.100.8:6100")
	reject("a different subscriber address", wrong)
	wrong = savedProtectedPhone()
	wrong.SA.PortUS++
	reject("a mismatched port", wrong)
	wrong = savedProtectedPhone()
	wrong.NextSA, wrong.AssociationUntil = savedProtectedPhone().SA, wrong.Expires
	wrong.NextSA.SPIPS++
	reject("a missing next association", wrong)
	wrong = savedProtectedPhone()
	wrong.SA.Kernel = false
	reject("an uninstalled association", wrong)
	if err := netlink.XfrmStateDel(&netlink.XfrmState{Dst: installed.UE.AsSlice(), Proto: netlink.XFRM_PROTO_ESP, Spi: int(installed.SPIUC)}); err != nil {
		t.Fatal(err)
	}
	reject("one missing outbound state", u)
	if err := e.IPsec.Install(&installed); err != nil {
		t.Fatal(err)
	}
	got := e.installRestored([]savedUE{u})
	if len(got) != 1 || got[0].SA == nil || !bytes.Equal(got[0].SA.IK, installed.IK) ||
		!bytes.Equal(got[0].SA.CK, installed.CK) || e.IPsec.Count() != 2 || e.StandbyPhones() != 1 {
		t.Fatal("complete kernel protection was not restored")
	}
}
