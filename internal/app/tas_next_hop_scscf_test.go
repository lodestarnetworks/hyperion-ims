package app

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// tasConfiguredSCSCF is the S-CSCF the TAS is configured with in the test
// below (tas.scscf), at an address outside the IMS core the rig knows.
const tasConfiguredSCSCF = "127.0.0.71:26071"

// TestTASInDialogConfiguredSCSCF (R9-TAS-SCSCF-TEST): the TAS relays a
// request in a dialog to the S-CSCF it is configured with (tas.scscf)
// when that address is not otherwise in the IMS core (an S-CSCF on
// another host that sip_guard.trusted does not list), but only at the
// address and port configured: the same address at another port, where
// any other service may listen, is outside the core as any address is.
// The request is refused 403 there and counted, by either of the TAS's
// entries.
func TestTASInDialogConfiguredSCSCF(t *testing.T) {
	a, _ := startTAS(t, func(cfg *config.Config) { cfg.TAS.SCSCF = "sip:" + tasConfiguredSCSCF })
	// Only the rig's own address is in the core.
	a.Engine.SetCore([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	_, atSCSCF := dialogPeer(t, tasConfiguredSCSCF, "scscf")
	_, atOtherPort := dialogPeer(t, "127.0.0.71:26079", "other")
	core := trustSender(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cseq := 10
	for _, leg := range []string{"o", "t"} {
		tasEntry := "<sip:" + tasAddr.String() + ";lr;tas=" + leg + ">"
		cseq++
		res, err := core.Do(ctx, tasDialogRequest(core, sip.MethodInfo, cseq, tasEntry, "<sip:"+tasConfiguredSCSCF+";lr>"), tasAddr, nil)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("INFO by the ;tas=%s entry to the configured S-CSCF: %v %+v", leg, err, res)
		}
		if nextRequest(atSCSCF, sip.MethodInfo, 2*time.Second) == nil {
			t.Fatalf("the INFO by the ;tas=%s entry never reached the configured S-CSCF", leg)
		}
		cseq++
		res, err = core.Do(ctx, tasDialogRequest(core, sip.MethodInfo, cseq, tasEntry, "<sip:127.0.0.71:26079;lr>"), tasAddr, nil)
		if err != nil || res.StatusCode != 403 {
			t.Fatalf("INFO by the ;tas=%s entry to another port of the S-CSCF's address: %v %+v, want 403", leg, err, res)
		}
	}
	noneAt(t, 1500*time.Millisecond, atOtherPort)
	if got := promCounter(a, "ims_sessions_total", `function="tas"`, `leg="dialog"`, `result="route_not_core"`); got != 2 {
		t.Errorf("TAS dialog requests counted route_not_core: %v, want 2", got)
	}
}
