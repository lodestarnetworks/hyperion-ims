package app

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
)

// Location succeeds but the serving node cannot fetch the subscriber profile.
// All traffic is on the startIMS fixture's loopback listeners.
func TestNoStaleTermLegWhenProfileLookupFails(t *testing.T) {
	t.Run("unavailable", func(t *testing.T) { checkFailedProfile(t, nil) })
	t.Run("voicemail", func(t *testing.T) { checkFailedProfile(t, newCarrier(t)) })
}

func checkFailedProfile(t *testing.T, vm *fakeCarrier) {
	t.Helper()
	h := &fakeHSS{}
	h.start(t)
	var failed atomic.Int32
	h.node.Handle(d.AppSpec{ID: d.AppCx, Vendor: d.Vendor3GPP}, d.CmdServerAssignment, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		imsi, number := h.lookup(req.Str(d.PublicIdentity))
		ans := req.Answer()
		ans.Add(d.VendorSpecificApplicationID.Group(d.VendorID.U32(d.Vendor3GPP), d.AuthApplicationID.U32(d.AppCx)), d.AuthSessionState.U32(1))
		if req.U32(d.ServerAssignmentType) == 3 {
			failed.Add(1)
			return ans.Result(d.ResultUnableToComply)
		}
		return ans.Result(d.ResultSuccess).Add(d.UserName.Str(imsi+"@"+testDomain), d.CxUserData.Str(profile(imsi, number)))
	})
	h.mu.Lock()
	h.scscf["001010000000002"] = "sip:scscf." + testDomain + ":26060"
	h.mu.Unlock()
	a, phone := startIMS(t, h, func(c *config.Config) {
		c.Routing.Voicemail.Enabled = false
		if vm != nil {
			c.Routing.Voicemail = config.Voicemail{Enabled: true, URI: "sip:vm@" + vm.tr.Local().String(), On: []string{"unavailable"}}
		}
	})
	caller := phone("001010000000001")
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	if err := caller.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	dialog, res, err := caller.Call(ctx, forkTarget)
	if vm != nil {
		if err != nil || res == nil || res.StatusCode != 200 || vm.inviteCount() != 1 || failed.Load() != 1 {
			t.Fatalf("expected voicemail after failed lookup: %v, %v", res, err)
		}
		if bye, err := caller.Hangup(ctx, dialog); err != nil || bye.StatusCode != 200 {
			t.Fatalf("voicemail hangup: %v, %v", bye, err)
		}
		eventuallyApp(t, "voicemail cleanup", func() bool { return a.Calls.LiveCount() == 0 })
		for _, c := range a.Calls.Recent(20, res.CallID()) {
			if c.CallID == res.CallID() && c.Function == "scscf" && c.Leg == "term" && c.State == "ended" && !c.Answered.IsZero() {
				return
			}
		}
		t.Fatal("voicemail lost its answered terminating record")
	}
	if res == nil || res.StatusCode != 480 || failed.Load() != 1 {
		t.Fatalf("fixture: expected a single failed profile lookup and a 480, got %d lookups, response %v, err %v", failed.Load(), res, err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && a.Calls.LiveCount() != 0 {
		time.Sleep(10 * time.Millisecond)
	}
	for _, c := range a.Calls.Live() {
		if c.CallID == res.CallID() {
			t.Errorf("after final SIP 480 an extra %s/%s leg is still marked %q", c.Function, c.Leg, c.State)
		}
	}

	records := 0
	for _, c := range a.Calls.Recent(20, res.CallID()) {
		if c.CallID == res.CallID() && c.Function == "scscf" && c.Leg == "term" {
			records++
			if c.State != "failed" || c.Code != 480 || !c.Answered.IsZero() {
				t.Errorf("expected a failed terminating leg with code 480, got %s %d", c.State, c.Code)
			}
		}
	}
	if records != 1 {
		t.Errorf("terminating call records = %d, want one", records)
	}
}
