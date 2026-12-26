package app

import (
	"context"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// A voicemail platform whose URI is configured as a name-addr (a display
// name, angle brackets) gets the calls diverted to it with that URI alone
// as their Request-URI, its parameters kept, which a peer can parse; a
// value that is no URI diverts no call, as one that cannot be reached:
// the caller gets 480 and the call's record ends (R7-VM-URI). All traffic
// is on the startIMS fixture's loopback listeners.
func TestVoicemailURIForms(t *testing.T) {
	t.Run("name-addr", func(t *testing.T) {
		vm := newCarrier(t)
		addr := vm.tr.Local().String()
		a, dialog, res, call := callUnavailable(t, `"Voice mail" <sip:vm@`+addr+`;transport=udp>`)
		if res == nil || res.StatusCode != 200 || vm.inviteCount() != 1 {
			t.Fatalf("not diverted to voicemail: %v", res)
		}
		if got, want := vm.lastInvite().RequestURI, "sip:vm@"+addr+";transport=udp"; got != want {
			t.Errorf("Request-URI %q, want %q", got, want)
		}
		if bye, err := call.Hangup(t.Context(), dialog); err != nil || bye.StatusCode != 200 {
			t.Fatalf("hangup: %v, %v", bye, err)
		}
		eventuallyApp(t, "voicemail cleanup", func() bool { return a.Calls.LiveCount() == 0 })
	})
	t.Run("no URI", func(t *testing.T) {
		a, _, res, _ := callUnavailable(t, "<sip:vm@")
		if res == nil || res.StatusCode != 480 {
			t.Fatalf("got %v, want 480", res)
		}
		eventuallyApp(t, "call ended", func() bool { return a.Calls.LiveCount() == 0 })
		for _, c := range a.Calls.Recent(20, res.CallID()) {
			if c.CallID == res.CallID() && c.Function == "scscf" && c.Leg == "term" && (c.State != "failed" || c.Code != 480) {
				t.Errorf("terminating leg %s %d, want failed 480", c.State, c.Code)
			}
		}
	})
}

// callUnavailable calls a user whose profile the HSS cannot give (so the
// user is unavailable), with voicemail at vmURI for unavailable users.
func callUnavailable(t *testing.T, vmURI string) (*App, *ua.Dialog, *sip.Message, *ua.UA) {
	t.Helper()
	h := &fakeHSS{}
	h.start(t)
	h.node.Handle(d.AppSpec{ID: d.AppCx, Vendor: d.Vendor3GPP}, d.CmdServerAssignment, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
		imsi, number := h.lookup(req.Str(d.PublicIdentity))
		ans := req.Answer()
		ans.Add(d.VendorSpecificApplicationID.Group(d.VendorID.U32(d.Vendor3GPP), d.AuthApplicationID.U32(d.AppCx)), d.AuthSessionState.U32(1))
		if req.U32(d.ServerAssignmentType) == 3 {
			return ans.Result(d.ResultUnableToComply)
		}
		return ans.Result(d.ResultSuccess).Add(d.UserName.Str(imsi+"@"+testDomain), d.CxUserData.Str(profile(imsi, number)))
	})
	h.mu.Lock()
	h.scscf["001010000000002"] = "sip:scscf." + testDomain + ":26060"
	h.mu.Unlock()
	a, phone := startIMS(t, h, func(c *config.Config) {
		c.Routing.Voicemail = config.Voicemail{Enabled: true, URI: vmURI, On: []string{"unavailable"}}
	})
	caller := phone("001010000000001")
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	t.Cleanup(cancel)
	if err := caller.Register(ctx, 600); err != nil {
		t.Fatal(err)
	}
	dialog, res, err := caller.Call(ctx, forkTarget)
	if err != nil && res == nil {
		t.Fatalf("call: %v", err)
	}
	return a, dialog, res, caller
}
