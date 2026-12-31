package scscf

import (
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/rf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// SharedLeg is what the nodes of a cluster keep of an answered call leg, so
// that another can carry it on when the one that set it up has gone. A node
// that only carries the leg along for its owner (calls.Call.Guest) uses none
// of it but the call and its trunk.
type SharedLeg struct {
	Call   calls.Call
	Trunk  *TrunkLeg
	Dialog *proxy.DialogState
	// Answers are the tags of the leg's answers when there are several
	// (core.Answers).
	Answers []string
	// Credit and Accounting are the leg's charging sessions, which the
	// cluster keeps only with cluster.recover_charging.
	Credit     *CreditState
	Accounting *rf.Session
}

// Share returns a live leg of the table as the cluster is to keep it, with its
// credit session if charging is true.
func Share(t *calls.Table, key string, charging bool) (SharedLeg, bool) {
	// Read all handles from one call. A replacement must not lend its
	// credit, routing state or dialog to a publication of the old call.
	var leg SharedLeg
	var d *proxy.Dialog
	var rs *roSession
	if !t.Update(key, func(c *calls.Call) {
		leg.Call = c.Bare()
		if tl, _ := c.Data["trunk"].(*trunkLeg); tl != nil {
			cp := *tl
			leg.Trunk = &cp
		}
		d, _ = c.Data["dialog"].(*proxy.Dialog)
		if a, _ := c.Data[core.DataAnswers].(core.Answers); len(a) > 1 {
			leg.Answers = a.Tags()
		}
		if charging {
			rs, _ = c.Data["ro"].(*roSession)
		}
	}) {
		return SharedLeg{}, false
	}
	// Session and dialog locks are taken outside the table.
	if d != nil {
		leg.Dialog = d.State()
	}
	if rs != nil {
		leg.Credit = rs.state()
	}
	return leg, true
}

// CarryOn makes a shared leg live on this node, as its owner's guest or, when
// the owner has gone, as its owner. It returns the live leg, which is another
// one if a request at the same moment was faster. tell has the takeover of
// this one leg reported as an event.
func (s *SCSCF) CarryOn(leg SharedLeg, tell bool) *calls.Call {
	c := s.sharedCall(leg)
	live := s.Calls.Start(c)
	if live == c && leg.Call.Guest == "" {
		s.took(leg, live, tell)
	}
	return live
}

// AdoptCarrier lets the floating holder install the call under a local
// revision guard. Charging, media and trunk callbacks run after unlock.
func (s *SCSCF) AdoptCarrier(leg SharedLeg, install func(*calls.Call) bool) bool {
	if leg.Call.Guest != "" || !leg.Call.Adopted || leg.Trunk == nil {
		return false
	}
	owner := s.sharedCall(leg)
	if !install(owner) {
		return false
	}
	s.took(leg, owner, false)
	return true
}

func (s *SCSCF) sharedCall(leg SharedLeg) *calls.Call {
	c := leg.Call
	// Publish the adopted policy and the leg together. A concurrent request
	// must not see a required trunk before it has its policy, nor may a late
	// replica replace a newer live leg's settings.
	c.Data = map[string]any{core.DataAnswers: core.AnswersOf(leg.Answers)}
	if leg.Trunk != nil {
		cp := *leg.Trunk
		c.Data["trunk"] = &cp
	}
	if c.Guest == "" && leg.Dialog != nil {
		c.Data["dialog"] = s.Node.RestoreDialog(c.CallID, leg.Dialog)
	}
	return &c
}

// Inherit makes a leg that this node has carried along for its owner its own,
// as the owner has gone. It reports whether the leg was a guest here.
func (s *SCSCF) Inherit(leg SharedLeg) bool {
	var d *proxy.Dialog
	if leg.Dialog != nil {
		d = s.Node.RestoreDialog(leg.Call.CallID, leg.Dialog)
	}
	var owner *calls.Call
	s.Calls.Update(leg.Call.Key, func(c *calls.Call) {
		if c.Guest != "" && calls.SameServingLeg(c, &leg.Call) {
			owner = c
			c.Guest, c.Adopted, c.Bequeathed = "", true, leg.Call.Bequeathed
			if d != nil {
				c.Data["dialog"] = d
			}
		}
	})
	if owner != nil {
		s.took(leg, owner, false)
	}
	return owner != nil
}

// EndShared records the end of a shared leg whose owner has gone: the call
// ended at another node, or with its owner. Its charging sessions are closed.
func (s *SCSCF) EndShared(leg SharedLeg, code int, reason, by string, at time.Time) {
	c := leg.Call
	c.Data = nil
	live := s.Calls.Start(&c)
	if live != &c {
		s.Calls.EndServingAt(live, leg.Call, code, reason, by, at)
		return
	}
	if leg.Credit != nil {
		s.resumeCredit(leg.Call, live, leg.Credit)
	}
	if s.Adopted != nil {
		s.Adopted(leg)
	}
	s.Calls.EndOwnedAt(leg.Call.Key, live, code, reason, by, at)
}

// took goes on with the charging of a leg this node has just taken over, has it
// count at its trunk, and tells of it.
func (s *SCSCF) took(leg SharedLeg, owner *calls.Call, tell bool) {
	c := leg.Call
	s.resumeCarrier(leg, owner)
	text := "Carrying on call " + c.CallID + " set up by another node"
	if leg.Credit != nil {
		s.resumeCredit(c, owner, leg.Credit)
	} else if c.Charged {
		text += ", without its credit session"
	}
	if s.Adopted != nil {
		s.Adopted(leg)
	}
	if tell {
		s.Emit("call.adopted", "scscf", c.Caller, text, map[string]any{"leg": c.Leg, "charged": leg.Credit != nil})
	}
}

// resumeCarrier runs after installation, outside the replication lock. The
// selected call may have ended, changed hands or been replaced since then.
// It can also be inherited more than once. Reserve capacity exactly once
// for the installed object. Charging still settles the old session separately.
func (s *SCSCF) resumeCarrier(leg SharedLeg, owner *calls.Call) {
	key := leg.Call.Key
	if leg.Trunk != nil {
		if st := s.Routing().Trunk(leg.Trunk.Trunk); st != nil {
			const slot = "adopted-trunk-slot"
			s.Calls.AttachResourceIf(key, owner,
				func(c *calls.Call) bool { return c.Guest == "" && c.Data[slot] == nil },
				func(c *calls.Call) { c.Data[slot] = st; st.Active.Add(1) },
				func(*calls.Call) { st.Active.Add(-1) })
		}
	}
	var resume bool
	var options core.MediaOptions
	s.Calls.Update(key, func(c *calls.Call) {
		if c != owner || c.Guest != "" || c.Data["media"] != nil || c.Media == "" {
			return
		}
		if tl, _ := c.Data["trunk"].(*trunkLeg); tl != nil {
			options.RequireRelay, options.Record = tl.RequireRelay, tl.Record
		}
		resume = true
	})
	if resume {
		s.ResumeLegOwned(key, owner, options)
	}
}

func (s *SCSCF) dialogOf(key string) *proxy.Dialog {
	d, _ := s.Calls.Value(key, "dialog").(*proxy.Dialog)
	return d
}

// keepDialog keeps the dialog a 2xx establishes (core.Env.KeepDialog). It
// comes before the leg counts as answered, when the leg is shared. Another
// phone's answer is shared as well.
func (s *SCSCF) keepDialog(key string, r *proxy.Request, b *proxy.Branch, resp *sip.Message) {
	if s.KeepDialog(key, r, b, resp, func(d *proxy.Dialog) { d.Shared = s.ReplicaDialog != nil }) && s.LegChanged != nil {
		go s.LegChanged(key)
	}
}

// retarget notes a party's new remote target in the leg's dialog, and shares
// it.
func (s *SCSCF) retarget(key, side, uri string) {
	if tag, callee := strings.CutPrefix(side, peerCallee); callee && s.AnsweredBefore(key, tag) {
		return // of another answer than the one the leg goes on with
	}
	if d := s.dialogOf(key); d != nil && d.Retarget(side != peerCaller, uri) && s.LegChanged != nil {
		go s.LegChanged(key)
	}
}

// EndCall cuts off an answered call this S-CSCF carries (one of its legs):
// BYE to both parties along the call's route set, past a TAS that has died
// with its node, and to a carrier through the core that holds the trunk's
// address by now. An emergency call's is sent as it always has been.
func (s *SCSCF) EndCall(key string, rel core.Release, wait time.Duration) (caller, callee int, ok bool) {
	if d := s.dialogOf(key); d != nil {
		d.SkipRoutes(s.stoppedTAS)
		if c, _ := s.Calls.Snapshot(key); !c.Emergency {
			d.ThroughHolder(s.away)
		}
	}
	return s.EndCallFrom(s.Node, key, rel, wait)
}
