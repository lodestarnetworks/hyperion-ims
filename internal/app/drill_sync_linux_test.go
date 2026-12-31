//go:build linux

package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// The lab controller acknowledges a change only after its relay workers do.
// Bound both opening the socket and waiting for the reply in a SIP callback.
func drillPlaneRPC(path string, op drillOperation) error {
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	if err := json.NewEncoder(conn).Encode(op); err != nil {
		return err
	}
	var ack bool
	if err := json.NewDecoder(conn).Decode(&ack); err != nil {
		return err
	}
	if !ack {
		return errors.New("relay did not acknowledge the change")
	}
	return nil
}

// syncDrillPlane is wired once in the isolated node before the first phone
// registers. The drill has one answer per call, with no forks or renegotiation.
// Only the current holder can install or release a pair.
func syncDrillPlane(t *testing.T, a *App, s lossSpec) {
	vip := netip.MustParseAddr(s.Role.Float)
	apply := func(op drillOperation) {
		if !a.float.holds(vip) || !a.Cluster.ClaimsStand() {
			t.Error("relay control lost the floating address")
			return
		}
		if err := drillPlaneRPC(s.Role.Plane, op); err != nil {
			t.Errorf("relay control (install=%t): %v", op.Install != nil, err)
		}
	}

	// Bind the two exact relay incarnations to the originating leg's lifetime.
	// Either phone can hang up. Only the originating leg's end releases them.
	type lifetime struct {
		key               string
		created, answered time.Time
	}
	type binding struct {
		tokens  [2]media.SessionToken
		install sync.Once
	}
	// Keep an ended lifetime until the end of this bounded run (at most
	// 1,002 answers). A late 2xx cannot recreate a released pair.
	var bound sync.Map // lifetime -> *binding
	prev := a.Calls.OnEnd
	a.Calls.OnEnd = func(c calls.Call) {
		if prev != nil {
			prev(c)
		}
		if c.Function != "pcscf" || c.Leg != "orig" || c.State != "ended" || c.Emergency || !a.float.holds(vip) || !a.Cluster.ClaimsStand() {
			return
		}
		v, ok := bound.Load(lifetime{c.Key, c.Created, c.Answered})
		if !ok {
			t.Error("ended call lacks a matching relay pair")
			return
		}
		b := v.(*binding)
		// Wait for an in-flight installation or close the gate on a
		// successor which learned the pair only when it saw the BYE.
		b.install.Do(func() {})
		apply(drillOperation{Delete: &b.tokens})
	}

	a.TM.SetTrace(func(out bool, proto string, local, remote netip.AddrPort, data []byte) {
		// Preserve the configured observer and its guard (App.apply).
		if a.Env.Cfg().Trace.Enabled {
			if g := a.Engine.Guard.Load(); g != nil && !out && g.Banned(remote.Addr()) {
				return
			}
			a.Trace.Capture(out, proto, local, remote, data)
		}
		if local.Addr() != vip || local.Port() != 5060 {
			return
		}
		if out {
			if !bytes.HasPrefix(data, []byte("SIP/2.0 2")) || !bytes.Contains(data, []byte(" INVITE\r\n")) {
				return
			}
		} else if !bytes.HasPrefix(data, []byte("BYE ")) {
			return
		}
		m, err := sip.Parse(data)
		if err != nil || m.CallID() == "" || !a.float.holds(vip) || !a.Cluster.ClaimsStand() {
			return
		}
		var legs [2]calls.Call
		for i, side := range [...]string{"orig", "term"} {
			c, ok := a.Calls.Snapshot(calls.Key("pcscf", m.CallID(), side))
			if !ok || c.State != "answered" || c.Answered.IsZero() || c.Emergency || c.Media != "builtin" {
				return
			}
			legs[i] = c
		}
		orig, term := legs[0], legs[1]
		peer := remote.Addr().String()
		caller := peer == orig.UE && m.FromTag() == orig.FromTag && m.ToTag() == orig.ToTag
		var pair drillPair
		var tokens [2]media.SessionToken
		r := a.relay.Load()
		if out {
			// The UDP trace runs before WriteToUDPAddrPort. Delay the final
			// answer to the caller until both relay legs are ready.
			if !caller || m.StatusCode/100 != 2 || m.CSeqMethod() != sip.MethodInvite {
				return
			}
			for i, leg := range legs {
				snap, ok := r.Snapshot(leg.Key)
				if !ok {
					t.Error("no active relay snapshot for answered call")
					return
				}
				pair[i] = snap
			}
			tokens, err = pair.validate(s.Role.Pairs)
			if err != nil {
				t.Errorf("invalid relay pair at answer: %v", err)
				return
			}
		} else {
			// A successor never saw the answer. Remember the current pair
			// before BYE processing detaches either leg. This observation
			// alone never deletes anything. The normal P-CSCF must end it.
			callee := peer == term.UE && m.FromTag() == term.ToTag && m.ToTag() == term.FromTag
			if (!caller && !callee) || m.Method != sip.MethodBye || m.CSeqMethod() != sip.MethodBye {
				return
			}
			for i, leg := range legs {
				token, ok := r.ActiveToken(leg.Key)
				if !ok {
					return // retransmission during teardown
				}
				tokens[i] = token
			}
		}
		if tokens[0].Addr != vip || tokens[0].CallID != orig.CallID || !r.PairActive(tokens) {
			return
		}
		v, _ := bound.LoadOrStore(lifetime{orig.Key, orig.Created, orig.Answered}, &binding{tokens: tokens})
		b := v.(*binding)
		if b.tokens != tokens {
			t.Error("relay incarnations changed during a fixed drill call")
			return
		}
		if out {
			b.install.Do(func() {
				if r.PairActive(b.tokens) {
					apply(drillOperation{Install: &pair})
				}
			})
		}
	})
}
