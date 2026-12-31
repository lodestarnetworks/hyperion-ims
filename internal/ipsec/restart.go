package ipsec

import "github.com/vishvananda/netlink"

// RecallForRestart accepts a saved association only if the kernel still protects
// both signalling flows in both directions. The saved record contains no keys.
// A missing or unreadable part means the handset has to register again.
func (m *Manager) RecallForRestart(sa *SA) bool {
	return m != nil && !m.Disabled && m.h != nil && sa != nil && sa.Kernel && sa.recallForRestart(m.h)
}

type restartKernel interface {
	XfrmStateGet(*netlink.XfrmState) (*netlink.XfrmState, error)
	XfrmPolicyGet(*netlink.XfrmPolicy) (*netlink.XfrmPolicy, error)
}

func (sa *SA) recallForRestart(kernel restartKernel) bool {
	ue, pc := sa.UE.Unmap(), sa.PCSCF.Unmap()
	if !ue.IsValid() || !pc.IsValid() || ue.IsUnspecified() || pc.IsUnspecified() || ue.BitLen() != pc.BitLen() || ue == pc ||
		sa.SPIPC == 0 || sa.SPIPS == 0 || sa.SPIUC == 0 || sa.SPIUS == 0 ||
		sa.SPIPC == sa.SPIPS || sa.SPIUC == sa.SPIUS || sa.Turn < 0 || sa.Turn > maxTurn {
		return false
	}
	for _, port := range []int{sa.PortUC, sa.PortUS, sa.PortPC, sa.PortPS} {
		if port < 1 || port > 65535 {
			return false
		}
	}

	// A lookup by destination and SPI alone might find somebody else's SA.
	// Check the source as well, and that all four belong to one agreement.
	current := *sa
	var states []*netlink.XfrmState
	for i, id := range sa.ids() {
		got, err := kernel.XfrmStateGet(id)
		if err != nil || got == nil || !sameState(got, id) || !got.Src.Equal(id.Src) ||
			got.Mode != id.Mode || got.Reqid != id.Reqid || got.Replay == nil {
			return false
		}
		if i == 0 {
			current.IK, current.CK = recalledKey(got.Auth), recalledKey(got.Crypt)
			states, err = current.states()
			if err != nil {
				return false
			}
		}
		want := states[i]
		if got.ReplayWindow != want.ReplayWindow || !sameAlgo(got.Auth, want.Auth) ||
			got.Auth.TruncateLen != want.Auth.TruncateLen || !sameAlgo(got.Crypt, want.Crypt) {
			return false
		}
		if i < toUE {
			current.Received[i] = current.Received[i].With(Received{got.Replay.Seq, got.Replay.BitMap})
		} else {
			turn := int(got.Replay.OSeq >> turnBits)
			if turn < sa.Turn {
				return false
			}
			current.Turn = max(current.Turn, turn)
		}
	}
	// A state alone does not require traffic between these ports to use it.
	for _, want := range sa.policies() {
		got, err := kernel.XfrmPolicyGet(want)
		if err != nil || got == nil || got.Src == nil || got.Dst == nil || !samePolicy(got, want) ||
			got.Proto != want.Proto || got.Priority != want.Priority || got.Action != want.Action || len(got.Tmpls) != 1 {
			return false
		}
		a, b := got.Tmpls[0], want.Tmpls[0]
		if !a.Src.Equal(b.Src) || !a.Dst.Equal(b.Dst) || a.Spi != b.Spi || a.Reqid != b.Reqid ||
			a.Mode != b.Mode || a.Proto != b.Proto || a.Optional != b.Optional {
			return false
		}
	}
	*sa = current
	return true
}
