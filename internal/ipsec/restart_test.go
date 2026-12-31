package ipsec

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/vishvananda/netlink"
)

type restartTable struct {
	states   []*netlink.XfrmState
	policies []*netlink.XfrmPolicy
}

func (k restartTable) XfrmStateGet(id *netlink.XfrmState) (*netlink.XfrmState, error) {
	for _, st := range k.states {
		if st != nil && sameState(st, id) {
			return st, nil
		}
	}
	return nil, os.ErrNotExist
}

func (k restartTable) XfrmPolicyGet(id *netlink.XfrmPolicy) (*netlink.XfrmPolicy, error) {
	for _, p := range k.policies {
		if p != nil && samePolicy(p, id) {
			return p, nil
		}
	}
	return nil, os.ErrNotExist
}

func TestMobileRestartProtection(t *testing.T) {
	original := SA{UE: netip.MustParseAddr("2001:db8::2"), PCSCF: netip.MustParseAddr("2001:db8::1"),
		PortUC: 6100, PortUS: 6101, SPIUC: 31001, SPIUS: 31002, PortPC: 5100, PortPS: 5101, SPIPC: 4100, SPIPS: 4101,
		Alg: "hmac-sha-1-96", EAlg: "aes-cbc", IK: bytes.Repeat([]byte{7}, 16), CK: bytes.Repeat([]byte{8}, 16),
		Kernel: true, Turn: 3, Received: [2]Received{{Seq: 10, Seen: 3}, {Seq: 8, Seen: 1}}}
	disk := original
	disk.IK, disk.CK, disk.Received, disk.Turn = nil, nil, [2]Received{}, 2
	table := func() restartTable {
		states, err := original.states()
		if err != nil {
			t.Fatal(err)
		}
		return restartTable{states, original.policies()}
	}
	reject := func(what string, k restartTable) {
		t.Helper()
		sa := disk
		if sa.recallForRestart(k) || sa.IK != nil || sa.CK != nil || sa.Turn != disk.Turn || sa.Received != disk.Received {
			t.Errorf("%s: incomplete agreement accepted or partially restored", what)
		}
	}
	back := disk
	if !back.recallForRestart(table()) || !bytes.Equal(back.IK, original.IK) || !bytes.Equal(back.CK, original.CK) ||
		back.Turn != original.Turn || back.Received != original.Received {
		t.Fatal("could not recover the complete agreement")
	}
	for i := range 4 {
		k := table()
		k.states[i] = nil
		reject("missing state", k)
		k = table()
		k.policies[i] = nil
		reject("missing policy", k)
	}
	k := table()
	k.states[1].Src = net.ParseIP("2001:db8::3")
	reject("same destination and SPI, other source", k)
	k = table()
	k.states[2].Replay.OSeq = 1
	reject("previous turn", k)
	k = table()
	k.states[0].Auth.Key = nil
	reject("unavailable integrity key", k)
	k = table()
	k.states[3].Crypt.Key = bytes.Repeat([]byte{9}, 16)
	reject("inconsistent agreement", k)
	k = table()
	k.policies[2].Tmpls[0].Spi++
	reject("policy names another association", k)
	k = table()
	k.policies[3].Tmpls[0].Optional = 1
	reject("optional protection", k)
}
