package scscf

import (
	"context"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// An application server beside this node that a user's initial filter
// criteria name, at a port where no SIP listener of this node is, takes
// requests there inside its dialogs only: an initial request, whose From
// and To its sender writes as it likes, does not reach it by naming a
// user who has one, any more than another port of this node. This node's
// own servers (tas.name, sms.name) keep their endpoints (R7-AS-INITIAL).
func TestASEndpointInitial(t *testing.T) {
	s := newExitSCSCF(t)
	req := func(method, ruri, from, to string) *sip.Message {
		return &sip.Message{Method: method, RequestURI: ruri, Headers: []sip.Header{
			{Name: sip.HdrFrom, Value: from},
			{Name: sip.HdrTo, Value: to},
			{Name: sip.HdrCallID, Value: "as-initial"},
			{Name: sip.HdrCSeq, Value: "1 " + method},
		}}
	}
	// alice's initial filter criteria name sip:198.51.100.140:5096.
	const mallory, alice, bob = "<sip:mallory@ims.example>", "<sip:alice@ims.example>", "<sip:bob@ims.example>"
	const server = "sip:+447700900000@198.51.100.140:5096"
	for _, tc := range []struct {
		name string
		m    *sip.Message
		dst  string // "" for refused
	}{
		{"an INVITE to alice", req("INVITE", server, mallory+";tag=m", alice), ""},
		{"an INVITE from alice", req("INVITE", server, alice+";tag=a", bob), ""},
		{"a MESSAGE to alice", req("MESSAGE", server, mallory+";tag=m", alice), ""},
		{"an OPTIONS to alice", req("OPTIONS", server, mallory+";tag=m", alice), ""},
		{"a SUBSCRIBE in alice's dialog", req("SUBSCRIBE", server, mallory+";tag=m", alice+";tag=b"), "UDP 198.51.100.140:5096"},
		{"a BYE in alice's dialog", req("BYE", server, alice+";tag=a", mallory+";tag=m"), "UDP 198.51.100.140:5096"},
	} {
		dsts, code, reason := s.offnetHop(context.Background(), tc.m)
		switch {
		case tc.dst == "" && code != 403:
			t.Errorf("%s: %d %q %v, want 403", tc.name, code, reason, dsts)
		case tc.dst != "" && (code != 0 || len(dsts) == 0 || dsts[0].Proto+" "+dsts[0].Addr.String() != tc.dst):
			t.Errorf("%s: %d %q %v, want pinned to %s", tc.name, code, reason, dsts, tc.dst)
		}
	}

	// This node's TAS and SMSC, at the endpoints their names give.
	cfg := config.Default()
	cfg.Routing.Trunks = s.Cfg().Routing.Trunks
	cfg.TAS.Enabled, cfg.TAS.Name = true, "sip:198.51.100.140:5097"
	cfg.SMS.Enabled, cfg.SMS.Name = true, "sip:198.51.100.140:5098"
	s.SetConfig(cfg)
	for _, ruri := range []string{"sip:conf@198.51.100.140:5097", "sip:sms@198.51.100.140:5098"} {
		dsts, code, reason := s.offnetHop(context.Background(), req("INVITE", ruri, mallory+";tag=m", bob))
		if code != 0 || len(dsts) == 0 || dsts[0].Addr.String() != ruri[strings.IndexByte(ruri, '@')+1:] {
			t.Errorf("%s: %d %q %v, want pinned", ruri, code, reason, dsts)
		}
	}
	if _, code, _ := s.offnetHop(context.Background(), req("INVITE", server, mallory+";tag=m", alice)); code != 403 {
		t.Errorf("alice's server beside this node's own: %d, want 403", code)
	}
}
