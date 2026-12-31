//go:build linux

package app

import (
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

// The two P-CSCF sessions in SDP order, caller to callee. Only this lab's
// initial PCMA answer can install a pair. No peer or key goes in an error.
type drillPair [2]media.Snapshot

var drillCallID = regexp.MustCompile(`^[0-9a-f]{16}-[0-9a-f]{8}$`) // ua.InviteBody, sip.NewCallID("")

func (pair drillPair) validate(pairs int) ([2]media.SessionToken, error) {
	var tokens, none [2]media.SessionToken
	const base = 32000
	if pairs < 4 || pairs > (65536-base)/2 {
		return none, errors.New("invalid drill port pool")
	}
	id := pair[0].CallID
	if !drillCallID.MatchString(id) || pair[1].CallID != id || pair[0].Incarnation == pair[1].Incarnation {
		return none, errors.New("invalid drill call identity")
	}
	vip := netip.MustParseAddr(routedVIP)
	worker := netip.MustParseAddr(drillMediaIP)
	pcma := sdp.Codec{PT: "8", Name: "PCMA", Rate: 8000, AS: 80}
	used := map[int]bool{}
	var phones [2]netip.AddrPort
	for i, leg := range []string{"orig", "term"} {
		s := &pair[i]
		tokens[i] = media.SessionToken{Key: s.Key, CallID: id, Incarnation: s.Incarnation, Addr: s.Addr}
		if s.Key != calls.Key("pcscf", id, leg) || s.Addr != vip || !tokens[i].ValidIncarnation() {
			return none, errors.New("invalid drill leg identity")
		}
		if m := s.Recording; m != nil && (m.On || m.Why != "" || len(m.Parts) != 0) {
			return none, errors.New("recorded sessions are outside the drill")
		}
		if s.IfA != "" || s.IfB != "" || s.Transcode || len(s.CallerCodecs)+len(s.CalleeCodecs) != 0 ||
			s.SRTP != [2]bool{} || s.Held || s.Ringback || len(s.Streams) != 1 {
			return none, errors.New("unsupported drill session")
		}
		// Hold is the handset's capability. Held is the current state.
		// The default codec fallback extends the offer to the callee
		// (Bridged), but both phones actually choose PCMA.
		if !s.Hold[i] || s.Hold[1-i] || !slices.Equal(s.Takes[i], core.HandsetCodecs) ||
			len(s.Takes[1-i]) != 0 || s.Bridged != (i == 1) {
			return none, errors.New("unexpected drill handset settings")
		}
		st := &s.Streams[0]
		if !st.Audio || st.MediaLine != 0 || st.UDPTL || st.FaxTLS || st.Latched != [2][2]bool{} ||
			st.SRTP != [2]*media.SRTPState{} || st.Xcode != [2]*media.XcodeSpec{} {
			return none, errors.New("expected a fresh plain audio stream")
		}
		// The P-CSCF checks the answered SIP dialogs. Snapshot.Answered
		// controls ringback. SendFmt on both sides comes from the answer.
		// The terminating leg retains the offered AMR fallback in the
		// payload map. It must never replace either PCMA send format.
		if i == 1 && (st.Clock[96] != 8000 || st.Formats[96] != drillFallback()) {
			return none, errors.New("unexpected fallback format")
		}
		if len(st.Clock) != 1+i || st.Clock[8] != 8000 || len(st.Formats) != 1+i || st.Formats[8] != pcma ||
			st.SendFmt[0] == nil || *st.SendFmt[0] != pcma || st.SendFmt[1] == nil || *st.SendFmt[1] != pcma {
			return none, errors.New("expected the drill PCMA answer")
		}
		for _, p := range st.Ports {
			// Relay.Restore can borrow ports outside its pool.
			if p < base || p >= base+2*pairs || p%2 != 0 || used[p] {
				return none, errors.New("invalid drill relay port")
			}
			used[p] = true
		}
		rtp, err := netip.ParseAddrPort(st.Peers[i][0])
		if err != nil || !rtp.Addr().Is4() || rtp.Port() < 32768 || rtp.Port() == 65535 {
			return none, errors.New("invalid drill phone socket")
		}
		ip := rtp.Addr().As4()
		if ip[0] != 192 || ip[1] != 0 || ip[2] != 2 || ip[3] < 60 || ip[3] > 184 ||
			st.Peers[i][1] != netip.AddrPortFrom(rtp.Addr(), rtp.Port()+1).String() {
			return none, errors.New("unexpected drill phone address or RTCP peer")
		}
		phones[i] = rtp
	}
	if phones[0] == phones[1] {
		return none, errors.New("repeated drill phone socket")
	}
	// Both stream layouts and port ranges are known before indexing or
	// narrowing any peer port. The inner RTP and RTCP hops are reciprocal.
	for i := range pair {
		for sock, peer := range pair[i].Streams[0].Peers[1-i] {
			port := pair[1-i].Streams[0].Ports[i] + sock
			if peer != netip.AddrPortFrom(worker, uint16(port)).String() {
				return none, errors.New("drill relay peers do not match")
			}
		}
	}
	return tokens, nil
}

func drillFallback() sdp.Codec {
	return sdp.Codec{PT: "96", Name: "AMR", Rate: 8000, Dynamic: true, Fmtp: "mode-change-capability=2;max-red=0", AS: 80}
}

func testDrillPair() drillPair {
	const id = "fedcba0987654321-01234567"
	var pair drillPair
	for i, leg := range []string{"orig", "term"} {
		pcma := sdp.Codec{PT: "8", Name: "PCMA", Rate: 8000, AS: 80}
		s := &pair[i]
		s.Key, s.CallID, s.Addr = calls.Key("pcscf", id, leg), id, netip.MustParseAddr(routedVIP)
		s.Incarnation = [2]string{"11111111111111111111111111111111", "22222222222222222222222222222222"}[i]
		s.Hold[i], s.Bridged, s.Takes[i] = true, i == 1, slices.Clone(core.HandsetCodecs)
		s.Streams = []media.StreamSnapshot{{
			Audio: true, Ports: [2]int{32000 + 4*i, 32002 + 4*i},
			Clock: map[uint8]int{8: 8000}, Formats: map[uint8]sdp.Codec{8: pcma}, SendFmt: [2]*sdp.Codec{&pcma, &pcma},
		}}
	}
	pair[1].Streams[0].Clock[96] = 8000
	pair[1].Streams[0].Formats[96] = drillFallback()
	pair[0].Recording = &media.RecordingMark{}
	pair[0].Streams[0].Peers = [2][2]string{{"192.0.2.60:43001", "192.0.2.60:43002"}, {drillMediaIP + ":32004", drillMediaIP + ":32005"}}
	pair[1].Streams[0].Peers = [2][2]string{{drillMediaIP + ":32002", drillMediaIP + ":32003"}, {"192.0.2.184:45000", "192.0.2.184:45001"}}
	return pair
}

func TestDrillPair(t *testing.T) {
	pair := testDrillPair()
	got, err := pair.validate(4)
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range pair {
		want := media.SessionToken{Key: s.Key, CallID: s.CallID, Incarnation: s.Incarnation, Addr: s.Addr}
		if got[i] != want {
			t.Fatal("wrong drill session token")
		}
	}
	for _, n := range []int{-1, 3, 16769} {
		if _, err := pair.validate(n); err == nil {
			t.Error("accepted an invalid port pool")
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*drillPair)
	}{
		{"different call", func(p *drillPair) { p[1].CallID = "other" }},
		{"wrong key", func(p *drillPair) { p[0].Key = p[1].Key }},
		{"wrong holder address", func(p *drillPair) { p[1].Addr = netip.MustParseAddr(drillMediaIP) }},
		{"missing generation", func(p *drillPair) { p[0].Incarnation = "" }},
		{"same generation", func(p *drillPair) { p[1].Incarnation = p[0].Incarnation }},
		{"recording", func(p *drillPair) { p[0].Recording.On = true }},
		{"recording history", func(p *drillPair) { p[0].Recording.Parts = []media.RecordingPart{{}} }},
		{"held", func(p *drillPair) { p[0].Held = true }},
		{"protected", func(p *drillPair) { p[1].SRTP[0] = true }},
		{"protected stream", func(p *drillPair) { p[1].Streams[0].SRTP[1] = &media.SRTPState{} }},
		{"transcoder", func(p *drillPair) { p[0].Streams[0].Xcode[0] = &media.XcodeSpec{} }},
		{"fax", func(p *drillPair) { p[1].Streams[0].UDPTL = true }},
		{"missing stream", func(p *drillPair) { p[1].Streams = nil }},
		{"extra stream", func(p *drillPair) { p[0].Streams = append(p[0].Streams, media.StreamSnapshot{}) }},
		{"latched", func(p *drillPair) { p[0].Streams[0].Latched[0][1] = true }},
		{"incomplete answer", func(p *drillPair) { p[1].Streams[0].SendFmt[0] = nil }},
		{"wrong codec", func(p *drillPair) { p[0].Streams[0].SendFmt[1].Name = "PCMU" }},
		{"fallback used", func(p *drillPair) { f := drillFallback(); p[1].Streams[0].SendFmt[1] = &f }},
		{"extra format", func(p *drillPair) { p[0].Streams[0].Formats[9] = sdp.Codec{} }},
		{"wrong clock", func(p *drillPair) { p[1].Streams[0].Clock[8] = 16000 }},
		{"port outside pool", func(p *drillPair) { p[1].Streams[0].Ports[1] = 32008 }},
		{"odd port", func(p *drillPair) { p[0].Streams[0].Ports[0]++ }},
		{"port reuse", func(p *drillPair) { p[1].Streams[0].Ports[1] = 32000 }},
		{"foreign phone", func(p *drillPair) { p[0].Streams[0].Peers[0] = [2]string{"192.0.2.59:43001", "192.0.2.59:43002"} }},
		{"phone loop", func(p *drillPair) { p[0].Streams[0].Peers[0] = p[1].Streams[0].Peers[1] }},
		{"phone RTCP", func(p *drillPair) { p[1].Streams[0].Peers[1][1] = "192.0.2.184:45002" }},
		{"inner RTP", func(p *drillPair) { p[0].Streams[0].Peers[1][0] = drillMediaIP + ":32006" }},
		{"inner RTCP", func(p *drillPair) { p[1].Streams[0].Peers[0][1] = routedVIP + ":32003" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testDrillPair()
			tc.change(&p)
			if got, err := p.validate(4); err == nil || got != [2]media.SessionToken{} {
				t.Fatal("accepted unsupported pair or returned a partial token")
			}
		})
	}
}
