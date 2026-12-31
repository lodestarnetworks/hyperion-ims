package media

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

// Even a call with both sides on IPv6 travels with the paired edge's
// IPv4 election. The original socket addresses and ports do not change.
func TestDualStackMobileRelay(t *testing.T) {
	v4, v6 := netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()
	failover.SetFloating([]netip.Addr{v4, v6})
	defer failover.SetFloating(nil)
	for _, tc := range []struct {
		name, a, b     string
		caller, callee netip.Addr
		implicit       bool
	}{
		{"v6 phone to v4 core", "access6", "core", v6, v4, false},
		{"v4 core to v6 phone", "core", "access6", v4, v6, false},
		{"v4 phone to v6 core", "access", "core", v4, v6, false},
		{"v6 core to v4 phone", "core", "access", v6, v4, false},
		{"v6 only", "access6", "core", v6, v6, false},
		{"v4 only", "access", "core", v4, v4, false},
		{"v6 phone to default core", "access6", "core", v6, v4, true},
		{"default core to v6 phone", "core", "access6", v4, v6, true},
		{"default phone and core", "access", "core", v4, v4, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core := tc.callee
			if tc.a == "core" {
				core = tc.caller
			}
			newEdge := func() *Relay {
				ifaces := []Interface{{Bind: v4}, {Name: "access6", Bind: v6}}
				if !tc.implicit {
					ifaces = append(ifaces, Interface{Name: "access", Bind: v4}, Interface{Name: "core", Bind: core})
				}
				r := relay(t, ifaces...)
				r.SetMobilePair(v4, v6)
				return r
			}
			owner, standby := newEdge(), newEdge()
			free := standby.FreePorts()
			a, b := newParty(t, tc.caller.String(), 0xa), newParty(t, tc.callee.String(), 0xb)
			body := func(p *party, proto string, keys ...cryptoLine) []byte {
				s := srtpSDP(p, proto, keys...)
				return bytes.ReplaceAll(s, []byte("IP4 ::1"), []byte("IP6 ::1"))
			}
			key, err := newCrypto("1", suite(t, "AES_CM_128_HMAC_SHA1_80"))
			if err != nil {
				t.Fatal(err)
			}
			d := SDP{Key: "pcscf|call|orig", CallID: "call", CallerIface: tc.a, CalleeIface: tc.b,
				FromCaller: true, CallerSRTP: true, Body: body(a, "RTP/SAVP", key)}
			offer, err := owner.Offer(t.Context(), d)
			if err != nil {
				t.Fatal(err)
			}
			d.FromCaller, d.Body = false, body(b, "RTP/AVP")
			answer, err := owner.Answer(t.Context(), d)
			if err != nil {
				t.Fatal(err)
			}
			toA, toB := target(t, answer), target(t, offer)
			if toA.Addr() != tc.caller || toB.Addr() != tc.callee {
				t.Fatalf("unexpected relay sockets %s, %s", toA, toB)
			}
			proto, lines := cryptoOf(t, answer)
			if proto != "RTP/SAVP" || len(lines) != 1 {
				t.Fatal("caller SRTP was not negotiated")
			}
			tx, err := newSRTPContext(key.Key)
			if err != nil {
				t.Fatal(err)
			}
			rx, err := newSRTPContext(lines[0].Key)
			if err != nil {
				t.Fatal(err)
			}
			seq := uint16(65533)
			talk := func() {
				t.Helper()
				for range 6 {
					plain := rtpPacket(a.ssrc, seq, make([]byte, 160))
					enc, err := tx.protectRTP(nil, plain)
					if err != nil {
						t.Fatal(err)
					}
					a.write(t, toA, enc)
					if !bytes.Equal(b.recvRaw(time.Second), plain) {
						t.Fatalf("missing or wrong caller packet %d", seq)
					}
					back := rtpPacket(b.ssrc, seq, make([]byte, 160))
					b.write(t, toB, back)
					got, err := rx.unprotectRTP(a.recvRaw(time.Second))
					if err != nil || !bytes.Equal(got, back) {
						t.Fatalf("missing or wrong protected packet %d: %v", seq, err)
					}
					seq++
				}
			}
			talk() // sequence numbers wrap before the snapshot
			s, ok := owner.Snapshot(d.Key)
			want := MobileBindings{IPv6: v6, Caller: tc.caller, Callee: tc.callee}
			label := func(name string) string {
				if tc.implicit && name != "access6" {
					return ""
				}
				return name
			}
			if !ok || s.Addr != v4 || s.Mobile == nil || *s.Mobile != want || s.IfA != label(tc.a) || s.IfB != label(tc.b) {
				t.Fatal("copy omitted or changed its mobile address pair")
			}
			raw, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			var snap Snapshot
			if err := json.Unmarshal(raw, &snap); err != nil {
				t.Fatal(err)
			}
			token, ok := owner.ActiveToken(d.Key)
			if !ok || token.Addr != v4 || !owner.DeleteActive(token) {
				t.Fatal("owner did not account for the paired call")
			}
			for range 2 {
				if err := standby.Restore(snap); err != nil {
					t.Fatal(err)
				}
			}
			if len(standby.Activate(v6)) != 0 || standby.Carries(d.Key) {
				t.Fatal("companion address alone promoted a call")
			}
			wantKeys := []string{d.Key}
			if !slices.Equal(standby.Activate(v4), wantKeys) || !slices.Equal(standby.FloatingSessions(v4), wantKeys) || !standby.Learn(snap) {
				t.Fatal("paired call missing on promotion")
			}
			talk()
			again, ok := standby.Snapshot(d.Key)
			if !ok || again.Mobile == nil || *again.Mobile != want || again.Streams[0].Ports != s.Streams[0].Ports {
				t.Fatal("new owner changed the call's bindings")
			}
			if !slices.Equal(standby.Standby(v4), wantKeys) || !standby.DropStandby(d.Key) || standby.FreePorts() != free {
				t.Fatal("failed to release the phone and core ports")
			}
		})
	}
}

func TestDualStackMobileReplicaChecks(t *testing.T) {
	v4, v6 := netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()
	other := netip.MustParseAddr("2001:db8::1")
	failover.SetFloating([]netip.Addr{v4, v6, other})
	defer failover.SetFloating(nil)
	s := Snapshot{Key: "pcscf|call|term", CallID: "call", Incarnation: newIncarnation(), Addr: v4,
		IfA: "access6", Mobile: &MobileBindings{IPv6: v6, Caller: v6, Callee: v4}}
	v4if, v6if := Interface{Bind: v4}, Interface{Name: "access6", Bind: v6}
	unpaired := relay(t, v4if, v6if)
	if unpaired.Restore(s) == nil {
		t.Fatal("independent addresses restored a pair")
	}
	edge := relay(t, v4if, v6if)
	edge.SetMobilePair(v4, v6)
	if err := edge.Restore(s); err != nil {
		t.Fatal(err)
	}
	before := edge.sessions[s.Key]
	var bad []Snapshot
	for _, edit := range []func(*Snapshot){
		func(x *Snapshot) { x.Mobile = nil },
		func(x *Snapshot) { x.Incarnation = "" },
		func(x *Snapshot) { x.CallID = "other" },
		func(x *Snapshot) { x.Addr = v6 },
		func(x *Snapshot) { x.Mobile.IPv6 = other },
		func(x *Snapshot) { x.Mobile.Caller = v4 },
		func(x *Snapshot) { x.Mobile.Callee = v6 },
		func(x *Snapshot) { x.IfB = "missing" }, // fallback would bind to v4
		func(x *Snapshot) { x.IfA, x.IfB = x.IfB, x.IfA; x.Mobile.Caller, x.Mobile.Callee = v4, v6 },
	} {
		x, m := s, *s.Mobile
		x.Mobile = &m
		edit(&x)
		bad = append(bad, x)
		if edge.Restore(x) == nil || edge.sessions[s.Key] != before {
			t.Fatalf("bad copy %d updated or removed the existing standby", len(bad))
		}
	}
	edge.Activate(v4)
	for i, x := range bad {
		if edge.Learn(x) {
			t.Fatalf("learnt active state from wrong pair %d", i+1)
		}
	}
	// Independent carrier sessions still use the first floating interface.
	s.Key, s.Mobile, s.Addr = "scscf|carrier|orig", nil, v6
	if err := edge.Restore(s); err != nil || !slices.Equal(edge.Activate(v6), []string{s.Key}) {
		t.Fatalf("unexpected change to independent carrier relay: %v", err)
	}
}
