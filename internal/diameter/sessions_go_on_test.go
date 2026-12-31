package diameter

import (
	"testing"
	"time"
)

// TestSessionsGoOn: a node whose sessions another one may go on with says nothing
// by which its peers could take them for over once it has started again: no
// Origin-State-Id, on connections of either side and in answers to watchdogs.
func TestSessionsGoOn(t *testing.T) {
	for _, on := range []bool{false, true} {
		server := NewNode(Config{OriginHost: "pcrf.test", OriginRealm: "test", AllowUnknownPeers: true, Logger: quietLog()})
		server.Advertise(AppSpec{ID: AppCx, Vendor: Vendor3GPP})
		defer server.Close(t.Context())
		addr := listenOn(t, server, "127.0.0.1")
		n := NewNode(Config{OriginHost: "pcscf.test", OriginRealm: "test", AllowUnknownPeers: true, SessionsGoOn: on, Logger: quietLog(),
			Peers: []PeerConfig{{Host: "pcrf.test", Realm: "test", Address: addr, Transport: "tcp", Connect: true}}})
		n.Advertise(AppSpec{ID: AppCx, Vendor: Vendor3GPP})
		defer n.Close(t.Context())
		n.Start()
		waitOpen(t, server, 1)
		if id := server.Peers()[0].OriginStateID; (id == 0) != on {
			t.Errorf("sessions go on %v: it connects with the Origin-State-Id %d", on, id)
		}
		c := dialFrom(t, "127.0.0.1", listenOn(t, n, "127.0.0.1"))
		cea, err := capabilityAnswer(c, "another.test")
		if err != nil {
			t.Fatal(err)
		}
		dwr := NewRequest(CmdDeviceWatchdog, AppCommon)
		dwr.Add(OriginHost.Str("another.test"), OriginRealm.Str("test"))
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write(dwr.Encode()); err != nil {
			t.Fatal(err)
		}
		raw, err := ReadMessage(c)
		if err != nil {
			t.Fatal(err)
		}
		dwa, err := Decode(raw)
		if err != nil || dwa.Code != CmdDeviceWatchdog {
			t.Fatalf("%v %+v", err, dwa)
		}
		if cea.Has(OriginStateID) == on || dwa.Has(OriginStateID) == on {
			t.Errorf("sessions go on %v: an Origin-State-Id in its answer to a peer that connects: %v, to a watchdog: %v", on, cea.Has(OriginStateID), dwa.Has(OriginStateID))
		}
	}
}
