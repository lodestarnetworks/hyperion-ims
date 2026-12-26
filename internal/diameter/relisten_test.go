package diameter

import (
	"net"
	"testing"
	"time"
)

// watchdogAnswered sends a DWR over c and reports whether a DWA came back.
func watchdogAnswered(c net.Conn) bool {
	dwr := NewRequest(CmdDeviceWatchdog, AppCommon)
	dwr.Flags = FlagRequest
	dwr.HopByHop, dwr.EndToEnd = 7, 7
	dwr.Add(OriginHost.Str("scscf.test"), OriginRealm.Str("test"))
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(dwr.Encode()); err != nil {
		return false
	}
	raw, err := ReadMessage(c)
	if err != nil {
		return false
	}
	ans, _ := Decode(raw)
	return ans != nil && ans.Code == CmdDeviceWatchdog && !ans.IsRequest() && ans.U32(ResultCode) == ResultSuccess
}

// TestListenAgainWhileConnected: a node replacing another (a configuration
// reload) listens on the address the old one used as soon as the old one's
// listeners are closed, while the old one's connections stay up until it
// is closed.
func TestListenAgainWhileConnected(t *testing.T) {
	old := NewNode(Config{OriginHost: "hss.test", OriginRealm: "test", AllowUnknownPeers: true, Logger: quietLog()})
	old.Advertise(AppSpec{ID: AppCx, Vendor: Vendor3GPP})
	addr := listenOn(t, old, "127.0.0.1")
	defer old.Close(t.Context())
	c := dialFrom(t, "127.0.0.1", addr)
	if code, err := capabilities(c, "scscf.test"); err != nil || code != ResultSuccess {
		t.Fatalf("CEA %d, %v", code, err)
	}

	old.CloseListeners()
	next := NewNode(Config{OriginHost: "hss.test", OriginRealm: "test", AllowUnknownPeers: true, Logger: quietLog()})
	next.Advertise(AppSpec{ID: AppCx, Vendor: Vendor3GPP})
	defer next.Close(t.Context())
	if _, err := next.Listen("tcp", addr, nil); err != nil {
		t.Fatalf("listening again on %s: %v", addr, err)
	}
	if code, err := capabilities(dialFrom(t, "127.0.0.1", addr), "scscf2.test"); err != nil || code != ResultSuccess {
		t.Fatalf("CEA from the new node %d, %v", code, err)
	}
	if !watchdogAnswered(c) {
		t.Fatal("the old node's connection ended when its listener closed")
	}
}
