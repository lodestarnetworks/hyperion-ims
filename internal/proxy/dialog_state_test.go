package proxy

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// TestDialogStateRoundTrip: a dialog another node restores is the one that
// was shared, and one that only this process can reach is not shared.
func TestDialogStateRoundTrip(t *testing.T) {
	d := &Dialog{CallID: "c", callerTag: "a",
		Caller: DialogSide{From: "<sip:b@h>;tag=b", To: "<sip:a@h>;tag=a", Target: "sip:a@192.0.2.1", Routes: []string{"<sip:p1;lr>"}, CSeq: 7},
		Callee: DialogSide{From: "<sip:a@h>;tag=a", To: "<sip:b@h>;tag=b", Target: "sip:b@192.0.2.2", Routes: []string{"<sip:t;lr;tas=o>", "<sip:p2;lr>"}, CSeq: 12}}
	raw, err := json.Marshal(d.State())
	if err != nil {
		t.Fatal(err)
	}
	var st DialogState
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	r := (&Node{}).RestoreDialog("c", &st)
	if !r.Shared || r.callerTag != "a" || !reflect.DeepEqual(r.Caller, d.Caller) || !reflect.DeepEqual(r.Callee, d.Callee) {
		t.Errorf("restored %+v and %+v", &r.Caller, &r.Callee)
	}
	if r.Retarget(true, "sip:b@192.0.2.2") || !r.Retarget(true, "sip:b@192.0.2.9") || r.Callee.Target != "sip:b@192.0.2.9" || r.Caller.Target != "sip:a@192.0.2.1" {
		t.Error("the callee's new target was not noted")
	}
	stopped := func(entry string) bool { return strings.Contains(entry, "tas=") }
	if r.SkipRoutes(stopped); !reflect.DeepEqual(r.Callee.Routes, []string{"<sip:p2;lr>"}) || len(r.Caller.Routes) != 1 {
		t.Errorf("routes %v and %v", r.Caller.Routes, r.Callee.Routes)
	}
	r.Callee.Routes = []string{"<sip:t;lr;tas=o>"}
	if r.SkipRoutes(stopped); len(r.Callee.Routes) != 1 {
		t.Error("the last entry was taken off")
	}
	d.Caller.Resolve = func() (transport.Target, *transport.Listener, bool) { return transport.Target{}, nil, false }
	if d.State() != nil {
		t.Error("shared a dialog whose caller only this process can reach")
	}
}

// TestDialogThroughHolder: a side's requests leave from an address that another
// node holds by now. They go through that node, by this one's own route entry
// there, also when a third node has the dialog that has no such listener.
func TestDialogThroughHolder(t *testing.T) {
	const entry = "<sip:192.0.2.11:5080;lr;trunk=carrier>"
	l := &transport.Listener{Cfg: transport.ListenerConfig{Proto: "UDP", Addr: netip.MustParseAddrPort("192.0.2.11:5080")}}
	away := false
	at := func(x *transport.Listener) bool { return x == l && away }
	d := &Dialog{Caller: DialogSide{Routes: []string{"<sip:p1;lr>"}, Listener: new(transport.Listener)}, Callee: DialogSide{Routes: []string{"<sip:p2;lr>"}, Listener: l, Entry: entry}}
	st := d.State()
	if d.ThroughHolder(at); len(d.Callee.Routes) != 1 || d.Callee.Listener != l {
		t.Errorf("the address is here, and the route is %q", d.Callee.Routes)
	}
	away = true
	third := new(Node)
	third.SetListeners(nil)
	for what, x := range map[string]*Dialog{"this node": d, "a third node": third.RestoreDialog("c", st)} {
		x.ThroughHolder(at)
		x.ThroughHolder(at) // asked to end the call once more
		if !reflect.DeepEqual(x.Callee.Routes, []string{entry, "<sip:p2;lr>"}) || x.Callee.Listener != nil || len(x.Caller.Routes) != 1 {
			t.Errorf("%s: routes %q from %v, the caller's %q", what, x.Callee.Routes, x.Callee.Listener, x.Caller.Routes)
		}
	}
}

// TestSharedDialogBye: the BYE of a dialog other nodes carry requests of is
// numbered well beyond the last one known here, and any other request is not.
func TestSharedDialogBye(t *testing.T) {
	for _, tc := range []struct {
		method     string
		shared     bool
		last, want uint32
	}{
		{sip.MethodBye, true, 5, 6 + byeGap},
		{sip.MethodBye, false, 5, 6},
		{sip.MethodInfo, true, 5, 6},
		{sip.MethodBye, true, 1<<31 - 100, 1<<31 - 99}, // the highest number is 2^31-1
	} {
		d := &Dialog{Shared: tc.shared, Caller: DialogSide{CSeq: tc.last}}
		(&Node{}).requestTo(t.Context(), d, &d.Caller, tc.method, "", nil, nil, 0) // no target: nothing is sent
		if d.Caller.CSeq != tc.want {
			t.Errorf("%s of a dialog shared %v after %d: %d, want %d", tc.method, tc.shared, tc.last, d.Caller.CSeq, tc.want)
		}
	}
}
