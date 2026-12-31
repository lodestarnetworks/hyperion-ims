package txn

import (
	"fmt"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"testing"
)

func TestDrainKeepsRetransmissionsAndDialogWork(t *testing.T) {
	l := NewLayer(transport.NewManager(nil), nil)
	defer l.TM.Close()
	const uri = "sip:441632960000@example.invalid"
	accept := func(m *sip.Message) (*ServerTx, bool) { return l.acceptServer(serverKey(m, m.Method), m) }
	m := request("INVITE", uri, "original")
	st, ok := accept(m)
	if !ok {
		t.Fatal("initial request rejected")
	}
	st.work.release()
	l.SetCallDrain(true)
	l.SetLimits(Limits{Handlers: 4, Server: 4, Client: 4})
	if got, created := accept(m); created || got != st {
		t.Fatal("lost an existing transaction")
	}
	for i := range 100 {
		if got, created := accept(request("INVITE", uri, fmt.Sprint(i))); created || got != nil {
			t.Fatal("new ordinary setup admitted")
		}
	}
	if n, r := l.InviteActivity(); n != 1 || r != 100 {
		t.Fatalf("retained=%d refused=%d", n, r)
	}
	tagged := request("INVITE", uri, "dialog")
	tagged.Set(sip.HdrTo, "<"+uri+">;tag=established")
	local := request("INVITE", uri, "local")
	local.Recv.Loopback = true
	// One that no other node can take yet.
	l.StillTakes = func(m *sip.Message) bool { return m.CallID() == "last" }
	for _, req := range []*sip.Message{tagged, local, request("REGISTER", uri, "refresh"), request("BYE", uri, "release"), request("INVITE", uri, "last")} {
		tx, created := accept(req)
		if !created {
			t.Fatalf("held back %s", req.Method)
		}
		tx.work.release()
		tx.Terminate()
		tx.Terminate()
	}
	st.Terminate()
	if n, _ := l.InviteActivity(); n != 0 {
		t.Fatalf("retained %d", n)
	}
	l.SetCallDrain(false)
	for i := range 4 {
		tx, created := accept(request("INVITE", uri, fmt.Sprint(i)))
		if !created {
			t.Fatal("leaked transaction or handler budget")
		}
		defer tx.Terminate()
		defer tx.work.release()
	}
}
