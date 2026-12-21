package core

import (
	"strconv"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func dialogRequest(method string, cseq int, from, to string) *sip.Message {
	return &sip.Message{Method: method, RequestURI: "sip:x@10.0.0.9", Headers: []sip.Header{
		{Name: sip.HdrFrom, Value: from}, {Name: sip.HdrTo, Value: to}, {Name: sip.HdrCallID, Value: "c1"},
		{Name: sip.HdrCSeq, Value: strconv.Itoa(cseq) + " " + method}}}
}

// TestDialogCSeqAcrossEarlyDialog: VoLTE calls send PRACK and UPDATE before
// the INVITE is answered, so a BYE the network sends later must count them.
func TestDialogCSeqAcrossEarlyDialog(t *testing.T) {
	e := &Env{Calls: calls.NewTable(10, "")}
	key := calls.Key("scscf", "c1", "orig")
	e.Calls.Start(&calls.Call{Key: key, CallID: "c1", FromTag: "a1"})
	alice, bob := "<sip:alice@a.test>;tag=a1", "<sip:bob@b.test>;tag=b1"
	inv := dialogRequest(sip.MethodInvite, 1, alice, "<sip:bob@b.test>")
	inv.Add(sip.HdrContact, "<sip:alice@10.0.0.1>")

	// Early dialog: PRACK and UPDATE from the caller, an UPDATE from the callee.
	for _, m := range []*sip.Message{dialogRequest("PRACK", 2, alice, bob), dialogRequest("UPDATE", 3, alice, bob), dialogRequest("UPDATE", 5, bob, alice)} {
		e.DialogSeen([]string{key}, m, m)
	}
	ok := sip.NewResponse(inv, 200, "OK", "b1")
	ok.Add(sip.HdrContact, "<sip:bob@10.0.0.2>")
	e.KeepDialog(key, &proxy.Request{In: inv}, &proxy.Branch{Req: inv}, ok, nil)
	d, _ := e.Calls.Value(key, "dialog").(*proxy.Dialog)
	if d == nil {
		t.Fatal("no dialog kept")
	}
	if d.Callee.CSeq != 3 || d.Caller.CSeq != 5 {
		t.Fatalf("after the early dialog: towards callee %d (want 3), towards caller %d (want 5)", d.Callee.CSeq, d.Caller.CSeq)
	}
	// Confirmed dialog: a re-INVITE from the callee.
	re := dialogRequest(sip.MethodInvite, 7, bob, alice)
	e.DialogSeen([]string{key}, re, re)
	if d.Caller.CSeq != 7 || d.Callee.CSeq != 3 {
		t.Fatalf("after a re-INVITE from the callee: towards caller %d (want 7), towards callee %d (want 3)", d.Caller.CSeq, d.Callee.CSeq)
	}
	if !d.Claim() || d.Claim() {
		t.Fatal("a dialog must be claimed for teardown exactly once")
	}
}
