package scscf

import (
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
	"testing"
	"time"
)

func TestRestorationRequiresFailedRegistrationPath(t *testing.T) {
	const path = "<sip:term@127.0.0.1:5060;lr>"
	request := &sip.Message{}
	request.Add(sip.HdrRoute, path)
	contact := &registrar.Contact{URI: "sip:u@127.0.0.2", Expires: time.Now().Add(time.Hour), Path: []string{path}}
	rec := &registrar.Record{Contacts: []*registrar.Contact{contact}}
	b := &proxy.Branch{Local: true, Final: &sip.Message{StatusCode: 408}, CT: &txn.ClientTx{}, Req: request}
	if got := failedRegistrationPath(rec, []*proxy.Branch{b}); got != path {
		t.Fatal("a missing P-CSCF was not detected")
	}
	b.Local = false
	if got := failedRegistrationPath(rec, []*proxy.Branch{b}); got != "" {
		t.Fatal("an error from a reachable P-CSCF triggered restoration")
	}
	b.Local = true
	other := *contact
	other.Path = []string{"<sip:term@127.0.0.3:5060;lr>"}
	rec.Contacts = append(rec.Contacts, &other)
	if got := failedRegistrationPath(rec, []*proxy.Branch{b}); got != "" {
		t.Fatal("a different valid registration flow was discarded")
	}
}
