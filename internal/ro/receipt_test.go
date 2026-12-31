package ro

import (
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"testing"
)

func TestFinalCode(t *testing.T) {
	r := &Request{SessionID: "first", Type: Termination, Number: 7, ServiceID: 3, RatingGroup: 41}
	m := d.NewRequest(d.CmdCreditControl, d.AppCreditControl).Add(d.SessionID.Str(r.SessionID))
	m.HopByHop, m.EndToEnd = 123, 456
	reply := func() *d.Message {
		return m.Answer().Add(d.AuthApplicationID.U32(d.AppCreditControl), d.CCRequestType.U32(r.Type), d.CCRequestNumber.U32(r.Number))
	}
	service := func(id, group, code uint32) *d.AVP {
		return d.MultipleServicesCreditCtrl.Group(d.ServiceIdentifier.U32(id), d.RatingGroup.U32(group), d.ResultCode.U32(code))
	}
	ok := func() *d.Message { return reply().Result(2001).Add(service(3, 41, 2001)) }
	assert := func(name string, a *d.Message, want uint32) {
		t.Helper()
		if got := finalCode(r, m, a); got != want {
			t.Errorf("%s: got %d want %d", name, got, want)
		}
	}
	assert("match", ok(), 2001)
	assert("service denied", reply().Result(2001).Add(service(3, 41, 4010)), 4010)
	assert("request denied", reply().Result(5003), 5003)
	assert("contradictory", reply().Result(5003).Add(service(3, 41, 2001)), 0)
	assert("unknown service", reply().Result(2001).Add(service(4, 41, 2001)), 0)
	assert("unknown rating", reply().Result(2001).Add(service(3, 40, 2001)), 0)
	assert("two answers", ok().Add(service(3, 41, 4010)), 0)
	assert("experimental", reply().Experimental(10415, 2001), 0)
	assert("two formats", ok().Experimental(10415, 2001), 0)
	assert("two numbers", ok().Add(d.CCRequestNumber.U32(7)), 0)
	assert("two results", ok().Result(2001), 0)
	assert("named service missing", reply().Result(2001), 0)
	for name, alter := range map[string]func(*d.Message){
		"session":           func(a *d.Message) { a.Remove(d.SessionID); a.Add(d.SessionID.Str("second")) },
		"type":              func(a *d.Message) { a.Remove(d.CCRequestType); a.Add(d.CCRequestType.U32(Update)) },
		"number":            func(a *d.Message) { a.Remove(d.CCRequestNumber) },
		"app":               func(a *d.Message) { a.AppID++ },
		"app field":         func(a *d.Message) { a.Remove(d.AuthApplicationID) },
		"code":              func(a *d.Message) { a.Code++ },
		"hop":               func(a *d.Message) { a.HopByHop++ },
		"end":               func(a *d.Message) { a.EndToEnd++ },
		"request":           func(a *d.Message) { a.Flags |= d.FlagRequest },
		"error":             func(a *d.Message) { a.Flags |= d.FlagError },
		"extra bytes":       func(a *d.Message) { x := a.Find(d.ResultCode); x.Data = append(x.Data, 0) },
		"truncated service": func(a *d.Message) { x := a.Find(d.MultipleServicesCreditCtrl); x.Data = append(x.Data, 0) },
	} {
		a := ok()
		alter(a)
		assert(name, a, 0)
	}
	r.ServiceID, r.RatingGroup = 0, 0
	assert("unnamed service", reply().Result(2001), 2001)
	assert("unexpected identifiers", ok(), 0)
	assert("no inner outcome", reply().Result(2001).Add(d.MultipleServicesCreditCtrl.Group()), 0)
	assert("inner experimental", reply().Result(2001).Add(d.MultipleServicesCreditCtrl.Group(d.ExperimentalResult.Group(d.ExperimentalResultCode.U32(2001)))), 0)
	assert("two inner results", reply().Result(2001).Add(d.MultipleServicesCreditCtrl.Group(d.ResultCode.U32(2001), d.ResultCode.U32(5003))), 0)
	r.Type = Update
	assert("not final", reply().Result(2001), 0)
}
