package ro

import d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"

// finalCode is evidence for a single report. It never drives authorisation,
// retransmission or settlement. Zero means that the reply cannot establish
// the disposition of this request. Do not guess from the first service.
func finalCode(r *Request, sent, reply *d.Message) uint32 {
	if r.Type != Termination || r.SessionID == "" || reply == nil || reply.IsRequest() ||
		reply.Code != d.CmdCreditControl || reply.AppID != d.AppCreditControl ||
		reply.HopByHop != sent.HopByHop || reply.EndToEnd != sent.EndToEnd ||
		reply.Flags&d.FlagRetransmitted != 0 {
		return 0
	}
	session := reply.FindAll(d.SessionID)
	if len(session) != 1 || string(session[0].Data) != r.SessionID ||
		!exactNumber(reply, d.AuthApplicationID, d.AppCreditControl) ||
		!exactNumber(reply, d.CCRequestType, r.Type) || !exactNumber(reply, d.CCRequestNumber, r.Number) {
		return 0
	}
	top := baseResult(reply)
	if top == 0 || reply.IsError() && top == d.ResultSuccess {
		return 0
	}
	groups := reply.FindAll(d.MultipleServicesCreditCtrl)
	if len(groups) == 0 {
		// An overall failure refuses the request. A named service needs
		// its own matching acknowledgement before showing success.
		if top == d.ResultSuccess && (r.ServiceID != 0 || r.RatingGroup != 0) {
			return 0
		}
		return top
	}
	if len(groups) != 1 {
		return 0
	}
	children, err := d.DecodeAVPs(groups[0].Data)
	if err != nil {
		return 0
	}
	service := &d.Message{AVPs: children}
	if !exactService(service, d.ServiceIdentifier, r.ServiceID) || !exactService(service, d.RatingGroup, r.RatingGroup) {
		return 0
	}
	inner := baseResult(service)
	if top == d.ResultSuccess || top == inner {
		return inner
	}
	return 0
}

func exactNumber(m *d.Message, key *d.Def, value uint32) bool {
	fields := m.FindAll(key)
	return len(fields) == 1 && len(fields[0].Data) == 4 && fields[0].Uint32() == value
}
func exactService(m *d.Message, key *d.Def, value uint32) bool {
	if value == 0 {
		return !m.Has(key)
	}
	return exactNumber(m, key, value)
}
func baseResult(m *d.Message) uint32 {
	fields := m.FindAll(d.ResultCode)
	if len(fields) != 1 || len(fields[0].Data) != 4 || m.Has(d.ExperimentalResult) || m.Has(d.ExperimentalResultCode) {
		return 0
	}
	return fields[0].Uint32()
}
