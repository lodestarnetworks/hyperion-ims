package scscf

import (
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// refuseOutside notes a request refused because it claimed what only the
// IMS core may claim (proxy.Engine.FromCore). A P-CSCF on another host, or
// an application server that originates requests for subscribers, is core
// only once it is listed in sip_guard.trusted: the warning says so, at most
// once a minute so a flood does not fill the log.
func (s *SCSCF) refuseOutside(r *proxy.Request, why string) {
	s.M.Sessions.With("scscf", "orig", "untrusted").Inc()
	now := time.Now().UnixNano()
	last := s.outsideWarned.Load()
	if now-last < int64(time.Minute) || !s.outsideWarned.CompareAndSwap(last, now) {
		return
	}
	src := ""
	if r.In.Recv != nil {
		src = r.In.Recv.Src.String()
	}
	s.Log.Warn("request refused: "+why+"; list the network's own SIP nodes in sip_guard.trusted",
		"method", r.In.Method, "source", src, "call_id", r.In.CallID())
}

// stripOutside removes from a request that came from outside the IMS core,
// and from no trunk, what only the core may assert (TS 24.229 §4.4, RFC
// 3325 §5): its route beyond this node, which a later hop of the core would
// follow (a Service-Route marker there would make it an originating
// request), whose session it is and who is calling.
func stripOutside(m *sip.Message) {
	m.Del(sip.HdrRoute)
	for _, h := range []string{sip.HdrPServedUser, sip.HdrPAssertedIdentity, core.HdrAccount, core.HdrExit} {
		m.Del(h)
	}
}
