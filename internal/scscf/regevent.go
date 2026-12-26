package scscf

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/reginfo"
	"lodestarnetworks.co.uk/hyperion-ims/internal/registrar"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// subscribe handles SUBSCRIBE to the reg event package from a UE, its
// P-CSCF or an AS (TS 24.229 §5.4.2.1.1), initial or refresh.
func (s *SCSCF) subscribe(r *proxy.Request) {
	m := r.In
	to, err := m.ToAddr()
	if err != nil {
		r.Reply(400, "Bad Request", nil)
		return
	}
	target := to.URI.AOR()
	if !r.IsInDialog() {
		if u, err := sip.ParseURI(r.Out.RequestURI); err == nil && u.IsSIP() && u.User != "" {
			target = u.AOR()
		}
	}
	rec, ok := s.Reg.Get(target)
	if !ok || rec.State != "registered" {
		r.Reply(480, "Temporarily Unavailable (not registered)", nil)
		return
	}
	var existing *registrar.Subscriber
	for _, x := range rec.Subscribers {
		if allowed, _ := watcherOf(rec, x.Watcher); allowed && x.CallID == m.CallID() && x.FromTag == m.FromTag() {
			existing = x
			break
		}
	}
	if existing == nil {
		if r.IsInDialog() {
			// A refresh is for a subscription this node accepted: one in a
			// dialog it never set up would be a new subscription that no
			// authorization saw (RFC 6665 §4.1.2.3).
			r.Reply(481, "Subscription Does Not Exist", nil)
			return
		}
		if code, reason := s.authorizeWatcher(r, rec); code != 0 {
			s.M.Registrations.With("scscf", "reg_subscribe_refused").Inc()
			r.Reply(code, reason, nil)
			return
		}
	}
	expires := m.Expires()
	maxExp := s.Cfg().SCSCF.Registration.Max
	if expires < 0 || expires > maxExp {
		expires = maxExp
	}
	contact := ""
	if a, err := sip.ParseAddr(m.First(sip.HdrContact)); err == nil {
		contact = a.URI.String()
	}
	if contact == "" {
		r.Reply(400, "Bad Request (no Contact)", nil)
		return
	}
	toTag := m.ToTag()
	if toTag == "" {
		toTag = r.ST.ToTag()
	}
	sub := &registrar.Subscriber{Watcher: watcher(m), Target: target, CallID: m.CallID(), FromTag: m.FromTag(), ToTag: toTag,
		Remote: m.Get(sip.HdrFrom), Contact: contact, RouteSet: m.Values(sip.HdrRecordRoute),
		Expires: time.Now().Add(time.Duration(expires) * time.Second)}
	stored, rec, err := s.Reg.Subscribe(target, sub)
	if err != nil {
		r.Reply(480, "Temporarily Unavailable", nil)
		return
	}
	resp := r.Response(200, "OK")
	if toTag != r.ST.ToTag() {
		resp.Set(sip.HdrTo, m.Get(sip.HdrTo))
	}
	resp.Headers = append(resp.Headers,
		sip.Header{Name: sip.HdrExpires, Value: strconv.Itoa(expires)},
		sip.Header{Name: sip.HdrContact, Value: "<sip:" + s.selfHostPort() + ">"})
	for _, rr := range m.GetAll(sip.HdrRecordRoute) {
		resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: rr})
	}
	r.Send(resp)
	if expires == 0 {
		go s.sendNotify(rec, stored, true, "timeout")
		return
	}
	go s.sendNotify(rec, stored, false, "")
}

// regSubLimits are the most reg-event subscriptions one registration
// keeps per watcher (a watcher that subscribes again in a new dialog
// replaces its oldest subscription: a device after a restart, a P-CSCF
// that lost its state) and in all. A P-CSCF watches once per device, so
// both grow with the devices a registration may have.
func regSubLimits(maxContacts int) (perWatcher, perRecord int) {
	return max(8, 2*maxContacts), max(64, 8*maxContacts)
}

// authorizeWatcher decides whether the sender of a new reg-event
// subscription may watch rec (TS 24.229 §5.4.2.1.1): the user's own
// device, whose identity its P-CSCF asserted as one of the user's, or one
// of the network's own nodes (the P-CSCF on the registration's path, an
// application server), whose identity is a node's URI with no user part.
// Only a request from inside the IMS core carries an identity that can
// be believed. It returns the response to refuse with, or 0.
func (s *SCSCF) authorizeWatcher(r *proxy.Request, rec *registrar.Record) (int, string) {
	if !s.Node.E.FromCore(r.In) {
		return 403, "Forbidden (not a watcher of this registration)"
	}
	if allowed, _ := watcherOf(rec, watcher(r.In)); !allowed {
		return 403, "Forbidden (not a watcher of this registration)"
	}
	w := watcher(r.In)
	n := 0
	var oldest *registrar.Subscriber
	for _, x := range rec.Subscribers {
		if x.Watcher != w {
			continue
		}
		n++
		if oldest == nil || x.Expires.Before(oldest.Expires) {
			oldest = x
		}
	}
	perWatcher, perRecord := regSubLimits(s.Cfg().SCSCF.MaxContacts)
	if n >= perWatcher && oldest != nil {
		_, _, _ = s.Reg.Subscribe(rec.IMPU, &registrar.Subscriber{CallID: oldest.CallID, FromTag: oldest.FromTag})
	} else if len(rec.Subscribers) >= perRecord {
		return 503, "Service Unavailable (too many subscriptions)"
	}
	return 0, ""
}

// watcherOf says whether a watcher (the identity a subscription was made
// with) may have the registration state of rec, and whether in full: the
// user's own devices see their instance identifiers and GRUUs, which name
// the handset (an IMEI) and must stay private (RFC 5627 §3.2, RFC 7255);
// a network node sees the contacts and their state. A public identity
// that is not the user's is no watcher.
func watcherOf(rec *registrar.Record, w string) (allowed, full bool) {
	if w != "" && (hasIdentity(rec, w) || slices.ContainsFunc(rec.Implicit, func(i string) bool { return sip.IdentityKey(i) == sip.IdentityKey(w) })) {
		return true, true
	}
	u, err := sip.ParseURI(w)
	return err == nil && u.IsSIP() && u.User == "", false
}

func watcher(m *sip.Message) string {
	if pai := m.First(sip.HdrPAssertedIdentity); pai != "" {
		if a, err := sip.ParseAddr(pai); err == nil {
			return a.URI.AOR()
		}
	}
	if a, err := m.FromAddr(); err == nil {
		return a.URI.AOR()
	}
	return ""
}

// reginfoDoc renders the registration state of a record; full includes
// the devices' instance identifiers and GRUUs (watcherOf).
func (s *SCSCF) reginfoDoc(rec *registrar.Record, version int, ended bool, event string, full bool) []byte {
	now := time.Now()
	doc := &reginfo.Doc{Version: version, State: "full"}
	for _, impu := range rec.Implicit {
		if strings.HasPrefix(impu, "tel:") && !hasIdentity(rec, impu) || rec.IsBarred(impu) {
			continue
		}
		reg := reginfo.Registration{AOR: impu, ID: reginfo.ID(impu), State: "active"}
		if ended || len(rec.Contacts) == 0 {
			reg.State = "terminated"
		}
		for _, c := range rec.Contacts {
			e := c.ExpiresIn(now)
			ct := reginfo.Contact{ID: reginfo.ID(c.URI + c.Instance), State: "active", Event: "registered", URI: c.URI,
				DurationRegistered: int(now.Sub(c.Since).Seconds()), Expires: &e, CallID: c.CallID, CSeq: c.CSeq,
				Params: reginfo.ContactParams(c.Params)}
			if !full {
				ct.Params = withoutInstance(ct.Params)
			}
			// GRUUs of a device that registered with an instance (RFC 5628):
			// SIP addresses of record only.
			if full && c.Instance != "" && strings.HasPrefix(impu, "sip:") && !ended {
				ct.PubGRUU = &reginfo.GRUU{URI: impu + ";gr=" + instanceID(c.Instance)}
				if c.TempGRUU != "" {
					ct.TempGRUU = &reginfo.GRUU{URI: "sip:tgruu." + c.TempGRUU + "@" + s.Cfg().IMS.Domain + ";gr", FirstCSeq: c.CSeq}
				}
			}
			if ended {
				ct.State, ct.Event = "terminated", event
				zero := 0
				ct.Expires = &zero
			}
			reg.Contacts = append(reg.Contacts, ct)
		}
		doc.Registrations = append(doc.Registrations, reg)
	}
	return doc.Marshal()
}

func hasIdentity(rec *registrar.Record, impu string) bool {
	if sub := rec.Subscription(); sub != nil {
		return sub.Identity(impu) != nil
	}
	return false
}

// sendNotify sends one NOTIFY on a subscription dialog.
func (s *SCSCF) sendNotify(rec *registrar.Record, sub *registrar.Subscriber, terminated bool, reason string) {
	// A subscription kept from before watchers were authorized, by someone
	// who is not one, gets nothing more.
	allowed, full := watcherOf(rec, sub.Watcher)
	if !allowed {
		return
	}
	cseq, version, ok := s.Reg.NextNotify(rec.IMPU, sub.ID)
	if !ok {
		sub.CSeq++
		cseq, version = sub.CSeq, sub.Version
	}
	n := &sip.Message{Method: sip.MethodNotify, RequestURI: sub.Contact, Headers: make([]sip.Header, 0, 14)}
	n.Headers = append(n.Headers, sip.Header{Name: sip.HdrMaxForwards, Value: "70"})
	for _, rt := range sub.RouteSet {
		n.Headers = append(n.Headers, sip.Header{Name: sip.HdrRoute, Value: rt})
	}
	state := "active;expires=" + strconv.Itoa(int(time.Until(sub.Expires).Seconds()))
	if terminated {
		// Subscription-State reasons (RFC 6665 §4.1.3) differ from the
		// reginfo contact events.
		subReason := "deactivated"
		switch reason {
		case "timeout", "rejected":
			subReason = reason
		case "":
			subReason = "noresource"
		}
		state = "terminated;reason=" + subReason
	}
	n.Headers = append(n.Headers,
		sip.Header{Name: sip.HdrFrom, Value: "<" + sub.Target + ">;tag=" + sub.ToTag},
		sip.Header{Name: sip.HdrTo, Value: sub.Remote},
		sip.Header{Name: sip.HdrCallID, Value: sub.CallID},
		sip.Header{Name: sip.HdrCSeq, Value: strconv.FormatUint(uint64(cseq), 10) + " NOTIFY"},
		sip.Header{Name: sip.HdrEvent, Value: "reg"},
		sip.Header{Name: sip.HdrSubscriptionState, Value: state},
		sip.Header{Name: sip.HdrContact, Value: "<sip:" + s.selfHostPort() + ">"})
	ended := terminated || rec.State == "terminated"
	ev := "unregistered"
	switch reason {
	case "expired", "deactivated", "rejected", "unregistered":
		ev = reason
	}
	n.SetBody(reginfo.ContentType, s.reginfoDoc(rec, version, ended, ev, full))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := s.Node.SendRequest(ctx, n, "", 10*time.Second)
	switch {
	case err != nil:
		s.Log.Debug("NOTIFY failed", "target", sub.Target, "watcher", sub.Watcher, "err", err)
	case res.StatusCode == 481:
		// The subscriber forgot the dialog: drop it.
		_, _, _ = s.Reg.Subscribe(sub.Target, &registrar.Subscriber{CallID: sub.CallID, FromTag: sub.FromTag})
	}
}

// notifyEvent sends the new state to every subscriber after a change.
func (s *SCSCF) notifyEvent(ev registrar.Event) {
	if !s.Cfg().SCSCF.RegEvent || ev.Record == nil || ev.Record.State == "terminated" || ev.Kind == "refreshed" {
		return // a refresh with nothing new is not worth a NOTIFY
	}
	for _, sub := range ev.Record.Subscribers {
		if sub.Expires.After(time.Now()) {
			go s.sendNotify(ev.Record, sub, false, "")
		}
	}
}

// notifyRecord tells every subscriber that a registration ended and ends
// the subscriptions.
func (s *SCSCF) notifyRecord(rec *registrar.Record, event string) {
	if !s.Cfg().SCSCF.RegEvent {
		return
	}
	for _, sub := range rec.Subscribers {
		go s.sendNotify(rec, sub, true, event)
	}
}

// withoutInstance drops a contact's instance identifier (+sip.instance,
// RFC 5626 §4.1), which for a handset is its IMEI (TS 24.229 §5.1.1.2.1).
func withoutInstance(params []reginfo.UnknownParam) []reginfo.UnknownParam {
	out := params[:0:0]
	for _, p := range params {
		if !strings.EqualFold(p.Name, "+sip.instance") {
			out = append(out, p)
		}
	}
	return out
}
