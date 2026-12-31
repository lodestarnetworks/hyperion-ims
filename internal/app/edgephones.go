package app

import (
	"bytes"
	"cmp"
	"compress/flate"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
	"lodestarnetworks.co.uk/hyperion-ims/internal/pcscf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// The phones of an edge and their calls, for the nodes that stand by for its
// floating address (cluster.recover_mobile_calls; package pcscf has the rules,
// handover.go and handover_calls.go).
//
// They travel in two namespaces of the address's own. Only a node with a P-CSCF
// on that address asks for them. The records are sealed with keys from the
// cluster's secret, and named by a hash of the subscriber or the call, so that
// nothing else that handles them can read them. They are in memory only at every
// node. As every node has one of every phone, those are deflated first. Of calls
// there are few, and somebody waits for the answer while a record is made.

// nsPhones and nsCalls begin the names of the namespaces with the phones of an
// address and with their calls. A test has a node that keeps none of the calls.
const nsPhones = cluster.InMemory + "phones/"

var nsCalls = cluster.InMemory + "calls/"

// routeKeyItem begins the names of the items with keys that nodes signed the
// phones' routes with before they shared one. No record's name has a slash.
const routeKeyItem = "route-key/"

// recordWords is what the phones' records have in common. One deflated with it is a
// quarter as long. It belongs to the form of a record: another version that has it
// otherwise cannot read this one's.
const recordWords = `{"since":,"v":1,"phones":[]{"contact":"sip:@[2001:db8::]:5060;transport=tcp","source":"10.0.0.1:5060","proto":"UDP","TCP","TLS","WSS",` +
	`"impi":"@ims.mnc001.mcc001.3gppnetwork.org","impus":["sip:00101@ims.mnc001.mcc001.3gppnetwork.org","tel:+44","sip:+44@ims.mnc001.mcc001.3gppnetwork.org"],` +
	`"service_route":["\u003csip:orig@scscf.ims.mnc001.mcc001.3gppnetwork.org:6060;lr\u003e"],"expires":"2026-12-26T12:00:00.000000000Z","registered":"2026-12-26T12:00:00.",` +
	`"refreshed":"2026-12-26T12:00:00.","user_agent":" (; ) iOS/ Android/ IMS/","rx_session":"pcscf.ims.mnc001.mcc001.3gppnetwork.org;17;1;rx","policy_access":"",` +
	`"reg_subscription":true,"association_until":"2026-12-26T12:00:00.","reg_dialog":{"call_id":"@10.0.0.1","tag":""},"mixed_session":"rx|n5|","n5_resource":"http:///npcf-policyauthorization/v1/app-sessions/",` +
	`"policy_backend":"rx","n5","policy_peer":"pcrf.ims.mnc001.mcc001.3gppnetwork.org@ims.mnc001.mcc001.3gppnetwork.org",` +
	`"retiring_ipsec":{"retire_at":"2026-12-26T12:00:00.","next_ipsec":{"ipsec":{"ue":"10.0.0.1","pcscf":"10.0.0.1","port_uc":,"port_us":5060,"spi_uc":,"spi_us":,` +
	`"port_pc":5100,"port_ps":5101,"spi_pc":,"spi_ps":,"alg":"hmac-md5-96","ealg":"null","alg":"hmac-sha-1-96","ealg":"aes-cbc","kernel":true,"turn":1},"keys":[{"ik":"==","ck":"=="}]}]}`

type edgePhones struct {
	restart   *mobileRestart
	a         *App
	cl        atomic.Pointer[cluster.Cluster] // nil until it has started
	at, other netip.Addr                      // election key and optional IPv6 companion
	names     []byte                          // the key of the records' names
	unread    atomic.Int64                    // when a record that cannot be read was last logged (unix)

	phones, calls edgeRecords
	paying        chan struct{} // bounds how many policy sessions are ended at once (edgepolicy.go)
	patience      time.Duration // see catchUp
}

// edgeRecords is one of the two kinds of records on their way.
type edgeRecords struct {
	ns    string
	seal  cipher.AEAD
	words []byte // what the records have in common, if they are deflated

	mu      sync.Mutex // guards these two
	deflate *flate.Writer
	inflate io.ReadCloser
}

func (r *edgeRecords) open(ns string, secret []byte, use, words string) (err error) {
	r.ns, r.words = ns, []byte(words)
	if words != "" {
		r.deflate, _ = flate.NewWriter(io.Discard, flate.BestSpeed)
		r.inflate = flate.NewReaderDict(strings.NewReader(""), r.words)
	}
	r.seal, err = clusterSeal(secret, use)
	return err
}

// clusterSeal seals what only the nodes of the cluster may read, for one use.
func clusterSeal(secret []byte, use string) (cipher.AEAD, error) {
	k, err := clusterKey(secret, use)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// clusterKey is the cluster's key for one use.
func clusterKey(secret []byte, use string) (k [32]byte, err error) {
	if len(secret) < 32 {
		return k, errors.New("the cluster has no shared secret")
	}
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(use))
	return [32]byte(h.Sum(nil)), nil
}

// shareEdge has the phones of this node's P-CSCF go with its address. It comes
// before the P-CSCF starts: nothing it has kept from an earlier run is its own
// until it has won the address.
func (a *App) shareEdge(cfg *config.Config) error {
	at, other, why := cfg.EdgeAddresses()
	if why != "" {
		return fmt.Errorf("cluster.recover_mobile_calls: %s", why)
	}
	secret, err := cluster.ReadSecret(cfg.ClusterDir())
	if err != nil {
		return fmt.Errorf("cluster.recover_mobile_calls: the cluster's secret: %w", err)
	}
	e := &edgePhones{a: a, at: at, other: other, paying: make(chan struct{}, 16), patience: catchUpWait}
	var names, route [32]byte
	if names, err = clusterKey(secret, "hyperion/cluster/phones/names/v1"); err != nil {
		return err
	}
	if route, err = clusterKey(secret, "hyperion/cluster/pcscf-route/v1"); err != nil {
		return err
	}
	if err = e.phones.open(nsPhones+e.label(), secret, "hyperion/cluster/phones/v2", recordWords); err != nil {
		return err
	}
	if err = e.calls.open(nsCalls+e.label(), secret, "hyperion/cluster/calls/v1", ""); err != nil {
		return err
	}
	e.names = names[:]
	a.edge = e
	a.Env.M.Reg.Gauge("ims_pcscf_standby_phones", "Phones of another node's that this one could serve now", func() float64 { return float64(a.P.StandbyPhones()) })
	a.Env.M.Reg.Gauge("ims_pcscf_standby_call_legs", "Call legs of another node's that this one could carry on now", func() float64 { return float64(a.P.StandbyLegs()) })
	hand := pcscf.Handover{RouteKey: route, Name: e.name, Tell: e.tell, TellLeg: e.tellLeg, LegsKept: e.legsKept, Through: e.through, Lost: e.lost, Owe: e.owe,
		Sure: func() bool { cl := e.cl.Load(); return cl == nil || cl.ClaimsStand() },
		MayHave: func(answered time.Time) bool {
			cl := e.cl.Load()
			return cl != nil && e.mayHave(cl.Members(), answered)
		}}
	if peer := cfg.Cluster.MobileRestartPeer; peer != "" {
		key, err := clusterKey(secret, "hyperion/cluster/mobile-restart/v1")
		if err != nil {
			return err
		}
		r := &mobileRestart{self: cfg.Node.Name, peer: peer, edge: e, key: key}
		e.restart = r
		hand.AcceptSaved, hand.OnFinalSave = r.accept, r.finish
	}
	a.P.ShareWith(hand)
	return nil
}

// mayHave reports whether another member can have the calls that were answered by
// a time and the phones that had registered, and the address with them. Of three nodes or more, one that is cut off
// lets go of it before another takes it. Of two, each takes it when it loses the
// other, unless the other's host says that the process has ended. When they hear
// each other again, both have it until the next election.
func (e *edgePhones) mayHave(members []cluster.Member, answered time.Time) bool {
	cfg := &e.a.Env.Cfg().Cluster
	return peerMayHave(e.at, members, cfg, answered) || e.other.IsValid() && peerMayHave(e.other, members, cfg, answered)
}

// A media-only standby has no edgePhones. Use the actual relay address,
// even if this node stands by for several addresses.
func peerMayHave(addr netip.Addr, members []cluster.Member, cfg *config.Cluster, answered time.Time) bool {
	if addressHolder(addr, members) != "" {
		return true
	}
	if total, _ := votes("", members); cfg.Quorum == "on" || cfg.Quorum != "off" && total >= 3 {
		return false
	}
	return slices.ContainsFunc(members, func(m cluster.Member) bool {
		return !m.Self && m.State == "dead" && !m.Stopped && listsAddress(m, addr) && answered.Before(m.Lost.Add(cfg.DeadAfter.Duration))
	})
}

func (e *edgePhones) name(subscriber string) string {
	h := hmac.New(sha256.New, e.names)
	h.Write([]byte(subscriber))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:16])
}

// start keeps what the other nodes say of the address's phones and their calls.
func (e *edgePhones) start(cl *cluster.Cluster) {
	e.cl.Store(cl)
	cl.Handle(e.phones.ns, e.received)
	cl.Handle(e.calls.ns, e.receivedLeg)
	cl.LegacyLegs(e.olderLeg)
	e.speakForEdges(cl)
	if k, until, ok := e.a.P.EarlierRouteKey(); ok {
		cl.Publish(e.phones.ns, routeKeyItem+cl.Name(), func() (any, time.Time, bool) {
			return e.phones.sealed(routeKeyItem+cl.Name(), k[:]), until, true
		})
	}
}

func (r *edgeRecords) sealed(name string, data []byte) []byte {
	if r.deflate != nil {
		data = r.deflated(data)
	}
	return r.seal.Seal(nil, nil, data, []byte(r.ns+"|"+name))
}

func (r *edgeRecords) deflated(data []byte) []byte {
	var short bytes.Buffer
	r.mu.Lock()
	defer r.mu.Unlock()
	// The fastest level takes no dictionary. It is given the words as if they
	// were sent, for a third of what the next level costs.
	r.deflate.Reset(&short)
	_, _ = r.deflate.Write(r.words)
	_ = r.deflate.Flush()
	short.Reset()
	_, _ = r.deflate.Write(data)
	_ = r.deflate.Close()
	return short.Bytes()
}

// maxRecord bounds what a record may come to: some phones with all they have.
const maxRecord = 1 << 20

func (r *edgeRecords) unsealed(it cluster.Item) ([]byte, error) {
	var raw []byte
	if err := json.Unmarshal(it.Data, &raw); err != nil {
		return nil, err
	}
	if len(raw) < r.seal.Overhead() {
		return nil, errors.New("too short")
	}
	data, err := r.seal.Open(nil, nil, raw, []byte(r.ns+"|"+it.Key))
	if err != nil || r.inflate == nil {
		return data, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.inflate.(flate.Resetter).Reset(bytes.NewReader(data), r.words); err != nil {
		return nil, err
	}
	data, err = io.ReadAll(io.LimitReader(r.inflate, maxRecord))
	if err == nil && len(data) == maxRecord {
		err = errors.New("too long")
	}
	return data, err
}

// tellWait bounds how long a phone waits for its answer because the link to a
// node that stands by is busy.
const tellWait = 50 * time.Millisecond

// tell shares subscribers' records as they are now, and returns when they are on
// their way. A phone has no answer before that: should this node fail as the
// answer reaches it, the others know what it says.
func (e *edgePhones) tell(names []string) {
	cl := e.cl.Load()
	if cl == nil {
		return
	}
	for _, name := range names {
		e.phones.publish(cl, name, e.a.P.PhoneRecord)
	}
	cl.Flush(e.phones.ns, tellWait)
}

// tellLegWait is tellWait for a caller, or whoever changes a call that is up.
const tellLegWait = 10 * time.Millisecond

// tellLeg shares the record of a call's leg as it is now. With wait it returns when
// that is on its way: should this process end as the caller has the answer, the
// next node has the call.
func (e *edgePhones) tellLeg(name string, wait bool) {
	cl := e.cl.Load()
	if cl == nil || !e.calls.publish(cl, name, e.a.P.CompactLegRecord) {
		return
	}
	if wait {
		cl.Flush(e.calls.ns, tellLegWait)
	} else {
		cl.Flush(e.calls.ns, 0)
	}
}

// legsKept reports whether the nodes that stand by for the address keep its
// calls. One of the version before does not.
func (e *edgePhones) legsKept() bool {
	cl := e.cl.Load()
	return cl == nil || !slices.ContainsFunc(cl.Members(), func(m cluster.Member) bool {
		return !m.Self && m.State != "left" && e.matches(m) && (!m.WantsNS(e.calls.ns) || e.other.IsValid() && !e.keepsPair(m))
	})
}

// holder is the other member that has the address.
func (e *edgePhones) holder(members []cluster.Member) string {
	for _, m := range members {
		if !m.Self && m.State == "alive" && e.matches(m) && addressHolder(e.at, []cluster.Member{m}) != "" {
			return m.Name
		}
	}
	return ""
}

func addressHolder(addr netip.Addr, members []cluster.Member) string {
	address := addr.String()
	for _, m := range members {
		if !m.Self && m.State == "alive" && slices.ContainsFunc(m.Floating, func(c failover.Claim) bool { return c.Held && c.Address == address }) {
			return m.Name
		}
	}
	return ""
}

// standsBy reports whether a member lists the address.
func (e *edgePhones) standsBy(m cluster.Member) bool {
	return listsAddress(m, e.at) || e.other.IsValid() && listsAddress(m, e.other)
}

func listsAddress(m cluster.Member, addr netip.Addr) bool {
	address := addr.String()
	return slices.ContainsFunc(m.Floating, func(c failover.Claim) bool { return c.Address == address })
}

func (r *edgeRecords) publish(cl *cluster.Cluster, name string, record func(name string) ([]byte, time.Time, bool)) bool {
	return cl.Publish(r.ns, name, func() (any, time.Time, bool) {
		data, until, ok := record(name)
		if !ok {
			return nil, time.Time{}, false
		}
		return r.sealed(name, data), until, true
	})
}

func (e *edgePhones) received(it cluster.Item) {
	if it.Del {
		return // nobody deletes: a subscriber without phones has a record that says so
	}
	again, err := e.keep(it)
	if err != nil {
		e.unfit("phone", it, err)
	}
	if again {
		// Outside the namespace's lock, which this runs under.
		safe.Go(e.a.Log, "phone's record", func() { e.tell([]string{it.Key}) })
	}
}

func (e *edgePhones) unfit(what string, it cluster.Item, err error) {
	if now := time.Now().Unix(); now-e.unread.Swap(now) > 60 {
		e.a.Log.Warn("a "+what+" of another node's cannot be kept ready here: do all nodes have the same version, cluster secret and P-CSCF settings?", "node", it.Node, "err", err)
	}
}

// olderLeg returns a replacement payload only for a compact final record.
// Older peers still get the original seal, name and full relay generation.
// A record we cannot authenticate or decode is never sent as a deletion.
func (e *edgePhones) olderLeg(it cluster.Item) (json.RawMessage, bool) {
	if it.NS != e.calls.ns || it.Del || strings.HasPrefix(it.Key, owedItem) {
		return nil, true
	}
	data, err := e.calls.unsealed(it)
	if err == nil {
		if len(data) == 0 || data[0] != 0 {
			return nil, true
		}
		data, err = pcscf.ExpandFinalLeg(data)
	}
	if err != nil {
		e.unfit("call", it, err)
		return nil, false
	}
	out, err := json.Marshal(e.calls.sealed(it.Key, data))
	return out, err == nil
}

func (e *edgePhones) receivedLeg(it cluster.Item) {
	if it.Del {
		return // as with phones: a leg that is over has a record that says so
	}
	if strings.HasPrefix(it.Key, owedItem) {
		if err := e.receivedOwed(it); err != nil {
			e.unfit("policy session", it, err)
		}
		return
	}
	data, err := e.calls.unsealed(it)
	again := false
	if err == nil {
		again, err = e.a.P.KeepLeg(it.Key, data, it.Rev, time.Unix(0, it.Exp))
	}
	if err != nil {
		e.unfit("call", it, err)
	}
	if again {
		safe.Go(e.a.Log, "call's record", func() { e.tellLeg(it.Key, false) })
	}
}

func (e *edgePhones) keep(it cluster.Item) (again bool, err error) {
	data, err := e.phones.unsealed(it)
	if err != nil {
		return false, err
	}
	if node, ok := strings.CutPrefix(it.Key, routeKeyItem); ok {
		if len(data) != 32 {
			return false, errors.New("not a key")
		}
		until := time.Unix(0, it.Exp)
		if it.Exp == 0 { // from a node of the version before, as it started
			until = e.a.P.RouteKeyEnd(time.Unix(0, it.Rev))
		}
		if node != e.cl.Load().Name() {
			e.a.P.AcceptRouteKey(node, [32]byte(data), until)
		}
		return false, nil
	}
	return e.a.P.KeepPhones(it.Key, data, it.Rev, time.Unix(0, it.Exp))
}

// check says which nodes can take the phones over. A node that stands by for the
// address but not for its phones would take it all the same, and know nobody.
func (e *edgePhones) check(members []cluster.Member) Check {
	c := Check{ID: "phones_handover", Title: "Another node for the phones", Status: "ok"}
	var controlled []string
	var here, ready, behind, unable []string
	var spis string
	at := func(m cluster.Member) (list []string) {
		for _, s := range m.SIP["pcscf"] {
			if _, hp, _ := strings.Cut(s, ":"); strings.HasPrefix(hp, sip.BracketHost(e.at.String())+":") || e.other.IsValid() && strings.HasPrefix(hp, sip.BracketHost(e.other.String())+":") {
				list = append(list, s)
			}
		}
		return list
	}
	for _, m := range members {
		if m.Self {
			here, spis = at(m), m.SPIs
		}
	}
	for _, m := range members {
		if m.Self || !standing(m) || !e.standsBy(m) {
			continue
		}
		there := at(m)
		switch {
		case !e.matches(m):
			unable = append(unable, m.Name+" does not move the same IPv4 and IPv6 addresses together")
		case len(m.Wants) == 0 || !m.WantsNS(e.phones.ns):
			unable = append(unable, m.Name+" does not keep its phones")
		case e.other.IsValid() && !m.WantsNS(NSMedia):
			unable = append(unable, m.Name+" does not copy the media for the address pair")
		case !m.WantsNS(e.calls.ns):
			unable = append(unable, m.Name+" keeps its phones but not their calls, as an earlier version does")
		case slices.ContainsFunc(here, func(s string) bool { return !slices.Contains(there, s) }):
			unable = append(unable, m.Name+" does not listen where this node does ("+strings.Join(here, ", ")+")")
		case m.SPIs != spis:
			unable = append(unable, m.Name+" takes SPIs from "+cmp.Or(m.SPIs, "nowhere")+" and this node from "+cmp.Or(spis, "nowhere"))
		case slices.ContainsFunc(m.Floating, func(c failover.Claim) bool {
			return c.Address == e.at.String() && !c.Held && c.Behind >= failover.LacksMany
		}):
			behind = append(behind, m.Name)
		case slices.ContainsFunc(m.Floating, func(c failover.Claim) bool {
			return c.Address == e.at.String() && c.Permit != ""
		}):
			controlled = append(controlled, m.Name)
		default:
			ready = append(ready, m.Name)
		}
	}
	switch {
	case len(unable) > 0:
		c.Status = "fail"
		c.Detail = fmt.Sprintf("Not every node that stands by for %s can serve its phones: %s.", e.label(), strings.Join(unable, "; "))
		c.Hint = "Set cluster.recover_mobile_calls and the same P-CSCF listeners, protected ports and SPI range (pcscf.ipsec) on every node that lists the address, once all of them run a version that has it."
	case len(controlled) > 0:
		c.Status = "warn"
		c.Detail = fmt.Sprintf("Address control is enabled on %s. Copied phones do not guarantee takeover.", strings.Join(controlled, ", "))
		c.Hint = "Confirm exclusive ownership and a current permit before relying on a handover."
	case len(ready) == 0 && len(behind) > 0:
		c.Status = "warn"
		c.Detail = fmt.Sprintf("No other node has all of the phones of %s and their calls yet. Still catching up: %s.", e.label(), strings.Join(behind, ", "))
		c.Hint = "Wait until one has them before you stop this node. Phones that are missing there have to register again."
	case len(ready) == 0:
		c.Status = "warn"
		c.Detail = fmt.Sprintf("No other node stands by for %s: if this one fails, its phones have to wait for it.", e.label())
		c.Hint = "List the address under cluster.floating on another node with a P-CSCF, and set cluster.recover_mobile_calls there."
	default:
		c.Detail = fmt.Sprintf("%s can take %s over with its phones and their calls.", strings.Join(ready, ", "), e.label())
		if len(behind) > 0 {
			c.Detail += fmt.Sprintf(" Still catching up: %s.", strings.Join(behind, ", "))
		}
		if stays := e.toldByPCF(); stays != "" {
			c.Status = "warn"
			c.Detail += fmt.Sprintf(" The PCF would go on telling %s when the network has lost the bearer of such a call.", stays)
			c.Hint = "Put the floating address into pcscf.rx.notify_uri and pcscf.rx.notify_listen on every node that lists it."
		}
	}
	return c
}

// toldByPCF is the address that a PCF sends its notifications to, if it is one
// that does not go from node to node with the phones.
func (e *edgePhones) toldByPCF() string {
	if e.a.P.N5 == nil {
		return ""
	}
	u, err := url.Parse(e.a.Env.Cfg().PCSCF.Rx.NotifyURI)
	if err != nil {
		return ""
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err != nil || e.contains(ip) {
		return "" // a name may follow the address
	}
	return u.Host
}

// edgeSPIs is where a P-CSCF takes the SPIs of its associations from. The phones
// that another node hands over have theirs from there, and what a host's firewall
// lets in may go by them.
func edgeSPIs(cfg *config.Config) string {
	var ranges []string
	if cfg.PCSCF.IPsec.Enabled {
		_, other, _ := cfg.EdgeAddresses()
		for _, side := range cfg.PCSCF.IPsec.Sides() {
			r := fmt.Sprintf("%d-%d", side.SPIMin, side.SPIMax)
			if other.IsValid() {
				ip, _ := netip.ParseAddr(side.Address)
				r = fmt.Sprintf("%s (%d/%d/%d) %s", ip.Unmap(), side.PortC, side.PortCAlt, side.PortS, r)
			}
			ranges = append(ranges, r)
		}
		if other.IsValid() {
			slices.Sort(ranges)
		}
	}
	return strings.Join(ranges, ", ")
}

// An edge that stands by for the address looks all the time how far it is behind the
// holder with the phones, the calls and their audio, and with what its kernel needs for
// them, and says so in its claims. When the holder fails, an edge that has everything
// comes before one that has just started (failover.Rank). A preferred edge that comes
// back (preempt) asks for the address only when it has everything.

// catchUpWait bounds how long that one waits. What it lacks by then does not come any
// more, or the holder is of a version that does not say what it has.
const catchUpWait = time.Minute

// catchUp looks how far this node is, and has the next election say so in its claims.
func (e *edgePhones) catchUp(cl *cluster.Cluster, every time.Duration) {
	f := e.a.float
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func(stop <-chan struct{}) { // a node that stops does not wait for another one's answer
		select {
		case <-stop:
			cancel()
		case <-ctx.Done():
		}
	}(f.stop)
	p := standbyProgress{deadAfter: f.deadAfter, patience: e.patience,
		preferred: slices.ContainsFunc(f.addrs, func(x failover.Address) bool { return x.Prefix.Addr().Unmap() == e.at && x.Preempt })}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-f.stop:
			return
		case <-t.C:
		case <-f.news: // another node may have the address
		}
		was := p
		if l := e.lookAtCopies(ctx, cl, false); !p.all || l.holder != p.holder {
			// The holder can take long to answer when it has much to say. What this
			// node has does not count for everything meanwhile.
			p.look(time.Now(), l)
			f.caughtUp(e.at, p.behind, p.asks())
		}
		l := e.lookAtCopies(ctx, cl, true)
		p.look(time.Now(), l)
		f.caughtUp(e.at, p.behind, p.asks())
		log := e.a.Log.With("address", e.at, "holder", p.holder)
		switch {
		case p.late && !was.late:
			log.Warn("this node cannot tell whether it has all of the phones and calls of the P-CSCF's address", "waiting_for_the_kernel", l.waiting, "asks_for_it", p.preferred)
		case p.all && !was.all:
			log.Info("this node has all of the phones and calls of the P-CSCF's address", "asks_for_it", p.preferred)
		case p.preferred && p.holder != "" && p.holder != was.holder && !p.all:
			log.Info("the P-CSCF's address stays where it is until this node has all of its phones and calls")
		}
	}
}

// standbyProgress is how far a node is with its copies of what the holder of the address
// has.
type standbyProgress struct {
	deadAfter, patience time.Duration
	preferred           bool

	begun  bool      // there is something to catch up with
	holder string    // the node that it catches up with
	since  time.Time // since when
	all    bool      // it has all that that one has
	late   bool      // it should have by now
	behind int       // failover.Claim.Behind
	whole  time.Time // when it last had everything, but for a few phones
	clear  time.Time // when no phone last waited for its kernel
}

// standbyLook is what there is to see of that.
type standbyLook struct {
	holds  bool   // the node has the address itself
	shared bool   // another one has it, and shares its phones
	holder string // that node, if the two are linked
	untold bool   // the one that has it has not told the others of all of its phones
	inStep bool   // the node has all records that the holder has
	// The phones whose records wait for the kernel, those of them that the node could
	// not serve now, and those that it could.
	waiting, missing, ready int
	mediaMissing            bool // a paired media record was stored but could not be restored
}

// lookAtCopies takes such a look. To know whether this node is in step it asks the
// holder, unless it has been before. That counts only from when the holder has told of
// all of its phones: two that have the same half of them are in step as well.
func (e *edgePhones) lookAtCopies(ctx context.Context, cl *cluster.Cluster, ask bool) (l standbyLook) {
	if l.holds = e.a.float.holds(e.at); l.holds {
		l.untold = e.a.P.PhonesUntold()
	} else {
		for _, m := range cl.Members() {
			i := slices.IndexFunc(m.Floating, func(c failover.Claim) bool { return c.Held && c.Address == e.at.String() })
			switch {
			case m.Self || !standing(m) || i < 0 || !e.matches(m):
			case m.State != "alive":
				l.shared = true // as far as one can tell
			default:
				l.holder, l.untold = m.Name, m.Floating[i].Behind > 0
				l.shared = l.shared || len(m.Wants) > 0 && m.WantsNS(e.phones.ns)
			}
		}
	}
	if ask && l.holder != "" && !l.untold {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		l.inStep = cl.InStep(ctx, l.holder, e.phones.ns, e.calls.ns, NSMedia)
	}
	if e.other.IsValid() && !l.holds {
		l.mediaMissing = e.a.float.pairedMediaMissing(cl)
	}
	l.waiting, l.missing, l.ready = e.a.P.PhonesWaiting(), e.a.P.PhonesMissing(), e.a.P.StandbyPhones() // of what has come by now
	return l
}

// look brings the progress up to date.
//
// While a node does not get what the holder says, because their link is new or gone,
// what it has goes on counting for dead_after. If it is the holder that has failed,
// the election comes within that time. A few phones that the kernel has refused are no
// reason either to rank with a node that has just started.
func (p *standbyProgress) look(now time.Time, l standbyLook) {
	if l.holder != p.holder {
		p.holder, p.since, p.all = l.holder, now, false
	}
	if l.holds || l.waiting == 0 {
		p.clear = now
	}
	whole := l.holds || !l.mediaMissing && l.inStep && l.missing <= max(l.ready/100, 10)
	if whole {
		p.whole = now
	}
	p.begun = p.begun || l.holds || l.shared
	p.all = l.holder != "" && whole && (p.all || l.waiting == 0)
	p.late = !l.mediaMissing && l.holder != "" && !p.all && now.Sub(p.since) > p.patience
	switch {
	case !l.holds && l.mediaMissing:
		p.behind = failover.LacksMany
	case l.holds && l.untold:
		p.behind = failover.LacksMany // the others are
	case l.holds, !p.begun, p.asks():
		p.behind = 0
	case !whole && (p.behind == failover.LacksMany || now.Sub(p.whole) > p.deadAfter):
		p.behind = failover.LacksMany
	case now.Sub(p.clear) > p.deadAfter:
		p.behind = failover.LacksFew
	default:
		p.behind = 0
	}
}

// asks reports whether the node, where it is preferred, asks for the address.
func (p *standbyProgress) asks() bool { return p.all || p.late && p.preferred }

// awaitNext keeps serving the phones until a standby can take them over.
// The console draining and all checks of all peers share one deadline
// measured from the stop request. A slow peer cannot add a fresh second
// of waiting once that time has run out.
func (a *App) awaitNext() {
	if a.edge == nil || a.Cluster == nil {
		return
	}
	begun := time.Now()
	if at := a.stopping.Load(); at != nil {
		begun = *at
	}
	budget := a.Env.Cfg().Cluster.HandoverWait()
	ctx, cancel := context.WithDeadline(context.Background(), begun.Add(budget))
	defer cancel()
	poll := time.NewTicker(20 * time.Millisecond)
	defer poll.Stop()
	for told := false; a.float.holds(a.edge.at); {
		wait, next := a.edge.awaits(ctx, a.Cluster)
		switch {
		case !wait:
			return
		case ctx.Err() != nil:
			phones, _ := a.P.Count()
			a.Log.Warn("no other node has all of the phones and calls of the P-CSCF's address, and this one stops: the phones that are missing there have to register again", "address", a.edge.at, "phones", phones, "at_the_next_node", next)
			return
		case !told:
			told = true
			phones, _ := a.P.Count()
			a.Log.Info("this node stops when another one has all of the phones and calls of the P-CSCF's address", "address", a.edge.at, "phones", phones, "at_the_next_node", next, "at_most", budget.String())
		}
		select {
		case <-ctx.Done():
		case <-poll.C:
		}
	}
}

// awaits reports whether another node will be able to take the address over with its
// phones, and none can now, and how many phones that one has.
func (e *edgePhones) awaits(ctx context.Context, cl *cluster.Cluster) (wait bool, phones int64) {
	for _, m := range cl.Members() {
		if m.Self || m.State != "alive" {
			continue
		}
		for _, c := range m.Floating {
			if c.Address != e.at.String() {
				continue
			}
			if !c.Waiting && c.Behind < failover.LacksMany && e.matches(m) && e.has(ctx, cl, m) {
				return false, 0
			}
			wait, phones = true, max(phones, m.Stats["standby_phones"])
		}
	}
	return wait, phones
}

// has reports whether another node has got all that this one has to say of its phones
// and calls. One that cannot tell, as it does not keep them or is of an earlier
// version, could take the address now as well as later.
func (e *edgePhones) has(ctx context.Context, cl *cluster.Cluster, m cluster.Member) bool {
	if e.other.IsValid() && !e.keepsPair(m) {
		return false
	}
	if len(m.Wants) == 0 || !m.WantsNS(e.calls.ns) {
		return true
	}
	if ctx.Err() != nil || e.a.P.PhonesUntold() {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	return cl.InStep(ctx, m.Name, e.phones.ns, e.calls.ns, NSMedia)
}

// finishEdgeCalls has this node see to those calls first that have just ended here,
// and to what the policy server has been asked for: once it has left the cluster, it
// can no longer tell the others that a call is over, or which bearer it has got for
// one that goes on with them. A policy server that does not answer is not waited for
// any longer than the shared shutdown deadline.
func (a *App) finishEdgeCalls() {
	if a.P == nil {
		return
	}
	for until := a.P.FlushDeregistered(); a.edge != nil && a.P.LegsEnding() || a.P.PolicyPending(); time.Sleep(time.Millisecond) {
		if time.Now().After(until) {
			a.Log.Warn("this node stops while calls that have ended here, or the bearers of others, still wait for the policy server: some may stay open there")
			return
		}
	}
}

// talking lists those of the calls whose phones' audio goes through the relay
// here. A call without a record here has that, and no leg of the P-CSCF.
// The relay lets go of it when nothing comes from either phone any more.
func (e *edgePhones) talking(ids []string) (out []string) {
	r := e.a.relay.Load()
	if r == nil || !e.a.float.holds(e.at) {
		return nil
	}
	want := make(map[string]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}
	keys := r.FloatingSessions(e.at)
	if e.other.IsValid() {
		keys = append(keys, r.FloatingSessions(e.other)...)
	}
	for _, key := range keys {
		id, ok := strings.CutPrefix(key, "pcscf|")
		if i := strings.LastIndexByte(id, '|'); ok && i > 0 && want[id[:i]] {
			delete(want, id[:i])
			out = append(out, id[:i])
		}
	}
	return out
}

// edgeAt reports whether the phones of this node's P-CSCF go with an address.
func (a *App) edgeAt(ip netip.Addr) bool { return a.edge != nil && a.edge.contains(ip) }
