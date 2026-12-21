package proxy

import (
	"errors"
	"math/rand/v2"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// SIP overload control between servers (RFC 7339, the loss-rate
// algorithm). A server that cannot keep up tells the servers sending to
// it, in the Via of its responses, what share of their requests to hold
// back and for how long; those servers refuse that share themselves (503)
// instead of sending it. Both sides say they take part with the oc
// parameter of the Via header.
//
// As the sender: requests forwarded to trusted servers carry oc, and what
// the next hop says in return is kept for that next hop. New requests are
// held back at the rate it asked for; requests inside a call, and calls
// to the emergency services, always go.
//
// As the receiver: when the requests this node has in hand pass MaxActive
// it asks the servers it trusts (other nodes of the network, carriers:
// never handsets, which the flood guard deals with) to send less.

// ErrShed is returned by Forward for a request held back because its next
// hop asked for less.
var ErrShed = errors.New("the next hop is overloaded and asked for fewer requests")

// Overload is one node's overload control.
type Overload struct {
	// MaxActive is how many requests in hand make this node ask for less
	// (0: it never asks). Active counts them.
	MaxActive int64
	Active    func() int64
	// Validity is how long a request for less stands (default 2 s).
	Validity time.Duration
	// Peer reports whether an address is a server to tell: never a
	// handset.
	Peer func(netip.Addr) bool

	mu    sync.Mutex
	hops  map[string]*hopLoad // next hop ("udp|192.0.2.1:5060") -> what it asked
	seq   atomic.Uint64
	shed  atomic.Uint64
	asked atomic.Uint64
}

type hopLoad struct {
	loss  int // percent of requests to hold back
	until time.Time
	seq   uint64
}

// viaMark is what a forwarded request's Via says: this node takes part.
const viaMark = `;oc;oc-algo="loss"`

// An in-memory handoff shares the same pressure signal, so shedding it
// would throttle the local registration path rather than a remote peer.
func (o *Overload) remote(n *Node, dst transport.Target) bool {
	return o.Peer != nil && o.Peer(dst.Addr.Addr().Unmap()) && !n.E.TM.IsLoopback(dst)
}

func (o *Overload) feedback(n *Node, dst transport.Target, resp *sip.Message) bool {
	r := resp.Recv
	return r != nil && !r.Loopback && strings.EqualFold(r.Proto, dst.Proto) && r.Src == dst.Addr && o.remote(n, dst)
}

// RFC 7339 sections 4.4 and 9. Compare decimals exactly in 1/100000
// units. Read older integer-only values as whole numbers.
func ocSequence(s string) (uint64, bool) {
	a, b, dot := strings.Cut(s, ".")
	if len(a) == 0 || len(a) > 12 || (dot && len(b) == 0) || len(b) > 5 {
		return 0, false
	}
	whole, err := strconv.ParseUint(a, 10, 64)
	if err != nil {
		return 0, false
	}
	frac, err := strconv.ParseUint(b+strings.Repeat("0", 5-len(b)), 10, 64)
	if err != nil {
		return 0, false
	}
	return whole*100000 + frac, true
}

func (o *Overload) nextSequence() string {
	for {
		prev := o.seq.Load()
		next := max(uint64(time.Now().UnixMicro()/10), prev+1)
		if o.seq.CompareAndSwap(prev, next) {
			return strconv.FormatUint(next/100000, 10) + "." + strconv.FormatUint(100000+next%100000, 10)[1:]
		}
	}
}

// Shed reports how many requests were held back for an overloaded next
// hop, and how many times this node asked a sender for less.
func (o *Overload) Stats() (shed, asked uint64) { return o.shed.Load(), o.asked.Load() }

// hold reports whether a request to a next hop is to be held back.
func (o *Overload) hold(hop string, m *sip.Message) bool {
	if m.ToTag() != "" || exempt(m) {
		return false
	}
	o.mu.Lock()
	h := o.hops[hop]
	if h != nil && time.Now().After(h.until) {
		delete(o.hops, hop)
		h = nil
	}
	loss := 0
	if h != nil {
		loss = h.loss
	}
	o.mu.Unlock()
	if loss <= 0 || rand.IntN(100) >= loss {
		return false
	}
	o.shed.Add(1)
	return true
}

// exempt: requests that are never held back (RFC 7339 §5.10.1): those
// that end or complete something, and calls to the emergency services.
func exempt(m *sip.Message) bool {
	switch m.Method {
	case sip.MethodAck, sip.MethodCancel, sip.MethodBye, sip.MethodPrack:
		return true
	}
	if m.Method != sip.MethodInvite {
		return false
	}
	if m.EmergencyRoute {
		return true
	}
	uri := strings.ToLower(m.RequestURI)
	return uri == "urn:service:sos" || strings.HasPrefix(uri, "urn:service:sos.")
}

// learn takes what a next hop said in the Via of a response (our own Via,
// the topmost one).
func (o *Overload) learn(hop string, resp *sip.Message) {
	via, err := sip.ParseVia(resp.First(sip.HdrVia))
	if err != nil {
		return
	}
	algo, ok := via.Param("oc-algo")
	if ok && !strings.EqualFold(algo, "loss") {
		return
	}
	lossText, _ := via.Param("oc")
	percentage, err := strconv.ParseUint(lossText, 10, 8)
	if err != nil || percentage > 100 {
		return
	}
	loss := int(percentage)
	seqText, _ := via.Param("oc-seq")
	seq, ok := ocSequence(seqText)
	if !ok {
		return
	}
	validity := 500 * time.Millisecond
	if txt, ok := via.Param("oc-validity"); ok {
		n, err := strconv.ParseUint(txt, 10, 32)
		if err != nil {
			return
		}
		validity = time.Duration(n) * time.Millisecond
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.hops == nil {
		o.hops = map[string]*hopLoad{}
	}
	now := time.Now()
	old := o.hops[hop]
	if old != nil && now.Before(old.until) {
		// Duplicates must not prolong the reduction.
		if seq <= old.seq {
			return
		}
		if loss == 0 || validity == 0 {
			// Ignore a delayed reduction until its original window ends.
			old.loss, old.seq = 0, seq
			return
		}
	}
	if loss == 0 || validity == 0 {
		delete(o.hops, hop)
		return
	}
	o.hops[hop] = &hopLoad{loss: loss, until: now.Add(validity), seq: seq}
}

// ask writes this node's request for less into a response on its way to a
// server that takes part (its Via, the topmost one, has oc).
func (o *Overload) ask(req, resp *sip.Message) {
	if req.Recv == nil || req.Recv.Loopback || o.Peer == nil || !o.Peer(req.Recv.Src.Addr().Unmap()) {
		return
	}
	offered, err := sip.ParseVia(req.First(sip.HdrVia))
	if err != nil {
		return
	}
	if p, ok := offered.Param("oc"); !ok || p != "" {
		return
	}
	algorithms, marked := offered.Param("oc-algo")
	if marked {
		found := false
		for _, name := range strings.Split(algorithms, ",") {
			if strings.EqualFold(strings.TrimSpace(name), "loss") {
				found = true
			}
		}
		if !found {
			return
		}
	}
	top := resp.First(sip.HdrVia)
	via, err := sip.ParseVia(top)
	if err != nil {
		return
	}
	var loss, validity int64
	if o.MaxActive > 0 && o.Active != nil {
		if active := o.Active(); active > o.MaxActive {
			loss = max(1, min((active-o.MaxActive)*100/active, 90))
			validity = o.Validity.Milliseconds()
			if validity <= 0 {
				validity = 2000
			}
		}
	}
	if loss == 0 && !marked {
		return
	}
	head, _, _ := strings.Cut(top, ";")
	var next strings.Builder
	next.WriteString(head)
	for _, p := range sip.SplitParameters(via.Params) {
		k, _, _ := strings.Cut(p, "=")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "", "oc", "oc-algo", "oc-validity", "oc-seq":
			continue
		}
		next.WriteString(";" + p)
	}
	next.WriteString(";oc=" + strconv.FormatInt(loss, 10) + `;oc-algo="loss";oc-validity=` + strconv.FormatInt(validity, 10) + ";oc-seq=" + o.nextSequence())
	resp.ReplaceFirst(sip.HdrVia, next.String())
	if loss > 0 {
		o.asked.Add(1)
	}
}

// Holding reports whether a request about to go to a target would be held
// back, so that the caller can send it somewhere else instead. A request
// it answers false for is not judged again when it is forwarded (the dice
// are thrown once for each request).
func (o *Overload) Holding(r *Request, t Target) bool {
	probe := r.Out.Clone()
	if t.URI != "" {
		probe.RequestURI = t.URI
	}
	dst, err := r.Node.nextHop(r.Ctx, probe, t)
	if err != nil {
		return false
	}
	if !o.remote(r.Node, dst) {
		return false
	}
	if o.hold(hopKey(dst), r.Out) {
		return true
	}
	r.overloadPassed = hopKey(dst)
	return false
}
