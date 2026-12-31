//go:build linux

package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/callset"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/n5"
	"lodestarnetworks.co.uk/hyperion-ims/internal/rx"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// What the parties of a call do with it while its edge is lost, and the policy
// server that the edges ask for the bearers of its audio.

// phoneCodecs is what a phone offers, as its SDP lists and explains it.
type phoneCodecs struct{ list, maps string }

var (
	codecsUsual = phoneCodecs{"104 8 101", "a=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 mode-change-capability=2\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/16000\r\n"}
	codecsOther = phoneCodecs{"102 100", "a=rtpmap:102 AMR/8000\r\na=rtpmap:100 telephone-event/8000\r\n"}
)

// audio is the SDP of a phone that offers or takes some codecs, and sends and
// takes audio as dir says.
func (p *lossMobile) audio(codecs phoneCodecs, dir string) []byte {
	ip := p.T.Local().Addr()
	family := "IP4"
	if ip.Is6() {
		family = "IP6"
	}
	return fmt.Appendf(nil, "v=0\r\no=- 1 1 IN %[6]s %[1]s\r\ns=-\r\nc=IN %[6]s %[1]s\r\nt=0 0\r\nm=audio %[2]d RTP/AVP %[3]s\r\nb=AS:41\r\n%[4]sa=ptime:20\r\na=%[5]s\r\n",
		ip.String(), p.MediaPort, codecs.list, codecs.maps, dir, family)
}

// reinvite changes a call, and returns the answer.
func (p *lossMobile) reinvite(t *testing.T, ctx context.Context, d *ua.Dialog, sdp []byte) *sip.Message {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := p.Send(ctx, d, sip.MethodInvite, "application/sdp", sdp)
	if err != nil {
		t.Logf("%s changes the call: %v", p.name, err)
		return nil
	}
	ack := lossBye(d)
	ack.Method = sip.MethodAck
	ack.Set(sip.HdrCSeq, fmt.Sprintf("%d ACK", d.CSeq))
	ack.Prepend(sip.HdrVia, sip.FormatVia("UDP", p.T.Local().Addr().String(), int(p.T.Local().Port()), sip.NewBranch(), true))
	lossCheck(t, p.T.Send(ack, p.Cfg.PCSCF))
	return res
}

// watchCall notes what a phone is asked in a call that is up, and has it answer
// with the codecs that it is offered. One that is put on hold only takes audio in
// its answer (RFC 3264 section 6.1).
func (p *lossMobile) watchCall() {
	p.MediaSDP = func(int) []byte {
		p.mu.Lock()
		defer p.mu.Unlock()
		dir := map[bool]string{false: "sendrecv", true: "recvonly"}[p.quiet]
		p.quiet = false // it also writes the offers of its own calls so
		return p.audio(p.speaks, dir)
	}
	p.SetOnReinvite(func(m *sip.Message) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.quiet = strings.Contains(string(m.Body), "a=sendonly")
		if p.asked = append(p.asked, m); strings.Contains(string(m.Body), "AMR/8000") {
			p.speaks = codecsOther
		} else if len(m.Body) > 0 {
			p.speaks = codecsUsual
		}
	})
	p.SetHooks(nil, func(m *sip.Message) {
		p.mu.Lock()
		p.asked = append(p.asked, m)
		p.mu.Unlock()
		groundNote(p.byes, m.CallID())
	})
}

// lastAsked is the last re-INVITE that a phone got.
func (p *lossMobile) lastAsked() *sip.Message {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, m := range slices.Backward(p.asked) {
		if m.Method == sip.MethodInvite {
			return m
		}
	}
	return nil
}

// shown reports whether a phone was shown a number by what it was asked in calls
// that were up.
func (p *lossMobile) shown(number string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.ContainsFunc(p.asked, func(m *sip.Message) bool { return strings.Contains(string(m.Bytes()), number) })
}

// callChanges is what a phone does with a call that is up.
var callChanges = []struct {
	what   string
	codecs phoneCodecs
	dir    string
}{
	{"holds", codecsUsual, "sendonly"},
	{"takes it back", codecsUsual, "sendrecv"},
	{"holds again", codecsUsual, "sendonly"},
	{"takes it back again", codecsUsual, "sendrecv"},
	{"has another codec", codecsOther, "sendrecv"},
	{"has the first codec again", codecsUsual, "sendrecv"},
}

// changes has a phone hold a call and take it back, twice, change its codec and
// refresh its session. Each change has to reach the other phone, and the audio of
// both has to stay where it is, at the relay. It says what went wrong.
func (p *lossMobile) changes(t *testing.T, ctx context.Context, callID string, far *lossMobile) string {
	t.Helper()
	d := p.Dialog(callID)
	if d == nil {
		return p.name + " is not in the call any more"
	}
	for _, c := range callChanges {
		res := p.reinvite(t, ctx, d, p.audio(c.codecs, c.dir))
		if statusOf(res) != "200 OK" {
			return fmt.Sprintf("%s %s: %s", p.name, c.what, statusOf(res))
		}
		if to := sdpTarget(t, res.Body); to != p.to {
			return fmt.Sprintf("%s %s: it is to send to %v, not to %v", p.name, c.what, to, p.to)
		}
		codec, _, _ := strings.Cut(c.codecs.list, " ")
		if m := far.lastAsked(); m == nil || sdpTarget(t, m.Body) != far.to || !strings.Contains(string(m.Body), "a="+c.dir) || !strings.Contains(string(m.Body), "a=rtpmap:"+codec+" ") {
			return fmt.Sprintf("%s %s: %s heard %v", p.name, c.what, far.name, m)
		}
	}
	for _, sdp := range [][]byte{nil, p.audio(codecsUsual, "sendrecv")} {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		ctype := ""
		if sdp != nil {
			ctype = "application/sdp"
		}
		res, err := p.Send(ctx, d, sip.MethodUpdate, ctype, sdp)
		cancel()
		if statusOf(res) != "200 OK" {
			return fmt.Sprintf("%s refreshes the session, with SDP %v: %s (%v)", p.name, sdp != nil, statusOf(res), err)
		}
	}
	return "all of it"
}

// ---------------------------------------------------------------- the policy server

// lossPolicy is the policy server of a ground: a PCRF at the HSS's address, or
// a PCF. It knows the sessions that the edges have opened there, and who has.
type lossPolicy struct {
	strict bool // the PCRF takes what is said of a session only from the name that opened it
	node   *d.Node

	mu      sync.Mutex
	open    map[string]*lossGrant
	n       int
	ended   []string // whose voice bearers were released, by whom
	unknown []string // what else it was told
}

type lossGrant struct {
	id, name string // of the edge that opened it, or where it wants to be told
	phone    string
	voice    bool
	updates  int
}

const groundPCF = groundHSS + ":7777"

// policy has the edges of a ground ask a policy server: "rx", "n5" or, by the
// phone, both ("mixed").
func (g *lossGround) policy(t *testing.T, kind string) *lossPolicy {
	t.Helper()
	s := &lossPolicy{open: map[string]*lossGrant{}}
	if kind != "n5" {
		s.node = g.hss.node
		s.serveRx()
	}
	if kind != "rx" {
		s.serveN5(t)
	}
	return s
}

func (s *lossPolicy) serveRx() {
	s.node.Handle(rx.App, d.CmdAA, func(_ context.Context, _ *d.Peer, req *d.Message) *d.Message {
		s.mu.Lock()
		defer s.mu.Unlock()
		sid, name := req.SessionIDValue(), req.OriginHostValue()
		a := req.Answer()
		a.Add(d.SessionID.Str(sid))
		switch p := s.open[sid]; {
		case p == nil && req.U32(d.RxRequestType) == 0:
			p = &lossGrant{id: sid, name: name, voice: !req.Has(d.AFSignallingProtocol)}
			if ip := req.Find(d.FramedIPAddress); ip != nil {
				p.phone = net.IP(ip.Data).String()
			}
			s.open[sid] = p
		case p == nil || s.strict && p.name != name:
			s.unknown = append(s.unknown, "update from "+name)
			return a.Result(d.ResultUnknownSessionID)
		default:
			p.updates++
		}
		return a.Result(d.ResultSuccess)
	})
	s.node.Handle(rx.App, d.CmdSessionTermination, func(_ context.Context, _ *d.Peer, req *d.Message) *d.Message {
		s.mu.Lock()
		defer s.mu.Unlock()
		sid, name := req.SessionIDValue(), req.OriginHostValue()
		a := req.Answer()
		a.Add(d.SessionID.Str(sid))
		p := s.open[sid]
		if p == nil || s.strict && p.name != name {
			s.unknown = append(s.unknown, "end from "+name)
			return a.Result(d.ResultUnknownSessionID)
		}
		s.endLocked(p, name)
		return a.Result(d.ResultSuccess)
	})
}

func (s *lossPolicy) endLocked(p *lossGrant, by string) {
	delete(s.open, p.id)
	if p.voice {
		s.ended = append(s.ended, p.phone+" by "+strings.TrimSuffix(by, "."+testDomain))
	}
}

func (s *lossPolicy) serveN5(t *testing.T) {
	t.Helper()
	const path = "/npcf-policyauthorization/v1/app-sessions"
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
		var msg n5.AppSessionContext
		if json.NewDecoder(r.Body).Decode(&msg) != nil || msg.AscReqData == nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.n++
		p := &lossGrant{id: fmt.Sprintf("session%d", s.n), name: msg.AscReqData.NotifURI, phone: msg.AscReqData.UEIPv4}
		_, signalling := msg.AscReqData.MedComponents["0"]
		p.voice = !signalling
		s.open[p.id] = p
		w.Header().Set("Location", "http://"+groundPCF+path+"/"+p.id)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("{}"))
	})
	mux.HandleFunc("PATCH "+path+"/{id}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		p := s.open[r.PathValue("id")]
		if p == nil {
			s.unknown = append(s.unknown, "update")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		p.updates++
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST "+path+"/{id}/delete", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		p := s.open[r.PathValue("id")]
		if p == nil {
			s.unknown = append(s.unknown, "end")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		from, _, _ := net.SplitHostPort(r.RemoteAddr)
		s.endLocked(p, from)
		w.WriteHeader(http.StatusNoContent)
	})
	proto := new(http.Protocols)
	proto.SetUnencryptedHTTP2(true)
	srv := &http.Server{Protocols: proto, Handler: mux}
	l, err := net.Listen("tcp", groundPCF)
	lossCheck(t, err)
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
}

// asks sets an edge up to ask the policy server.
func (r *groundRole) asks(c *config.Config, facing string) {
	if r.Policy == "" {
		return
	}
	x := config.Rx{Enabled: true, SignallingAAR: true, ReleaseOnAbort: true}
	if r.Policy != "n5" {
		x.PCRFHost, x.PCRFRealm = "hss.test", testDomain
		c.Diameter.Peers[0].Applications = []string{"Cx", "Rx"}
	}
	if r.Policy != "rx" {
		x.Interface, x.PCF, x.NotifyListen, x.NotifyURI = r.Policy, "http://"+groundPCF, facing+":7781", "http://"+facing+":7781"
	}
	if r.Policy == "mixed" {
		c.PCSCF.OwnAddresses, c.PCSCF.NAT = true, false
		x.LTEPools, x.NRPools = []string{"192.0.2.41/32", "192.0.2.43/32"}, []string{"192.0.2.42/32"}
	}
	c.PCSCF.Rx = x
}

// voice are the voice bearers that are open.
func (s *lossPolicy) voice() (list []lossGrant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.open {
		if p.voice {
			list = append(list, *p)
		}
	}
	return list
}

// signalling counts the sessions of registered phones.
func (s *lossPolicy) signalling() int {
	all := len(s.voice())
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.open) - all
}

// followed reports whether every voice bearer has been told of a change of its
// audio.
func (s *lossPolicy) followed() bool {
	v := s.voice()
	return len(v) > 0 && !slices.ContainsFunc(v, func(p lossGrant) bool { return p.updates == 0 })
}

// released counts the voice bearers that were released, and forgets them.
func (s *lossPolicy) released() (ended, unknown []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ended, unknown = s.ended, s.unknown
	s.ended, s.unknown = nil, nil
	return ended, unknown
}

// settled waits until no voice bearer is left. So many have to have been released
// since it was last looked at, by the edge that is named if one is, and nothing
// else said.
func (s *lossPolicy) settled(t *testing.T, bearers int, by string) {
	t.Helper()
	var ended, rest []string
	for until := time.Now().Add(10 * time.Second); len(s.voice()) > 0 || len(ended) < bearers; time.Sleep(20 * time.Millisecond) {
		e, r := s.released()
		if ended, rest = append(ended, e...), append(rest, r...); time.Now().After(until) {
			break
		}
	}
	if n := len(s.voice()); n != 0 || len(ended) != bearers || len(rest) != 0 || slices.ContainsFunc(ended, func(e string) bool { return !strings.HasSuffix(e, by) }) {
		t.Errorf("%d voice bearers left, released %q, want %d by %s; the policy server was told %q beside that", n, ended, bearers, by, rest)
	}
}

// lose has the network lose the voice bearer of a phone: the policy server tells
// whoever has opened its session.
func (s *lossPolicy) lose(t *testing.T, ctx context.Context, phone string) {
	t.Helper()
	s.mu.Lock()
	var p *lossGrant
	for _, o := range s.open {
		if o.voice && o.phone == phone {
			p = o
		}
	}
	if p == nil {
		s.mu.Unlock()
		t.Fatalf("no bearer of %s", phone)
	}
	if !strings.Contains(p.id, ";") {
		delete(s.open, p.id) // a PCRF still wants to hear that the session is over
	}
	s.mu.Unlock()
	if strings.Contains(p.id, ";") {
		asr := d.NewRequest(d.CmdAbortSession, d.AppRx)
		asr.Add(d.SessionID.Str(p.id), d.OriginHost.Str("hss.test"), d.OriginRealm.Str(testDomain),
			d.DestinationRealm.Str(testDomain), d.DestinationHost.Str(p.name), d.AuthApplicationID.U32(d.AppRx), d.AbortCause.U32(0))
		ans, err := s.node.Send(ctx, asr)
		lossCheck(t, err)
		if code, _, _ := ans.ResultCodes(); code != d.ResultSuccess {
			t.Logf("%s, told of a lost bearer, answers %d", p.name, code)
		}
		return
	}
	h2 := new(http.Protocols)
	h2.SetUnencryptedHTTP2(true)
	client := &http.Client{Transport: &http.Transport{Protocols: h2}, Timeout: 5 * time.Second}
	res, err := client.Post(p.name+"/terminate", "application/json", strings.NewReader(`{"termCause":"UNSPECIFIED"}`))
	lossCheck(t, err)
	res.Body.Close()
}

// ---------------------------------------------------------------- records

// carriedOn is what a node's log says of the calls that it has carried on.
func (n *lossNode) carriedOn(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(lossLog(n.lossSpec))
	lossCheck(t, err)
	for line := range strings.Lines(string(b)) {
		if _, rest, ok := strings.Cut(line, `msg="calls of the node before carried on" `); ok {
			return "calls carried on: " + strings.TrimSpace(rest)
		}
	}
	return "no calls carried on"
}

// legTimes are when the answered legs of a call began, at an edge that has it.
func (s groundStatus) legTimes(callID string) map[string]calls.Call {
	out := map[string]calls.Call{}
	for _, c := range s.Live {
		if c.Function == "pcscf" && c.CallID == callID && c.State == "answered" {
			out[c.Key] = c
		}
	}
	return out
}

// kept says what is wrong with an edge's records of a call that began as legs say
// and has ended just now.
func (s groundStatus) kept(callID string, legs map[string]calls.Call) string {
	seen := map[string]int{}
	for _, c := range s.Recent {
		if c.Function != "pcscf" || c.CallID != callID {
			continue
		}
		was, ok := legs[c.Key]
		seen[c.Key]++
		switch {
		case !ok || seen[c.Key] > 1:
			return "one too many: " + c.Key
		case c.State != "ended" || c.Code != 200:
			return fmt.Sprintf("%s is %s with %d", c.Key, c.State, c.Code)
		case !c.Created.Equal(was.Created) || !c.Answered.Equal(was.Answered) || c.Caller != was.Caller || c.Callee != was.Callee || c.UE != was.UE:
			return fmt.Sprintf("%s: %+v, was %+v", c.Key, c, was)
		case time.Since(c.Ended) > 5*time.Second || c.Duration < c.Ended.Sub(c.Answered).Seconds()-0.01 || c.Duration > time.Since(was.Answered).Seconds()+0.01:
			return fmt.Sprintf("%s ended %v and took %v s", c.Key, c.Ended, c.Duration)
		}
	}
	if len(seen) != len(legs) {
		return fmt.Sprintf("%d of %d", len(seen), len(legs))
	}
	return "each leg once, from its start"
}

// written are the records of calls that a node has on its disk.
func (n *lossNode) written(t *testing.T) (list []calls.Call) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(n.Data, "cdr", "*.jsonl"))
	lossCheck(t, err)
	for _, file := range files {
		b, err := os.ReadFile(file)
		lossCheck(t, err)
		for line := range strings.Lines(string(b)) {
			var c calls.Call
			if json.Unmarshal([]byte(line), &c) == nil { // the last one may be torn
				list = append(list, c)
			}
		}
	}
	return list
}

// hangUps is how an edge loses its address while calls are hung up there, so many a
// second.
type hangUps struct {
	name, how, policy string
	rate              float64
}

// TestSiteLossEdgeHangUps uses the isolated runner documented on
// TestSiteLossProtectedMedia. Many calls are hung up shortly one after the other,
// and the address of their edge moves in the middle of it. Each call is over for
// both its phones and for the core. Each of its legs is recorded at one of the
// edges, once, its bearers are released once, and nothing of its audio is left. An
// edge that is killed may just have written a record and not have said so.
func TestSiteLossEdgeHangUps(t *testing.T) {
	requireLossNamespace(t)
	for _, tc := range []hangUps{
		{"edge killed", "killed", "n5", 200},
		{"edge stopped", "stopped", "rx", 200},
		{"address taken back", "", "n5", 25},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// When the host stands still, the last call can be over before the
			// address moves. Such a trial says nothing, and is done again.
			for try := range 4 {
				done := false
				t.Run(strconv.Itoa(try+1), func(t *testing.T) { done = tc.run(t) })
				if done || t.Failed() {
					return
				}
			}
			t.Error("the address moved too late in every trial")
		})
	}
}

// run reports false when the address moved before the first hang-up or after the
// last one.
func (tc hangUps) run(t *testing.T) (conclusive bool) {
	const n = 60
	if raceDetector {
		tc.rate = min(tc.rate, 40) // an edge takes longer to stop, and is to do so in the middle
	}
	g := newLossGroundFor(t, manySubs(n))
	policy := g.policy(t, tc.policy)
	role := groundRole{Kind: "edge", Site: "a", Float: groundEdgeVIP, Pairs: 4*n + 20, Phones: true, Policy: tc.policy}
	holder, spare := g.add(t, "edge-b", 150, role), (*lossNode)(nil)
	if tc.how != "" {
		spare = g.add(t, "edge-c", 100, role)
	}
	core := g.add(t, "core-a", 0, groundRole{Kind: "core", Site: "a"})
	g.ready(t, holder)
	ctx, cancel := context.WithTimeout(t.Context(), 70*time.Second)
	defer cancel()
	for i := range 4 {
		g.address(t, "192.0.2."+strconv.Itoa(60+i))
	}
	pairs := manyPhones(t, ctx, n, func(i int) *ua.UA {
		return g.simPhone(t, manyIMSI(i), "192.0.2."+strconv.Itoa(60+i%4)+":0", groundEdgeVIP)
	})
	began, moved := map[string]calls.Call{}, make(chan struct{})
	var run *callset.Run
	run = callset.Start(ctx, pairs, callset.Options{Rate: tc.rate, Hold: 1500 * time.Millisecond, Up: func(answered int) {
		eventuallyApp(t, "the calls' bearers", func() bool { return len(policy.voice()) == 2*n })
		for _, c := range holder.look(t).Live {
			if c.Function == "pcscf" {
				began[c.Key] = c
			}
		}
		first := time.Now().Add(1600 * time.Millisecond) // the first hang-up
		go func() {
			defer close(moved)
			if tc.how == "" {
				time.Sleep(time.Until(first))
				role.Preempt = true
				spare = g.add(t, "edge-a", 200, role) // it asks for the address when it is ready
				return
			}
			time.Sleep(time.Until(first.Add(time.Duration(n / 2 / tc.rate * float64(time.Second)))))
			run.Mark("moved")
			if tc.how == "killed" {
				holder.kill(t)
				return
			}
			holder.killed = true
			holder.stop()
		}()
	}})
	r := run.Wait(ctx)
	<-moved
	t.Logf("HANGUPS %s: %d kept, %d not ended in good order: %v", t.Name(), r.Kept, r.NotReleased, r.Why)
	if len(began) != 2*n || r.Answered != n || r.Dropped > 0 {
		t.Fatalf("%d legs, %d calls answered, %d dropped: %v", len(began), r.Answered, r.Dropped, r.Why)
	}
	// A call that the lost edge was seeing to is recorded by the next one, once that
	// has had its time.
	var sum [2]int // the records at each of the edges
	var seen map[string][]calls.Call
	recorded, twice := 0, 0
	for until := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		st, up := spare.tell(t, groundAsk{All: true}), len(core.look(t).Live)
		sum, recorded, twice = [2]int{}, 0, 0
		seen = map[string][]calls.Call{}
		for at, list := range [][]calls.Call{holder.written(t), st.Recent} {
			for _, c := range list {
				if was, ok := began[c.Key]; ok && c.Answered.Equal(was.Answered) {
					sum[at]++
					seen[c.Key] = append(seen[c.Key], c)
				}
			}
		}
		for _, list := range seen {
			recorded++
			twice += len(list) - 1
		}
		if st.Holds && up == 0 && len(st.Live) == 0 && st.Relays == 0 && st.Sessions == 0 && len(policy.voice()) == 0 && recorded == 2*n {
			break
		} else if time.Now().After(until) {
			t.Errorf("left are %d legs at the core, %d at the edge with %d relay sessions, %d of them in the cluster's records, and %d bearers", up, len(st.Live), st.Relays, st.Sessions, len(policy.voice()))
			break
		}
	}
	ended, rest := policy.released()
	t.Logf("HANGUPS %s: %d of %d legs recorded, %d at the first edge and %d at the next, %d twice; %d bearers released, the policy server was told %q beside that",
		t.Name(), recorded, 2*n, sum[0], sum[1], twice, len(ended), rest)
	// The next edge does once more what the lost one had done and could not tell
	// anybody. The policy server has nothing to do then. The records that an edge had
	// written last when it was killed are written again as they are.
	rest = slices.DeleteFunc(rest, func(s string) bool { return tc.how != "" && strings.HasPrefix(s, "end") })
	if tc.how == "killed" {
		for _, c := range slices.Backward(holder.written(t)) {
			if list := seen[c.Key]; len(list) == 2 && list[0].Ended.Equal(list[1].Ended) {
				twice--
			} else if len(list) > 0 {
				break
			}
		}
	}
	if recorded != 2*n || twice > 0 || len(ended) != 2*n || len(rest) > 0 {
		t.Error("not every leg was recorded once, or its bearer not released once")
	}
	return sum[0] > 0 && sum[1] > 0
}

// part has two nodes lose each other while both go on, until mend is called.
func part(t *testing.T, a, b *lossNode) (mend func()) {
	t.Helper()
	routes := func(change func(h *netlink.Handle, r *netlink.Route) error) {
		t.Helper()
		for _, n := range [][2]*lossNode{{a, b}, {b, a}} {
			ns, err := netns.GetFromPid(n[0].cmd.Process.Pid)
			lossCheck(t, err)
			h, err := netlink.NewHandleAt(ns)
			lossCheck(t, err)
			dst, err := netlink.ParseIPNet(n[1].IP + "/32")
			lossCheck(t, err)
			lossCheck(t, change(h, &netlink.Route{Dst: dst, Type: unix.RTN_BLACKHOLE}))
			h.Close()
			ns.Close()
		}
	}
	routes(func(h *netlink.Handle, r *netlink.Route) error { return h.RouteAdd(r) })
	return func() {
		t.Helper()
		routes(func(h *netlink.Handle, r *netlink.Route) error { return h.RouteDel(r) })
	}
}

// TestSiteLossEdgePair uses the isolated runner documented on
// TestSiteLossProtectedMedia. A cluster of two breaks apart for longer than a call
// may be silent. Both nodes have the address then, and the call. The phones reach
// one of them, and the other hears nothing of it. It ends the call neither then nor
// when the two hear each other again. Once the call is over, one of them has the
// record.
func TestSiteLossEdgePair(t *testing.T) {
	requireLossNamespace(t)
	g := newLossGround(t)
	policy := g.policy(t, "n5")
	role := groundRole{Kind: "full", Site: "a", Float: groundEdgeVIP, Phones: true, Policy: "n5", Silence: 10 * time.Second} // the shortest that may be set
	first, second := g.add(t, "full-a", 200, role), g.add(t, "full-b", 100, role)
	g.ready(t, first)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	alice, bob := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP)
	for _, p := range []*lossMobile{alice, bob} {
		lossCheck(t, p.Register(ctx, 600))
	}
	id := alice.call(t, ctx, bob).CallID
	eventuallyApp(t, "the call at the other node", func() bool { st := second.look(t); return st.Legs == 2 && st.Copies == 2 && len(policy.voice()) == 2 })
	began := first.look(t).legTimes(id)
	talk := startLossTalk(&alice.lossEnd, &bob.lossEnd)
	if !talk.both(0, 50, 10*time.Second) {
		t.Fatal("no audio")
	}
	talk.lose()
	mend := part(t, first, second)
	eventuallyApp(t, "the address at both", func() bool { return first.look(t).Holds && second.look(t).Holds })
	time.Sleep(role.Silence + 6*time.Second) // the relay looks every five
	for _, n := range []*lossNode{first, second} {
		if st := n.look(t); st.answered("pcscf", id) != 2 || len(st.Recent) != 0 {
			t.Errorf("%s has %d legs of the call and %d records while the two are apart", n.Name, st.answered("pcscf", id), len(st.Recent))
		}
	}
	mend()
	now, other := first, second
	settled := func() bool {
		a, b := first.look(t), second.look(t)
		if now, other = first, second; b.Holds {
			now, other = second, first
		}
		return a.Holds != b.Holds && now.look(t).answered("pcscf", id) == 2 && other.look(t).answered("pcscf", id) == 0
	}
	for until := time.Now().Add(30 * time.Second); !settled(); time.Sleep(50 * time.Millisecond) { // they try each other every 15 s by now
		if time.Now().After(until) {
			t.Fatal("the address and the call are not at one of them")
		}
	}
	if !talk.end(t, 2*time.Second) {
		t.Error("the audio did not go on")
	}
	if ended, rest := policy.released(); len(ended)+len(rest) > 0 || alice.told() || bob.told() {
		t.Errorf("%q were released, the policy server was told %q, or a phone was told that the call is over", ended, rest)
	}
	if got := alice.changes(t, ctx, id, bob); got != "all of it" {
		t.Errorf("at %s: %s", now.Name, got)
	}
	if bye, told := groundHangUp(t, ctx, id, bob, &alice.lossEnd); bye != "200 OK" || !told {
		t.Errorf("the BYE got %s, the other phone was told: %v", bye, told)
	}
	eventuallyApp(t, "the call closed", func() bool {
		st := now.look(t)
		return st.answered("scscf", id) == 0 && st.answered("pcscf", id) == 0 && st.Relays == 0
	})
	if got := now.look(t).kept(id, began); got != "each leg once, from its start" || other.look(t).recorded("pcscf", id) != 0 {
		t.Errorf("the records at %s: %s; %d at %s", now.Name, got, other.look(t).recorded("pcscf", id), other.Name)
	}
	policy.settled(t, 2, "")
}

// TestSiteLossEdgeSplit uses the isolated runner documented on
// TestSiteLossProtectedMedia. The node with the address loses the others, while phones
// with IPsec still reach it: one is switched off and on, one deregisters. Of two
// nodes both have the address then, and the other one keeps it when they hear each
// other again. Of three the first one lets it go, a moment after it has heard the
// phones. The one that has the address in the end serves each phone as it is by now,
// and so does the next one when that is lost.
func TestSiteLossEdgeSplit(t *testing.T) {
	requireLossNamespace(t)
	for _, nodes := range []int{2, 3} {
		t.Run(fmt.Sprintf("%d nodes", nodes), func(t *testing.T) {
			// The first of three may let go before it has heard both phones, where
			// the host stands still. Such a trial says nothing, and is done again.
			for try := range 4 {
				done := false
				t.Run(strconv.Itoa(try+1), func(t *testing.T) { done = runSplit(t, nodes) })
				if done || t.Failed() {
					return
				}
			}
			t.Error("the address moved too early in every trial")
		})
	}
}

func runSplit(t *testing.T, nodes int) (conclusive bool) {
	g := newLossGround(t)
	role := groundRole{Kind: "full", Site: "a", Float: groundEdgeVIP, Phones: true, IPsec: true}
	for i := range nodes {
		g.add(t, fmt.Sprintf("full-%c", 'a'+i), 200-50*i, role)
	}
	first, others := g.nodes[0], g.nodes[1:]
	g.ready(t, first)
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Second)
	defer cancel()
	alice, bob, carol := g.phone(t, 1, groundEdgeVIP), g.phone(t, 2, groundEdgeVIP), g.phone(t, 3, groundEdgeVIP)
	for _, p := range []*lossMobile{alice, bob, carol} {
		g.protect(t, p)
		lossCheck(t, p.Register(ctx, 600))
	}
	all := func(nodes []*lossNode, is func(st groundStatus) bool) func() bool {
		return func() bool { return !slices.ContainsFunc(nodes, func(n *lossNode) bool { return !is(n.look(t)) }) }
	}
	eventuallyApp(t, "the phones at the other nodes", all(others, func(st groundStatus) bool { return st.Kept == 3 }))
	var mend []func()
	if nodes == 2 { // the phones reach the first one alone
		link, err := netlink.LinkByName(others[0].Name + "br")
		lossCheck(t, err)
		lossCheck(t, netlink.LinkSetDown(link))
		mend = append(mend, func() { lossCheck(t, netlink.LinkSetUp(link)) })
		eventuallyApp(t, "the address at both", all(g.nodes, func(st groundStatus) bool { return st.Holds }))
	} else {
		for _, n := range others {
			mend = append(mend, part(t, first, n))
		}
	}
	alice.attach()
	short, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	if alice.Register(short, 600) != nil || bob.Register(short, 0) != nil || !first.look(t).Holds {
		return false
	}
	if nodes > 2 {
		eventuallyApp(t, "the address at the next node", func() bool { return others[0].look(t).Holds && !first.look(t).Holds })
	}
	for _, f := range mend {
		f()
	}
	serves := func(what string, nodes []*lossNode) (now *lossNode) {
		t.Helper()
		for until := time.Now().Add(30 * time.Second); now == nil; time.Sleep(20 * time.Millisecond) { // they try each other every 15 s by now
			holders := 0
			for _, n := range nodes {
				if st := n.look(t); st.Holds && len(st.Alive) == len(nodes) {
					holders, now = holders+1, n
				} else if st.Holds || len(st.Alive) != len(nodes) {
					holders = 2
				}
			}
			if holders != 1 {
				now = nil
			}
			if time.Now().After(until) {
				t.Fatalf("%s: the nodes do not come together", what)
			}
		}
		time.Sleep(500 * time.Millisecond) // for what they have to tell each other
		if st := now.look(t); st.Phones != 2 {
			t.Errorf("%s: %s knows %d phones, want the two that are registered", what, now.Name, st.Phones)
		}
		for _, p := range [][2]*lossMobile{{carol, alice}, {alice, carol}} {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			if got := groundTry(t, ctx, p[0], p[1]); got != "200 OK" {
				t.Errorf("%s: a call from %s to %s: %s", what, p[0].name, p[1].name, got)
			}
			cancel()
		}
		if got := groundTry(t, ctx, carol, bob); got != "480 Temporarily Unavailable" {
			t.Errorf("%s: a call to the phone that has deregistered: %s", what, got)
		}
		return now
	}
	now := serves("together again", g.nodes)
	eventuallyApp(t, "the phones at the nodes that stand by", all(slices.DeleteFunc(slices.Clone(g.nodes), func(n *lossNode) bool { return n == now }), func(st groundStatus) bool { return st.Kept == 2 }))
	now.kill(t)
	serves("that one lost", slices.DeleteFunc(slices.Clone(g.nodes), func(n *lossNode) bool { return n == now }))
	return true
}
