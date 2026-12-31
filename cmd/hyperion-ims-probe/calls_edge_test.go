package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/callset"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// standIn is just enough of an edge server for lab-calls: it registers anybody,
// connects phones by number, and relays their audio.
type standIn struct {
	t     *testing.T
	tr    *ua.Transport
	mu    sync.Mutex
	phone map[string]*sip.Message // by number, its last REGISTER
	calls map[string]*standInCall
	deaf  atomic.Bool // the relay passes nothing on

	asked, withdrew atomic.Int32 // registrations
}

type standInCall struct {
	from, to netip.AddrPort
	a, b     *net.UDPConn // the relay towards each
}

func newStandIn(t *testing.T) *standIn {
	tr, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	s := &standIn{t: t, tr: tr, phone: map[string]*sip.Message{}, calls: map[string]*standInCall{}}
	tr.SetHandler(s.handle)
	return s
}

func (s *standIn) handle(m *sip.Message) {
	switch m.Method {
	case sip.MethodRegister:
		to, _ := m.ToAddr()
		number := "tel:+4477009" + to.URI.User[len(to.URI.User)-5:]
		s.mu.Lock()
		if s.phone[number] = m; m.Expires() == 0 {
			delete(s.phone, number)
			s.withdrew.Add(1)
		} else {
			s.asked.Add(1)
		}
		s.mu.Unlock()
		s.tr.Respond(m, 200, "OK", "edge", sip.Header{Name: sip.HdrPAssociatedURI, Value: "<" + to.URI.String() + ">, <" + number + ">"})
	case sip.MethodInvite:
		s.connect(m)
	default: // ACK, BYE
		s.mu.Lock()
		c := s.calls[m.CallID()]
		s.mu.Unlock()
		if c == nil {
			s.tr.Respond(m, 481, "Unknown", "")
			return
		}
		to := c.to
		if m.Recv.Src == c.to {
			to = c.from
		}
		out := m.Clone()
		out.PopFirst(sip.HdrVia)
		out.PopFirst(sip.HdrRoute)
		if m.Method == sip.MethodAck {
			out.Prepend(sip.HdrVia, sip.FormatVia("UDP", "127.0.0.1", int(s.tr.Local().Port()), sip.NewBranch(), true))
			_ = s.tr.Send(out, to)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		res, err := s.tr.Do(ctx, out, to, nil)
		if err != nil {
			s.tr.Respond(m, 408, "Timeout", "")
			return
		}
		s.tr.Respond(m, res.StatusCode, res.Reason, "")
		c.a.Close()
		c.b.Close()
	}
}

func (s *standIn) connect(m *sip.Message) {
	s.mu.Lock()
	callee, ok := s.phone[m.RequestURI]
	s.mu.Unlock()
	if !ok {
		s.tr.Respond(m, 404, "Not Found", "edge")
		return
	}
	c := &standInCall{from: m.Recv.Src, to: callee.Recv.Src}
	for _, side := range []**net.UDPConn{&c.a, &c.b} {
		x, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			s.t.Error(err)
			return
		}
		*side = x
	}
	route := sip.Header{Name: sip.HdrRecordRoute, Value: "<sip:" + s.tr.Local().String() + ";lr>"}
	out := m.Clone()
	out.PopFirst(sip.HdrVia)
	out.Headers = append(out.Headers, route)
	if contact, err := sip.ParseAddr(callee.First(sip.HdrContact)); err == nil {
		out.RequestURI = contact.URI.String()
	}
	audioA := s.through(out, c.b)
	s.mu.Lock()
	s.calls[m.CallID()] = c
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := s.tr.Do(ctx, out, c.to, nil)
	if err != nil || res.StatusCode != 200 {
		s.tr.Respond(m, 480, "Temporarily Unavailable", "edge")
		return
	}
	audioB := s.through(res, c.a)
	go s.pump(c.a, c.b, audioB)
	go s.pump(c.b, c.a, audioA)
	r := sip.NewResponse(m, res.StatusCode, res.Reason, res.ToTag())
	r.Headers = append(r.Headers, route, sip.Header{Name: sip.HdrContact, Value: res.Get(sip.HdrContact)})
	r.SetBody("application/sdp", res.Body)
	_ = s.tr.Send(r, m.Recv.Src)
}

// through has an SDP name one of the relay's sockets, and returns whom it named.
func (s *standIn) through(m *sip.Message, relay *net.UDPConn) netip.AddrPort {
	var ip string
	var port int
	for _, line := range strings.Split(string(m.Body), "\r\n") {
		if _, err := fmt.Sscanf(line, "m=audio %d", &port); err == nil {
			m.Body = bytes.Replace(m.Body, []byte(line), []byte(strings.Replace(line, fmt.Sprint(port), fmt.Sprint(relay.LocalAddr().(*net.UDPAddr).Port), 1)), 1)
		}
		_, _ = fmt.Sscanf(line, "c=IN IP4 %s", &ip)
	}
	at, err := netip.ParseAddrPort(fmt.Sprintf("%s:%d", ip, port))
	if err != nil {
		s.t.Error(err)
	}
	return at
}

func (s *standIn) pump(in, out *net.UDPConn, to netip.AddrPort) {
	buf := make([]byte, 2048)
	for {
		n, err := in.Read(buf)
		if err != nil {
			return
		}
		if !s.deaf.Load() {
			_, _ = out.WriteToUDPAddrPort(buf[:n], to)
		}
	}
}

// lab-calls from its arguments to its report: phones are registered and called by
// the numbers they are given, the audio is counted, a line on the input divides
// the report, and the calls and registrations are gone in the end.
func TestLabCalls(t *testing.T) {
	s := newStandIn(t)
	args := []string{"-pcscf", s.tr.Local().String(), "-isolated-lab", "-calls", "6", "-rate", "50", "-hold", "1500ms", "-per-socket", "3", "-raw"}
	in, marks := io.Pipe()
	go func() {
		time.Sleep(time.Second)
		fmt.Fprintln(marks, "relay stops for a moment")
		time.Sleep(40 * time.Millisecond) // it is noted by then
		s.deaf.Store(true)
		time.Sleep(200 * time.Millisecond)
		s.deaf.Store(false)
		marks.Close()
	}()
	var out bytes.Buffer
	if err := labCalls(args, in, &out); err != nil {
		t.Fatalf("%v: %s", err, out.Bytes())
	}
	var r callsReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Whole.Ingress != nil {
		t.Fatal("optional timestamps were enabled by default")
	}
	if r.Registered != 12 || r.Kept != 6 || len(r.Parts) != 2 || r.Parts[1].From != "relay stops for a moment" || r.Whole.Wrong+r.Whole.Twice > 0 {
		t.Fatalf("report: %s", out.Bytes())
	}
	if g := r.Parts[1].Gap; r.Parts[0].Lost > 0 || r.Parts[1].Lost == 0 || g.P50 < 150 || g.Max > 1000 {
		t.Errorf("a silence of 200ms was measured as: %s", out.Bytes())
	}
	s.mu.Lock()
	if len(s.phone) != 0 {
		t.Errorf("%d phones are still registered", len(s.phone))
	}
	s.mu.Unlock()
	// The report of two of them side by side.
	file := filepath.Join(t.TempDir(), "one.json")
	if err := os.WriteFile(file, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	var joined bytes.Buffer
	if err := labCallsJoin([]string{file, file}, &joined); err != nil {
		t.Fatal(err)
	}
	var j callset.Report
	if err := json.Unmarshal(joined.Bytes(), &j); err != nil || j.Kept != 12 || j.Whole.Sent != 2*r.Whole.Sent || j.Parts[1].Gap.Max != r.Parts[1].Gap.Max {
		t.Fatalf("joined: %v %s", err, joined.Bytes())
	}
	if j.Parts[1].FirstFresh == nil || j.Parts[1].FirstTimely == nil || j.Parts[1].TimelyDirections != 24 {
		t.Fatalf("joined summaries lost: %s", joined.Bytes())
	}
	for _, key := range []string{`"gaps_ms"`, `"fresh_samples_ms"`, `"timely_samples_ms"`} {
		if !bytes.Contains(out.Bytes(), []byte(key)) || bytes.Contains(joined.Bytes(), []byte(key)) {
			t.Errorf("expected %s only in the raw report", key)
		}
	}
}

// The relay dies for good: the calls stay up by the signalling, and nobody hears
// anybody. They are lost, and the command says so.
func TestLabCallsLost(t *testing.T) {
	s := newStandIn(t)
	time.AfterFunc(1200*time.Millisecond, func() { s.deaf.Store(true) })
	var out bytes.Buffer
	err := labCalls([]string{"-pcscf", s.tr.Local().String(), "-isolated-lab", "-calls", "3", "-rate", "50", "-hold", "2800ms"}, strings.NewReader(""), &out)
	var r callsReport
	if e := json.Unmarshal(out.Bytes(), &r); e != nil {
		t.Fatal(e)
	}
	if err == nil || r.Dropped != 3 || r.Kept != 0 || r.Why["dropped: the phone called hears nothing"] != 3 {
		t.Errorf("%v: %s", err, out.Bytes())
	}
}

// Phones that lose their site register with another one, and are withdrawn there.
func TestLabReconnectElsewhere(t *testing.T) {
	one, two := newStandIn(t), newStandIn(t)
	var out bytes.Buffer
	err := labReconnect([]string{"-isolated-lab", "-pcscf", one.tr.Local().String(), "-then", two.tr.Local().String(), "-wait",
		"-first", "101", "-ues", "40", "-percent", "50", "-per-socket", "8", "-ramp", "1s", "-window", "1s"}, strings.NewReader("site 1 removed\n"), &out)
	var r reconnectReport
	if bad := json.Unmarshal(out.Bytes(), &r); err != nil || bad != nil {
		t.Fatalf("%v, %v: %s", err, bad, out.Bytes())
	}
	if r.Mark != "site 1 removed" || r.Prime.OK != 40 || r.Refresh.OK != 20 || r.Withdraw.OK != 40 {
		t.Errorf("mark %q, prime %+v, wave %+v, withdrawal %+v", r.Mark, r.Prime, r.Refresh, r.Withdraw)
	}
	got := [4]int32{one.asked.Load(), one.withdrew.Load(), two.asked.Load(), two.withdrew.Load()}
	if want := [4]int32{40, 0, 20, 40}; got != want {
		t.Errorf("registrations and withdrawals at the first and at the second site: %v, want %v", got, want)
	}
	one.mu.Lock()
	defer one.mu.Unlock()
	if one.phone["tel:+447700900101"] == nil || one.phone["tel:+447700900140"] == nil || len(one.phone) != 40 {
		t.Errorf("%d identities, want 101 to 140", len(one.phone))
	}
}

func TestLabCallsIngress(t *testing.T) {
	s := newStandIn(t)
	var out bytes.Buffer
	args := []string{"-pcscf", s.tr.Local().String(), "-isolated-lab", "-calls", "2", "-rate", "50", "-hold", "1200ms", "-ingress"}
	if err := labCalls(args, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	var r callsReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	x := r.Whole.Intervals
	if x == nil || x.FirstReads != 4 || x.SendPairs+4 != r.Whole.Sent || x.FirstReads+x.KernelPairs+x.UnknownPairs+x.ReversedPairs != r.Whole.Heard ||
		x.Peak == nil || x.Peak.ReadNS <= 0 || x.MaxSendNS <= 0 || r.Whole.Gap == nil || r.Whole.Gap.Max != float64(max(x.Peak.ReadNS, x.MaxTailNS)/1000)/1000 {
		t.Fatalf("interval totals %s", out.Bytes())
	}
	g := r.Whole.Ingress
	if r.Kept != 2 || r.Whole.Heard == 0 || g == nil || g.Samples+g.ClockErrors+g.Unavailable != r.Whole.Heard ||
		g.AlreadyLate+g.LateAfterArrival+g.LateUnknown != r.Whole.LateByTransit.Over60MS {
		t.Fatalf("incomplete packet timing report %s", out.Bytes())
	}
}
