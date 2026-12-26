package proxy

import (
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
	"lodestarnetworks.co.uk/hyperion-ims/internal/txn"
)

// Route fields that are empty or hold an empty element are rewritten, as
// the values they hold, one to a field where the first Route field was:
// the first value is then the first of the route set, before and after
// each hop removes its own entry (R7-EMPTY-ROUTE).
func TestNormaliseRoutes(t *testing.T) {
	a, b, c := "<sip:a.example;lr>", "<sip:b.example;lr>", "<sip:c.example;lr>"
	for _, tc := range []struct {
		what   string
		fields []string
	}{
		{"an empty field first", []string{"", a + ", " + b}},
		{"a field of white space first", []string{" \t", a, b}},
		{"a leading empty element", []string{", " + a, b}},
		{"an empty element after the first", []string{a + ", , " + b}},
		{"an empty field after the first", []string{a, "", b}},
		{"an empty element at the end of a field", []string{a + ", ,", b}},
		{"empty elements everywhere", []string{",", a + ",, " + b, " , ", ", " + c}},
	} {
		m := &sip.Message{Method: sip.MethodInfo, RequestURI: "sip:probe@192.0.2.1"}
		m.Add(sip.HdrVia, "SIP/2.0/UDP 192.0.2.2;branch=z9hG4bKx")
		for _, f := range tc.fields {
			m.Add(sip.HdrRoute, f)
		}
		m.Add(sip.HdrCallID, "c1")
		want := m.Values(sip.HdrRoute)
		if !normaliseRoutes(m) {
			t.Errorf("%s: not normalised", tc.what)
			continue
		}
		if got := m.Values(sip.HdrRoute); !slices.Equal(got, want) {
			t.Errorf("%s: route set %q, want %q", tc.what, got, want)
		}
		if got := m.GetAll(sip.HdrRoute); !slices.Equal(got, want) {
			t.Errorf("%s: fields %q, want one value each: %q", tc.what, got, want)
		}
		// Every hop takes its own entry off the top and goes by the next.
		for i, v := range want {
			if f := m.First(sip.HdrRoute); f != v {
				t.Errorf("%s: hop %d goes by %q, want %q", tc.what, i, f, v)
			}
			m.PopFirst(sip.HdrRoute)
		}
		if m.Has(sip.HdrRoute) {
			t.Errorf("%s: Route left after the route set: %q", tc.what, m.GetAll(sip.HdrRoute))
		}
		var names []string
		for _, h := range m.Headers {
			names = append(names, h.Name)
		}
		if !slices.Equal(names, []string{sip.HdrVia, sip.HdrCallID}) {
			t.Errorf("%s: other headers moved: %v", tc.what, names)
		}
	}
	// The route set keeps its place among the other headers.
	m := &sip.Message{Method: sip.MethodInfo, RequestURI: "sip:probe@192.0.2.1"}
	m.Add(sip.HdrVia, "SIP/2.0/UDP 192.0.2.2;branch=z9hG4bKx")
	m.Add(sip.HdrRoute, ", "+a)
	m.Add(sip.HdrCallID, "c1")
	m.Add(sip.HdrRoute, b)
	normaliseRoutes(m)
	var order []string
	for _, h := range m.Headers {
		order = append(order, h.Name+": "+h.Value)
	}
	if want := []string{sip.HdrVia + ": SIP/2.0/UDP 192.0.2.2;branch=z9hG4bKx", sip.HdrRoute + ": " + a, sip.HdrRoute + ": " + b,
		sip.HdrCallID + ": c1"}; !slices.Equal(order, want) {
		t.Errorf("headers %q, want %q", order, want)
	}
	// Route sets without empty elements are left as they are, commas in
	// a name-addr's brackets included.
	for _, fields := range [][]string{nil, {a}, {a + ", " + b, c}, {"<sip:a.example;lr;x=1,2>", b}, {a + ",", b}} {
		m := &sip.Message{Method: sip.MethodInfo, RequestURI: "sip:probe@192.0.2.1"}
		for _, f := range fields {
			m.Add(sip.HdrRoute, f)
		}
		if normaliseRoutes(m) || !slices.Equal(m.GetAll(sip.HdrRoute), fields) {
			t.Errorf("%q: rewritten as %q", fields, m.GetAll(sip.HdrRoute))
		}
	}
}

// A relay that pops its own entry goes by the next value of the route set
// whatever empty elements the request carries, ACKs included, and counts
// each request it normalised.
func TestEmptyRouteElementsRelayed(t *testing.T) {
	tm := transport.NewManager(nil)
	t.Cleanup(tm.Close)
	udp := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	written, next, caller := udp(), udp(), udp()
	eng := NewEngine(txn.NewLayer(tm, nil), tm, NewResolver(), nil)
	var normalised atomic.Int32
	eng.RoutesNormalised = func(*Node) { normalised.Add(1) }
	n := eng.NewNode(forwardAs{}, NodeConfig{NoResponse: 2 * time.Second})
	sock, err := tm.Listen(transport.ListenerConfig{Addr: netip.MustParseAddrPort("127.0.0.1:0"), Proto: "UDP"}, n.Handler())
	if err != nil {
		t.Fatal(err)
	}
	n.SetListeners([]*transport.Listener{sock})
	self := "<sip:" + sock.LocalAddr().String() + ";lr>"
	onward := "<sip:" + next.LocalAddr().String() + ";lr>"
	for i, routes := range [][]string{
		{self + ", , " + onward},
		{self, "", onward},
		{self, ", " + onward},
	} {
		for _, method := range []string{sip.MethodInfo, sip.MethodAck} {
			m := &sip.Message{Method: method, RequestURI: "sip:probe@" + written.LocalAddr().String()}
			m.Set(sip.HdrVia, "SIP/2.0/UDP "+caller.LocalAddr().String()+";branch="+sip.NewBranch()+";rport")
			m.Set(sip.HdrMaxForwards, "70")
			for _, r := range routes {
				m.Add(sip.HdrRoute, r)
			}
			m.Set(sip.HdrFrom, "<sip:caller@example.invalid>;tag=from")
			m.Set(sip.HdrTo, "<sip:peer@example.invalid>;tag=to")
			m.Set(sip.HdrCallID, sip.NewCallID("test"))
			m.Set(sip.HdrCSeq, "2 "+method)
			if _, err := caller.WriteToUDPAddrPort(m.Bytes(), sock.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			got := expect(t, next, method, 0)
			if got.RequestURI != m.RequestURI {
				t.Errorf("%d %s: Request-URI %q", i, method, got.RequestURI)
			}
			if method == sip.MethodInfo {
				if _, err := next.WriteToUDPAddrPort(sip.NewResponse(got, 200, "OK", "").Bytes(), sock.LocalAddr()); err != nil {
					t.Fatal(err)
				}
				expect(t, caller, method, 200)
			}
			nothingReaches(t, written, method+" with route set "+routes[0])
		}
	}
	if got := normalised.Load(); got != 6 {
		t.Errorf("%d requests counted as normalised, want 6", got)
	}
}

// forwardAs forwards every request, and every ACK, as its target says.
type forwardAs struct{ t Target }

func (forwardAs) Name() string           { return "test" }
func (f forwardAs) OnAck(a *Ack)         { _ = a.Forward(f.t) }
func (f forwardAs) OnRequest(r *Request) { r.ForwardOrFail(f.t) }

// nothingReaches fails the test if a datagram reaches c within a short
// while.
func nothingReaches(t *testing.T, c *net.UDPConn, what string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	var b [8192]byte
	if n, _, err := c.ReadFromUDP(b[:]); err == nil {
		m, _ := sip.Parse(b[:n])
		if m != nil {
			t.Errorf("%s: %s %s was sent where it must not go", what, m.Method, m.RequestURI)
		} else {
			t.Errorf("%s: a datagram was sent where it must not go", what)
		}
	}
}
