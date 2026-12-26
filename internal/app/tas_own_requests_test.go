package app

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/trace"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// tasOwnOutside is where a carrier's rewritten Record-Route sends the
// TAS's own requests towards it in the tests below: a documentation
// address, outside the IMS core.
const tasOwnOutside = "192.0.2.10:5060"

// tasOwnCarrier is a carrier trunk peer on 127.0.0.2. It answers every
// INVITE, a re-INVITE too, 200 with SDP and every other request 200, and
// keeps each request it gets. With rewrite set, its 2xx to a new call has
// the first Record-Route entry, the S-CSCF's, replaced by one for
// tasOwnOutside, as a carrier that rewrites it sends it back: no node
// checks that entry in a response.
type tasOwnCarrier struct {
	tr      *ua.Transport
	got     *tasHVBox
	rewrite atomic.Bool
}

func newTASOwnCarrier(t *testing.T) *tasOwnCarrier {
	t.Helper()
	tr, err := ua.Listen("127.0.0.2:0")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2: %v", err)
	}
	t.Cleanup(tr.Close)
	c := &tasOwnCarrier{tr: tr, got: newTASHVBox()}
	tr.SetHandler(func(m *sip.Message) {
		if m.StatusCode != 0 {
			return
		}
		c.got.put(m)
		switch m.Method {
		case sip.MethodAck:
		case sip.MethodInvite:
			resp := sip.NewResponse(m, 200, "OK", "carrier")
			for i, v := range m.Values(sip.HdrRecordRoute) {
				if i == 0 && m.ToTag() == "" && c.rewrite.Load() {
					v = "<sip:" + tasOwnOutside + ";lr>"
				}
				resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrRecordRoute, Value: v})
			}
			resp.Headers = append(resp.Headers, sip.Header{Name: sip.HdrContact, Value: "<sip:carrier@" + tr.Local().String() + ">"})
			resp.SetBody("application/sdp", pcmaSDP(41500))
			_ = tr.Send(resp, m.Recv.Src)
		default:
			tr.Respond(m, 200, "OK", "")
		}
	})
	return c
}

// tasOwnRig starts the TAS with the SIP trace on and a carrier trunk that
// takes every number off the network.
func tasOwnRig(t *testing.T, tweak func(cfg *config.Config)) (*App, func(imsi string) (*ua.UA, *net.UDPConn), *tasOwnCarrier) {
	t.Helper()
	carrier := newTASOwnCarrier(t)
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.Trace.Enabled = true
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp",
			DialFormat: "e164", CLIFormat: "e164", InboundIPs: []string{"127.0.0.2/32"}}}
		cfg.Routing.Rules = []config.Rule{{ID: "pstn", Name: "PSTN", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"},
			Action: "route", Trunks: []string{"carrier"}}}
		if tweak != nil {
			tweak(cfg)
		}
	})
	return a, newUE, carrier
}

// tasOwnSentOutside lists what the node sent to tasOwnOutside, as its SIP
// trace has it (a datagram is traced before it is written).
func tasOwnSentOutside(a *App) []string {
	var out []string
	for _, e := range a.Trace.Recent(trace.Filter{Limit: 4000}) {
		if e.Out && e.Remote == tasOwnOutside {
			out = append(out, e.Summary)
		}
	}
	return out
}

func tasOwnRefused(a *App) float64 {
	return promCounter(a, "ims_sessions_total", `function="tas"`, `leg="dialog"`, `result="own_route_not_core"`)
}

// tasOwnKill asks the event socket to end a rated call by its rating id,
// as the rating helper's reconciliation does, and returns the answer.
func tasOwnKill(t *testing.T, addr, password, id string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	stream := bufio.NewReader(conn)
	rd := textproto.NewReader(stream)
	if h, err := rd.ReadMIMEHeader(); err != nil || h.Get("Content-Type") != "auth/request" {
		t.Fatalf("event socket greeting %v %v", h, err)
	}
	fmt.Fprintf(conn, "auth %s\n\n", password)
	if h, err := rd.ReadMIMEHeader(); err != nil || !strings.HasPrefix(h.Get("Reply-Text"), "+OK") {
		t.Fatalf("event socket auth %v %v", h, err)
	}
	fmt.Fprintf(conn, "api uuid_kill %s NORMAL_CLEARING\n\n", id)
	h, err := rd.ReadMIMEHeader()
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(h.Get("Content-Length"))
	if err != nil || n < 0 || n > 1024 {
		t.Fatalf("event socket answer %v", h)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(stream, b); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// TestTASOwnRequestsRatedCallee (R9-TAS-OWN-REQUESTS): a rated call's end
// is the TAS's own BYE to each party, the callee's along the route set the
// callee's 2xx gave. With an honest carrier that BYE reaches it through
// the S-CSCF. A carrier that rewrites the S-CSCF's Record-Route entry in
// its 2xx gets nothing sent where it pointed, when the allowance runs out
// or the rating helper revokes the call: the caller's side still ends, the
// call is settled when its time is up, and each refusal is counted.
func TestTASOwnRequestsRatedCallee(t *testing.T) {
	dir := t.TempDir()
	ratingLog, script, password := filepath.Join(dir, "rating.log"), filepath.Join(dir, "rating"), filepath.Join(dir, "esl")
	// One second for numbers ending in 1, no limit for the others.
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"$@\" >> "+ratingLog+"\ncase \"$1\" in\n"+
		"  authorize) case \"$3\" in *1) printf 'ALLOW\\tcut\\t1\\n' ;; *) printf 'ALLOW\\topen\\t0\\n' ;; esac ;;\n"+
		"  complete) echo OK ;;\nesac\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(password, []byte("testing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	esl := l.Addr().String()
	l.Close()
	a, newUE, carrier := tasOwnRig(t, func(cfg *config.Config) {
		cfg.TAS.Rating = config.Rating{Command: []string{script}, For: "all"}
		cfg.TAS.Scripts.EventSocket = config.EventSocket{Listen: esl, PasswordFile: password, Command: []string{"/bin/false"}}
	})
	alice, _ := newUE("001010000000001")
	fromNetwork := tasHVWatch(alice)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ratingID := func(t *testing.T, number string) string {
		t.Helper()
		var id string
		eventuallyApp(t, "the rating program asked about "+number, func() bool {
			b, _ := os.ReadFile(ratingLog)
			for _, line := range strings.Split(string(b), "\n") {
				if f := strings.Fields(line); len(f) == 4 && f[0] == "authorize" && f[2] == number {
					id = f[3]
				}
			}
			return id != ""
		})
		return id
	}
	settled := func(id string) bool {
		b, _ := os.ReadFile(ratingLog)
		return strings.Contains(string(b), "complete "+id+" ")
	}
	call := func(t *testing.T, number string) *ua.Dialog {
		t.Helper()
		d, res, err := alice.Call(ctx, "tel:+"+number)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("call to %s: %v %+v", number, err, res)
		}
		carrier.got.takeMethod(t, d.CallID, sip.MethodInvite, "the carrier's INVITE")
		return d
	}

	t.Run("honest carrier", func(t *testing.T) {
		d := call(t, "442079460001")
		fromNetwork.byes.take(t, d.CallID, "the caller's BYE when the allowance ran out")
		carrier.got.takeMethod(t, d.CallID, sip.MethodBye, "the carrier's BYE when the allowance ran out")
		id := ratingID(t, "442079460001")
		eventuallyApp(t, "the call settled", func() bool { return settled(id) })
	})

	carrier.rewrite.Store(true)
	var rewritten []string
	t.Run("allowance runs out", func(t *testing.T) {
		d := call(t, "442079460011")
		rewritten = append(rewritten, d.CallID)
		fromNetwork.byes.take(t, d.CallID, "the caller's BYE when the allowance ran out")
		id := ratingID(t, "442079460011")
		eventuallyApp(t, "the call settled", func() bool { return settled(id) })
		if n := tasOwnRefused(a); n != 1 {
			t.Errorf("own requests refused: %v, want 1", n)
		}
	})

	t.Run("revoked", func(t *testing.T) {
		d := call(t, "442079460012")
		rewritten = append(rewritten, d.CallID)
		id := ratingID(t, "442079460012")
		if got := tasOwnKill(t, esl, "testing", id); got != "+OK" {
			t.Fatalf("uuid_kill: %q", got)
		}
		fromNetwork.byes.take(t, d.CallID, "the caller's BYE when the call was revoked")
		eventuallyApp(t, "the refusal counted", func() bool { return tasOwnRefused(a) == 2 })
	})

	time.Sleep(500 * time.Millisecond)
	if sent := tasOwnSentOutside(a); len(sent) > 0 {
		t.Fatalf("sent to the address a callee's Record-Route gave: %q", sent)
	}
	for _, callID := range rewritten {
		if carrier.got.has(callID, sip.MethodBye) {
			t.Fatalf("a BYE reached the carrier of a call whose route it rewrote (%s)", callID)
		}
	}
}

// TestTASOwnRequestsTransferCallee (R9-TAS-OWN-REQUESTS): in a network
// transfer the TAS moves the transferee with a re-INVITE of its own; when
// the transferee is the callee, that goes along the route set its 2xx
// gave. A handset transfers a carrier's call as before when the carrier
// left the route alone. When the carrier rewrote the S-CSCF's entry, the
// TAS refuses the REFER before it calls the target: nothing is sent where
// the entry pointed, and the refusal is counted.
func TestTASOwnRequestsTransferCallee(t *testing.T) {
	a, newUE, carrier := tasOwnRig(t, nil)
	alice, _ := newUE("001010000000001")
	carol, _ := newUE("001010000000003")
	atCarol := tasHVAnswer(carol)
	fromNetwork := tasHVWatch(alice)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	transfer := func(t *testing.T, number string) (*ua.Dialog, *sip.Message) {
		t.Helper()
		d, res, err := alice.Call(ctx, "tel:+"+number)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("call to %s: %v %+v", number, err, res)
		}
		carrier.got.takeMethod(t, d.CallID, sip.MethodInvite, "the carrier's INVITE")
		res, err = alice.Send(ctx, d, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<tel:+" + carolPhone + ">"})
		if err != nil {
			t.Fatalf("REFER: %v", err)
		}
		return d, res
	}

	t.Run("honest carrier", func(t *testing.T) {
		d, res := transfer(t, "442079460000")
		if res.StatusCode != 202 {
			t.Fatalf("REFER answered %d %s", res.StatusCode, res.Reason)
		}
		if got := tasHVResult(t, fromNetwork.notes, d.CallID); got != "SIP/2.0 200 OK" {
			t.Fatalf("transfer outcome: %q", got)
		}
		atCarol.take(t, "", "the target's INVITE")
		if re := carrier.got.takeMethod(t, d.CallID, sip.MethodInvite, "the re-INVITE moving the carrier's call"); re.ToTag() == "" {
			t.Fatal("the carrier got a new INVITE, want the re-INVITE")
		}
		fromNetwork.byes.take(t, d.CallID, "BYE releasing the transferor")
	})

	carrier.rewrite.Store(true)
	t.Run("route rewritten", func(t *testing.T) {
		_, res := transfer(t, "442079460010")
		if res.StatusCode != 403 {
			t.Fatalf("REFER answered %d %s, want 403", res.StatusCode, res.Reason)
		}
		atCarol.none(t, 1500*time.Millisecond, "the target was called for a transfer the TAS could not carry out")
		if n := tasOwnRefused(a); n != 1 {
			t.Errorf("own requests refused: %v, want 1", n)
		}
		if sent := tasOwnSentOutside(a); len(sent) > 0 {
			t.Fatalf("sent to the address the callee's Record-Route gave: %q", sent)
		}
	})
}
