package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// accountsByeRequest is a carrier's request in the dialog its call (in)
// set up, along the route set its answer gave.
func accountsByeRequest(method string, in, answer *sip.Message, cseq int) *sip.Message {
	m := &sip.Message{Method: method}
	if c, err := sip.ParseAddr(answer.Get(sip.HdrContact)); err == nil {
		m.RequestURI = c.URI.String()
	}
	rr := answer.Values(sip.HdrRecordRoute)
	for i := len(rr) - 1; i >= 0; i-- {
		m.Add(sip.HdrRoute, rr[i])
	}
	m.Set(sip.HdrMaxForwards, "70")
	m.Set(sip.HdrFrom, in.Get(sip.HdrFrom))
	m.Set(sip.HdrTo, answer.Get(sip.HdrTo))
	m.Set(sip.HdrCallID, in.CallID())
	m.Set(sip.HdrCSeq, fmt.Sprintf("%d %s", cseq, method))
	return m
}

// accountsByeRecord waits for the record of an ended call leg.
func accountsByeRecord(t *testing.T, a *App, key string) calls.Call {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, live := a.Calls.Get(key); !live {
			for _, c := range a.Calls.Recent(100, "") {
				if c.Key == key {
					return c
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the leg %s did not end", key)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestAccountsRefusedByeEndsCall (R9-ACC-BYE-END): a party's BYE that the
// accounts function cannot relay, because the dialog's next hop (here a
// trusted carrier's Contact) is refused, no longer resolves, or is over a
// transport this node cannot send on, gets that refusal and still ends
// the call: its leg goes from the call table, recorded as ended by the
// party. A BYE from anyone else, or in another dialog of the call, ends
// nothing.
func TestAccountsRefusedByeEndsCall(t *testing.T) {
	rg := startRelayRig(t)
	rg.app.Res.SetPools(func(host string, port int, proto, key string) ([]transport.Target, bool) {
		return nil, host == "gone.example" // a name that no longer resolves
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	phone := rg.phone(ctx, relayB, "127.0.0.97")
	carrier := listenOn(t, "127.0.0.2")
	prober := listenOn(t, "127.0.0.84")
	for _, tc := range []struct {
		name, callID, contact string
		code                  int
		reason                string
	}{
		{"a Contact no SIP server has", "bye-refused@carrier.example", "sip:carrier@240.0.0.1", 403, "BYE (next hop refused)"},
		{"a Contact that no longer resolves", "bye-gone@carrier.example", "sip:carrier@gone.example", 503, "BYE (next hop unreachable)"},
		// The function listens on UDP only here: the BYE cannot be sent.
		{"a Contact over TCP", "bye-tcp@carrier.example", "sip:carrier@192.0.2.10;transport=tcp", 503, "BYE (next hop unreachable)"},
	} {
		in := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:" + relayB + "@" + relayEdge}
		in.Set(sip.HdrMaxForwards, "70")
		in.Set(sip.HdrFrom, "<sip:441632960000@carrier.example>;tag=carrier")
		in.Set(sip.HdrTo, "<sip:"+relayB+"@"+voiceDomain+">")
		in.Set(sip.HdrCallID, tc.callID)
		in.Set(sip.HdrCSeq, "1 INVITE")
		in.Set(sip.HdrContact, "<"+tc.contact+">")
		in.SetBody("application/sdp", pcmaSDP(41500))
		answer, err := carrier.Do(ctx, in, rg.edge, nil)
		if err != nil || answer.StatusCode != 200 {
			t.Fatalf("%s: the carrier's call: %v %s", tc.name, err, statusOf(answer))
		}
		heard(t, phone.T, func() { rg.ack(carrier, accountsByeRequest(sip.MethodAck, in, answer, 1)) }, tc.name+": the carrier's ACK")
		d := phone.Dialog(tc.callID)
		if d == nil {
			t.Fatalf("%s: the phone has no dialog", tc.name)
		}
		key := calls.Key("accounts", tc.callID, "t")
		if resp := rg.ask(prober, accountsByeRequest(sip.MethodBye, in, answer, 2)); resp == nil || resp.StatusCode != 403 {
			t.Errorf("%s: the internet's BYE in the carrier's name: %s, want 403", tc.name, statusOf(resp))
		}
		stray := accountsByeRequest(sip.MethodBye, in, answer, 3)
		stray.Set(sip.HdrTo, "<sip:"+relayB+"@"+voiceDomain+">;tag=elsewhere")
		if resp := rg.ask(carrier, stray); resp == nil || resp.StatusCode != 481 {
			t.Errorf("%s: the carrier's BYE in another dialog: %s, want 481", tc.name, statusOf(resp))
		}
		if _, live := rg.app.Calls.Get(key); !live {
			t.Fatalf("%s: a BYE from no party of the dialog ended the call", tc.name)
		}
		bye, err := phone.Hangup(ctx, d)
		if err != nil || bye.StatusCode != tc.code {
			t.Fatalf("%s: the phone's BYE: %v %s, want %d", tc.name, err, statusOf(bye), tc.code)
		}
		if c := accountsByeRecord(t, rg.app, key); c.State != "ended" || c.EndedBy != "party" || c.Reason != tc.reason {
			t.Errorf("%s: the call's record: %s, ended by %q, %q", tc.name, c.State, c.EndedBy, c.Reason)
		}
	}
	// The BYE over TCP passed the dialog's checks: only sending it failed.
	rg.refused(map[string]int{`kind="request",reason="sender"`: 3, `kind="request",reason="no_dialog"`: 3, `kind="request",reason="next_hop"`: 2})
}

// TestAccountsRefusedByeFlowGone (R9-ACC-BYE-END): a call a trusted
// carrier delivered to a phone registered over TLS, whose connection then
// closed (its binding going with it): the carrier's BYE is answered 480,
// as the phone is not reachable, and ends the call.
func TestAccountsRefusedByeFlowGone(t *testing.T) {
	dir := t.TempDir()
	writeCert(t, dir, 1)
	const tlsAddr = "127.0.0.98:5061"
	udpAddr := netip.MustParseAddrPort("127.0.0.98:5060")
	carrier := listenOn(t, "127.0.0.2")
	a, _ := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners,
			config.Listener{Name: "bye-tls", Proto: "tls", Address: tlsAddr, TLSCert: filepath.Join(dir, "cert.pem"), TLSKey: filepath.Join(dir, "key.pem")},
			config.Listener{Name: "bye-udp", Proto: "udp", Address: udpAddr.String()})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"bye-udp", "bye-tls"}, Domain: voiceDomain, Realm: "lodestar", Trusted: []string{"127.0.0.2"}}
	})
	if err := a.A.Users.Put(accounts.User{Username: deskNumber, Number: deskNumber, Enabled: true, HA1: accounts.HA1(deskNumber, "lodestar", deskPass)}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	phone, err := tls.Dial("tcp", tlsAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer phone.Close()
	registerFlow(t, phone, deskNumber)
	reader := bufio.NewReader(phone)
	read := func(want string) *sip.Message {
		t.Helper()
		if err := phone.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var frame bytes.Buffer
		length := 0
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("waiting for %s on the phone's TLS flow: %v", want, err)
			}
			frame.WriteString(line)
			if line == "\r\n" {
				break
			}
			if name, value, _ := strings.Cut(line, ":"); strings.EqualFold(name, "Content-Length") {
				if length, err = strconv.Atoi(strings.TrimSpace(value)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if _, err := io.CopyN(&frame, reader, int64(length)); err != nil {
			t.Fatal(err)
		}
		m, err := sip.Parse(frame.Bytes())
		if err != nil || m.Method != want {
			t.Fatalf("the phone took %v, %v; want %s", m, err, want)
		}
		return m
	}
	in := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:" + deskNumber + "@" + udpAddr.String()}
	in.Set(sip.HdrMaxForwards, "70")
	in.Set(sip.HdrFrom, "<sip:441632960000@carrier.example>;tag=carrier")
	in.Set(sip.HdrTo, "<sip:"+deskNumber+"@"+voiceDomain+">")
	in.Set(sip.HdrCallID, "bye-flow@carrier.example")
	in.Set(sip.HdrCSeq, "1 INVITE")
	in.Set(sip.HdrContact, "<sip:carrier@"+carrier.Local().String()+">")
	in.SetBody("application/sdp", pcmaSDP(41500))
	type final struct {
		m   *sip.Message
		err error
	}
	done := make(chan final, 1)
	go func() {
		m, err := carrier.Do(ctx, in, udpAddr, nil)
		done <- final{m, err}
	}()
	invite := read(sip.MethodInvite)
	ok := sip.NewResponse(invite, 200, "OK", "desk")
	for _, r := range invite.Values(sip.HdrRecordRoute) {
		ok.Add(sip.HdrRecordRoute, r)
	}
	ok.Set(sip.HdrContact, "<sip:"+deskNumber+"@192.0.2.5:5061;transport=tls>")
	ok.SetBody("application/sdp", pcmaSDP(41111))
	if _, err := phone.Write(ok.Bytes()); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if got.err != nil || got.m.StatusCode != 200 {
		t.Fatalf("the carrier's call: %v %s", got.err, statusOf(got.m))
	}
	ack := accountsByeRequest(sip.MethodAck, in, got.m, 1)
	local := carrier.Local()
	ack.Prepend(sip.HdrVia, sip.FormatVia("UDP", local.Addr().String(), int(local.Port()), sip.NewBranch(), true))
	if err := carrier.Send(ack, udpAddr); err != nil {
		t.Fatal(err)
	}
	read(sip.MethodAck)
	// The phone's connection drops, and its binding goes with it.
	phone.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if bs, _ := a.A.CallTargets(deskNumber); len(bs) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the binding of the closed flow was kept")
		}
		time.Sleep(20 * time.Millisecond)
	}
	key := calls.Key("accounts", in.CallID(), "t")
	if _, live := a.Calls.Get(key); !live {
		t.Fatal("the call ended with the phone's connection")
	}
	bye, err := carrier.Do(ctx, accountsByeRequest(sip.MethodBye, in, got.m, 2), udpAddr, nil)
	if err != nil || bye.StatusCode != 480 {
		t.Fatalf("the carrier's BYE to the phone whose flow is gone: %v %s, want 480", err, statusOf(bye))
	}
	if c := accountsByeRecord(t, a, key); c.State != "ended" || c.EndedBy != "party" || c.Reason != "BYE (next hop unreachable)" {
		t.Errorf("the call's record: %s, ended by %q, %q", c.State, c.EndedBy, c.Reason)
	}
}
