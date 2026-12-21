package app

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

func TestRatedReservationEventSocket(t *testing.T) {
	carrier := newCarrier(t)
	dir := t.TempDir()
	helper, password := filepath.Join(dir, "rating"), filepath.Join(dir, "esl")
	if err := os.WriteFile(password, []byte("testing\n"), 0600); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf("#!/bin/sh\ncase \"$1\" in\n authorize) echo \"$4\" >> '%s/grants'; printf 'ALLOW\\tfixture\\t0\\n';;\n complete) echo \"$2 $3\" >> '%s/settled'; echo OK;;\nesac\n", dir, dir)
	if err := os.WriteFile(helper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	esl := l.Addr().String()
	l.Close()
	a, _ := startTAS(t, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "accounts-reconciliation", Proto: "udp", Address: "127.0.0.1:28060"})
		cfg.Accounts = config.Accounts{Enabled: true, Listeners: []string{"accounts-reconciliation"}, Domain: voiceDomain, Realm: "lodestar"}
		cfg.Routing.Trunks = []config.Trunk{{ID: "carrier", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp", DialFormat: "e164"}}
		cfg.Routing.Rules = []config.Rule{{ID: "offnet", Enabled: true, Priority: 100, Match: config.Match{Direction: "originating"}, Action: "route", Trunks: []string{"carrier"}}}
		cfg.TAS.Scripts.EventSocket = config.EventSocket{Listen: esl, PasswordFile: password, Command: []string{"/bin/false"}}
		cfg.TAS.Rating = config.Rating{Command: []string{helper}, For: "all"}
	})
	if err := a.A.Users.Put(accounts.User{Username: deskNumber, HA1: accounts.HA1(deskNumber, "lodestar", deskPass), Enabled: true, PSTN: true}); err != nil {
		t.Fatal(err)
	}
	tr, err := ua.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	phone, err := ua.New(tr, ua.Config{IMSI: deskNumber, Username: deskNumber, Domain: voiceDomain, Password: deskPass, PCSCF: netip.MustParseAddrPort("127.0.0.1:28060")})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if err := phone.Register(ctx, 120); err != nil {
		t.Fatal(err)
	}
	phone.MediaSDP, phone.MediaPort = pcmaSDP, 41200
	dialog, resp, err := phone.Call(ctx, "sip:02079460000@"+voiceDomain)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("call: %v %v", resp, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "grants"))
	if err != nil {
		t.Fatal(err)
	}
	id := strings.TrimSpace(string(data))
	conn, err := net.DialTimeout("tcp4", esl, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	stream := bufio.NewReader(conn)
	rd := textproto.NewReader(stream)
	headers, err := rd.ReadMIMEHeader()
	if err != nil || headers.Get("Content-Type") != "auth/request" {
		t.Fatalf("ESL greeting %v %v", headers, err)
	}
	fmt.Fprint(conn, "auth testing\n\n")
	headers, err = rd.ReadMIMEHeader()
	if err != nil || !strings.HasPrefix(headers.Get("Reply-Text"), "+OK") {
		t.Fatalf("ESL auth %v", err)
	}
	cmd := func(command string) string {
		t.Helper()
		fmt.Fprintf(conn, "api %s\n\n", command)
		h, err := rd.ReadMIMEHeader()
		if err != nil {
			t.Fatal(err)
		}
		n, err := strconv.Atoi(h.Get("Content-Length"))
		if err != nil || n < 0 || n > 1024 {
			t.Fatalf("unexpected event-socket frame: %v", h)
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(stream, b); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	if id == "" || cmd("uuid_exists "+id) != "true" || cmd("uuid_exists "+dialog.CallID) != "false" {
		t.Fatal("grant was not indexed by the helper UUID alone")
	}
	if !strings.HasPrefix(cmd("uuid_kill "+dialog.CallID+" NORMAL_CLEARING"), "-ERR No such channel") {
		t.Fatal("selected a channel by SIP Call-ID")
	}
	if !strings.HasPrefix(cmd("uuid_kill "+id+" INVALID"), "-ERR") {
		t.Fatal("accepted invalid cause")
	}
	if cmd("uuid_kill "+id+" NORMAL_CLEARING") != "+OK" {
		t.Fatal("could not revoke the grant")
	}
	select {
	case <-carrier.byes:
	case <-ctx.Done():
		t.Fatal("carrier did not receive the revoke BYE")
	}
	waitEnded(t, "rated desk phone", dialog.Ended, 4*time.Second)
	until := time.Now().Add(3 * time.Second)
	for {
		data, _ = os.ReadFile(filepath.Join(dir, "settled"))
		if cmd("uuid_exists "+id) == "false" && len(data) > 0 {
			break
		}
		if time.Now().After(until) {
			t.Fatal("revoked grant did not settle")
		}
		time.Sleep(10 * time.Millisecond)
	}
	fields := strings.Fields(string(data))
	if len(fields) != 2 || fields[0] != id {
		t.Fatalf("wrong settlement record %q", data)
	}
	if !strings.HasPrefix(cmd("uuid_kill "+id+" NORMAL_CLEARING"), "-ERR No such channel") {
		t.Fatal("completed grant still selectable")
	}
	// A revoked grant can also belong to an unanswered INVITE. The
	// transaction must send CANCEL and complete that particular grant at zero.
	ringing := make(chan *sip.Message, 1)
	cancelled := make(chan bool, 1)
	carrier.tr.SetHandler(func(m *sip.Message) {
		switch m.Method {
		case sip.MethodInvite:
			carrier.tr.Respond(m, 180, "Ringing", "early")
			select {
			case ringing <- m:
			default:
			}
		case sip.MethodCancel:
			carrier.tr.Respond(m, 200, "OK", "")
			inv := <-ringing
			carrier.tr.Respond(inv, 487, "Request Terminated", "early")
			cancelled <- true
		}
	})
	finished := make(chan bool, 1)
	go func() {
		_, res, _ := phone.Call(ctx, "sip:02079460001@"+voiceDomain)
		finished <- res != nil && res.StatusCode == 487
	}()
	var earlyID string
	until = time.Now().Add(3 * time.Second)
	for earlyID == "" {
		g, _ := os.ReadFile(filepath.Join(dir, "grants"))
		all := strings.Fields(string(g))
		if len(all) == 2 && len(ringing) == 1 {
			earlyID = all[1]
			break
		}
		if time.Now().After(until) {
			t.Fatal("second call did not ring")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if cmd("uuid_exists "+earlyID) != "true" || cmd("uuid_kill "+earlyID+" NORMAL_CLEARING") != "+OK" {
		t.Fatal("could not revoke ringing call")
	}
	select {
	case <-cancelled:
	case <-ctx.Done():
		t.Fatal("carrier did not receive CANCEL")
	}
	select {
	case ok := <-finished:
		if !ok {
			t.Fatal("caller did not receive 487")
		}
	case <-ctx.Done():
		t.Fatal("caller did not see cancellation")
	}
	until = time.Now().Add(3 * time.Second)
	for {
		data, _ = os.ReadFile(filepath.Join(dir, "settled"))
		fields = strings.Fields(string(data))
		if len(fields) == 4 && fields[2] == earlyID && fields[3] == "0" && cmd("uuid_exists "+earlyID) == "false" {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("second grant missing zero settlement: %s", data)
		}
		time.Sleep(10 * time.Millisecond)
	}

}
