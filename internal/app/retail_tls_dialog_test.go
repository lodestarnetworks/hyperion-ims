package app

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// A NATed phone registers a Contact with a username but may supply a
// userless private Contact in its 200. The carrier deliberately delays ACK
// until it receives a retransmitted final answer on its separate UDP hop.
func TestRetailTLSDialogUserlessContact(t *testing.T) {
	carrier, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.2")})
	if err != nil {
		t.Fatal(err)
	}
	defer carrier.Close()
	dir := t.TempDir()
	writeCert(t, dir, 1)
	const tlsAddr = "127.0.0.1:28071"
	udpAddr := netip.MustParseAddrPort("127.0.0.1:28070")
	a, _ := startTAS(t, func(c *config.Config) {
		c.Listeners = append(c.Listeners,
			config.Listener{Name: "retail-tls", Proto: "tls", Address: tlsAddr, TLSCert: filepath.Join(dir, "cert.pem"), TLSKey: filepath.Join(dir, "key.pem")},
			config.Listener{Name: "retail-udp", Proto: "udp", Address: udpAddr.String()})
		c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"retail-udp", "retail-tls"}, Domain: voiceDomain, Realm: "lodestar",
			Media: "builtin", SRTP: "off", Trusted: []string{carrier.LocalAddr().String()}}
		c.Media.Builtin.Address = "127.0.0.1"
		c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 45600, 45699
	})
	if err := a.A.Users.Put(accounts.User{Username: deskNumber, Number: deskNumber, Enabled: true, HA1: accounts.HA1(deskNumber, "lodestar", deskPass)}); err != nil {
		t.Fatal(err)
	}
	phone, err := tls.Dial("tcp", tlsAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer phone.Close()
	registerFlow(t, phone, deskNumber)
	reader := bufio.NewReader(phone)
	phoneRead := func(want string) *sip.Message {
		t.Helper()
		if err := phone.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var frame bytes.Buffer
		length := 0
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("waiting for %s on registered TLS flow: %v", want, err)
			}
			frame.WriteString(line)
			if line == "\r\n" {
				break
			}
			name, value, _ := strings.Cut(line, ":")
			if strings.EqualFold(name, "Content-Length") {
				length, err = strconv.Atoi(strings.TrimSpace(value))
				if err != nil {
					t.Fatal(err)
				}
			}
		}
		if _, err := io.CopyN(&frame, reader, int64(length)); err != nil {
			t.Fatal(err)
		}
		m, err := sip.Parse(frame.Bytes())
		if err != nil || m.Method != want {
			t.Fatalf("received %v, %v; want %s", m, err, want)
		}
		return m
	}
	sendPhone := func(m *sip.Message) {
		t.Helper()
		if _, err := phone.Write(m.Bytes()); err != nil {
			t.Fatal(err)
		}
	}
	sendCarrier := func(m *sip.Message) {
		t.Helper()
		m.Set(sip.HdrVia, "SIP/2.0/UDP "+carrier.LocalAddr().String()+";branch="+sip.NewBranch()+";rport")
		if _, err := carrier.WriteToUDPAddrPort(m.Bytes(), udpAddr); err != nil {
			t.Fatal(err)
		}
	}
	carrierFinal := func(method string) *sip.Message {
		t.Helper()
		if err := carrier.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 65535)
		for {
			n, _, err := carrier.ReadFromUDPAddrPort(buf)
			if err != nil {
				t.Fatalf("carrier waiting for %s final: %v", method, err)
			}
			m, err := sip.Parse(buf[:n])
			if err != nil {
				t.Fatal(err)
			}
			if m.CSeqMethod() != method || m.StatusCode < 200 {
				continue
			}
			if m.StatusCode != 200 {
				t.Fatalf("carrier received %s %d", method, m.StatusCode)
			}
			return m
		}
	}
	in := &sip.Message{Method: sip.MethodInvite, RequestURI: "sip:" + deskNumber + "@" + udpAddr.String()}
	in.Set(sip.HdrFrom, "<sip:441632960000@carrier.example>;tag=carrier")
	in.Set(sip.HdrTo, "<sip:"+deskNumber+"@"+voiceDomain+">")
	in.Set(sip.HdrContact, "<sip:carrier@"+carrier.LocalAddr().String()+">")
	in.Set(sip.HdrCallID, "inbound-tls-flow@carrier.example")
	in.Set(sip.HdrCSeq, "1 INVITE")
	in.Set(sip.HdrMaxForwards, "70")
	in.SetBody("application/sdp", pcmaSDP(41500))
	sendCarrier(in)
	invite := phoneRead(sip.MethodInvite)
	answer := sip.NewResponse(invite, 200, "OK", "retail")
	for _, r := range invite.Values(sip.HdrRecordRoute) {
		answer.Add(sip.HdrRecordRoute, r)
	}
	answer.Set(sip.HdrContact, "<sip:192.0.2.5:5061;transport=tls>")
	answer.SetBody("application/sdp", bytes.ReplaceAll(pcmaSDP(41111), []byte("127.0.0.1"), []byte("192.0.2.5")))
	sendPhone(answer)
	first := carrierFinal(sip.MethodInvite)
	if bytes.Contains(first.Body, []byte("192.0.2.5")) || !bytes.Contains(first.Body, []byte("127.0.0.1")) || first.Get(sip.HdrFrom) != in.Get(sip.HdrFrom) {
		t.Fatalf("first final did not restore carrier identity and anchored SDP: %q %q", first.Get(sip.HdrFrom), first.Body)
	}
	// Repeat the answer after the initial TLS response has been delivered.
	time.Sleep(150 * time.Millisecond)
	sendPhone(answer)
	second := carrierFinal(sip.MethodInvite)
	if !bytes.Equal(first.Body, second.Body) || second.Get(sip.HdrFrom) != first.Get(sip.HdrFrom) {
		t.Errorf("retransmitted final differs from first: From %q, media %q", second.Get(sip.HdrFrom), second.Body)
	}
	contact, err := sip.ParseAddr(first.Get(sip.HdrContact))
	if err != nil {
		t.Fatal(err)
	}
	rr := first.Values(sip.HdrRecordRoute)
	if len(rr) == 0 {
		t.Fatal("response has no dialog route")
	}
	for _, step := range []struct {
		method string
		seq    int
	}{{sip.MethodAck, 1}, {sip.MethodBye, 2}} {
		m := &sip.Message{Method: step.method, RequestURI: contact.URI.String()}
		m.Set(sip.HdrFrom, in.Get(sip.HdrFrom))
		m.Set(sip.HdrTo, first.Get(sip.HdrTo))
		m.Set(sip.HdrCallID, in.CallID())
		m.Set(sip.HdrCSeq, fmt.Sprintf("%d %s", step.seq, step.method))
		m.Set(sip.HdrMaxForwards, "70")
		for i := len(rr) - 1; i >= 0; i-- {
			m.Add(sip.HdrRoute, rr[i])
		}
		sendCarrier(m)
		got := phoneRead(step.method)
		if got.CallID() != in.CallID() || got.FromTag() != "carrier" || got.ToTag() != "retail" {
			t.Fatalf("%s arrived on wrong dialog", got.Method)
		}
		if step.method == sip.MethodBye {
			sendPhone(sip.NewResponse(got, 200, "OK", ""))
			carrierFinal(sip.MethodBye)
		}
	}
}
