package app

import (
	"bytes"
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sms"
	"lodestarnetworks.co.uk/hyperion-ims/internal/smsc"
)

// The S-CSCF reaches the SMS server over TCP through a firewall. The SMS
// server takes Alice's text and answers 202; the firewall loses the
// connection with that answer on it, once. Bob must get the text once.
func TestOneTextOnce(t *testing.T) {
	mid, err := net.Listen("tcp", "127.0.0.1:28071")
	if err != nil {
		t.Skip(err)
	}
	defer mid.Close()
	var message, dropped atomic.Bool
	go func() {
		for {
			c, err := mid.Accept()
			if err != nil {
				return
			}
			s, err := net.Dial("tcp", "127.0.0.1:28070")
			if err != nil {
				c.Close()
				continue
			}
			go func() {
				b := make([]byte, 65536)
				for {
					n, err := c.Read(b)
					if err != nil {
						s.Close()
						return
					}
					if bytes.Contains(b[:n], []byte("MESSAGE tel:")) { // it may come behind something else
						message.Store(true)
					}
					_, _ = s.Write(b[:n])
				}
			}()
			go func() {
				b := make([]byte, 65536)
				for {
					n, err := s.Read(b)
					if err != nil {
						c.Close()
						return
					}
					if message.Load() && dropped.CompareAndSwap(false, true) {
						time.Sleep(40 * time.Millisecond)
						c.Close()
						s.Close()
						return
					}
					_, _ = c.Write(b[:n])
				}
			}()
		}
	}()
	_, phone := startSMS(t, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "m-tcp", Proto: "tcp", Address: "127.0.0.1:28070"},
			config.Listener{Name: "s-tcp", Proto: "tcp", Address: "127.0.0.1:26060"})
		cfg.SMS.Listeners = []string{"m", "m-tcp"}
		cfg.SCSCF.Listeners = []string{"s", "s-tcp"}
		cfg.Hosts = append(cfg.Hosts, config.HostEntry{Host: "smsc." + testDomain, Addresses: []string{"127.0.0.1"}})
		cfg.SMS.Name = "sip:smsc." + testDomain + ":28071;transport=tcp"
	})
	alice := phone("001010000000001", true, true)
	bob := phone("001010000000002", true, true)
	parts, err := sms.Split("Pay the plumber 200", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	sub := &sms.Submit{MR: 42, DA: sms.Number("+" + bobPhone), DCS: parts[0].DCS, UDL: parts[0].UDL, UD: parts[0].UD, VPF: sms.VPFRelative, VP: []byte{167}}
	sc := sms.Number(scNumber)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := alice.u.SendBody(ctx, sip.MethodMessage, "tel:"+scNumber, smsc.Type, (&sms.RP{Type: sms.RPDataMS, Ref: 7, DA: &sc, UserData: sub.Bytes()}).Bytes())
	code := 0
	if res != nil {
		code = res.StatusCode
	}
	texts, acks := 0, 0
	quiet := time.After(4 * time.Second)
wait:
	for {
		select {
		case in := <-bob.got:
			if in.rp.Type == sms.RPDataNet {
				texts++
				// Not in the moment in which the connection is lost: his
				// phone's report would go with it, and that is another case.
				time.Sleep(200 * time.Millisecond)
				bob.ack(in.rp.Ref)
			}
		case in := <-alice.got:
			if in.rp.Type == sms.RPAckNet {
				acks++
			}
		case <-quiet:
			break wait
		}
	}
	t.Logf("the firewall lost the answer: %v; Alice's one MESSAGE was answered %d (%v); she got %d RP-ACKs, and Bob got the text %d times", dropped.Load(), code, err, acks, texts)
	if texts != 1 {
		t.Fatalf("Bob got one text %d times", texts)
	}
}
