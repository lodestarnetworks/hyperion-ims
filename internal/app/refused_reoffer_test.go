package app

import (
	"bytes"
	"encoding/binary"
	"net"
	"strconv"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// An established call stays on its previous media agreement if a new
// offer is rejected. Test the far end speaking first, before the caller's
// microphone has sent anything that could re-latch an incorrect RTP port.
func TestRefusedReofferKeepsEstablishedMedia(t *testing.T) {
	for _, method := range []string{sip.MethodInvite, sip.MethodUpdate} {
		t.Run(method, func(t *testing.T) {
			c := startForkCall(t, []string{"1"})
			bob := c.devices[0]
			eventuallyApp(t, "initial INVITE", func() bool { return bob.inv.Load() != nil })
			bob.reply(200)
			call := c.expect(t, 200)
			eventuallyApp(t, "initial ACK", bob.acked.Load)
			toBob := sdpTarget(t, call.res.SDP())
			toAlice := sdpTarget(t, bob.inv.Load().SDP())
			var seq uint16
			rtpBetween(t, c.rtp, bob.rtp, toBob, toAlice, 4, &seq)
			bob.u.T.SetHandler(func(m *sip.Message) {
				if m.Method == method && m.ToTag() == bob.tag {
					bob.u.T.Respond(m, 488, "Not Acceptable Here", bob.tag)
					return
				}
				bob.handle(m)
			})
			proposed := rtpSocket(t)
			body := c.caller.SDP(proposed.LocalAddr().(*net.UDPAddr).Port)
			body = bytes.Replace(body, []byte("o=- 1 1 "), []byte("o=- 1 2 "), 1)
			body = bytes.Replace(body, []byte("a=sendrecv"), []byte("a=sendonly"), 1)
			d := call.dialog
			res, err := c.caller.Send(c.ctx, d, method, "application/sdp", body)
			if err != nil || res.StatusCode != 488 {
				t.Fatalf("refuse %s: %v %+v", method, err, res)
			}
			if method == sip.MethodInvite {
				ack := &sip.Message{Method: sip.MethodAck, RequestURI: d.Target}
				ack.Add(sip.HdrVia, res.First(sip.HdrVia))
				ack.Add(sip.HdrMaxForwards, "70")
				for _, route := range d.RouteSet {
					ack.Add(sip.HdrRoute, route)
				}
				ack.Add(sip.HdrFrom, d.Local)
				ack.Add(sip.HdrTo, d.Remote)
				ack.Add(sip.HdrCallID, d.CallID)
				ack.Add(sip.HdrCSeq, strconv.Itoa(d.CSeq)+" ACK")
				if err := c.caller.T.Send(ack, c.caller.Cfg.PCSCF); err != nil {
					t.Fatal(err)
				}
			}
			sessions := c.a.relay.Load().Sessions()
			if len(sessions) != 2 {
				t.Fatalf("lost existing relay sessions: %d", len(sessions))
			}
			for _, s := range sessions {
				if s.Held {
					t.Errorf("%s is still reported on hold after the peer refused the offer", s.Key)
				}
			}
			seq++
			pkt := bytes.Repeat([]byte{0xd5}, 172)
			pkt[0], pkt[1] = 0x80, 8
			binary.BigEndian.PutUint16(pkt[2:], seq)
			binary.BigEndian.PutUint32(pkt[4:], uint32(seq)*160)
			binary.BigEndian.PutUint32(pkt[8:], 0xb0b)
			if _, err := bob.rtp.WriteToUDPAddrPort(pkt, toAlice); err != nil {
				t.Fatal(err)
			}
			read := func(sock *net.UDPConn, timeout time.Duration) bool {
				_ = sock.SetReadDeadline(time.Now().Add(timeout))
				buf := make([]byte, 2048)
				n, _, err := sock.ReadFromUDP(buf)
				return err == nil && bytes.Equal(pkt, buf[:n])
			}
			if !read(c.rtp, time.Second) {
				t.Errorf("no reverse RTP on original port after 488, exact packet arrived at rejected port: %t", read(proposed, time.Second))
			}
			// The same dialog must still accept a legitimate port change.
			bob.u.T.SetHandler(func(m *sip.Message) {
				if m.Method == sip.MethodUpdate && m.ToTag() == bob.tag {
					r := sip.NewResponse(m, 200, "OK", bob.tag)
					r.SetBody("application/sdp", bob.u.SDP(bob.rtp.LocalAddr().(*net.UDPAddr).Port))
					_ = bob.u.T.Send(r, m.Recv.Src)
					return
				}
				bob.handle(m)
			})
			move := c.caller.SDP(proposed.LocalAddr().(*net.UDPAddr).Port)
			move = bytes.Replace(move, []byte("o=- 1 1 "), []byte("o=- 1 3 "), 1)
			yes, err := c.caller.Send(c.ctx, d, sip.MethodUpdate, "application/sdp", move)
			if err != nil || yes.StatusCode != 200 {
				t.Fatalf("accepted UPDATE: %v %+v", err, yes)
			}
			seq++
			binary.BigEndian.PutUint16(pkt[2:], seq)
			binary.BigEndian.PutUint32(pkt[4:], uint32(seq)*160)
			if _, err := bob.rtp.WriteToUDPAddrPort(pkt, toAlice); err != nil {
				t.Fatal(err)
			}
			if !read(proposed, time.Second) {
				t.Fatal("accepted UPDATE failed to move the audio port")
			}
			rtpBetween(t, proposed, bob.rtp, sdpTarget(t, yes.SDP()), toAlice, 4, &seq)
			if bye, err := c.caller.Hangup(c.ctx, d); err != nil || bye.StatusCode != 200 || !bob.hungUp.Load() {
				t.Fatalf("original dialog BYE: %v %+v", err, bye)
			}
			c.finished(t)
		})
	}
}
