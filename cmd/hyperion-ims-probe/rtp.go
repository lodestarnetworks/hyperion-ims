package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// The lab advertises only PCMA. Each simulated handset binds a real media
// socket on its own signalling IP. The relay must use the P-CSCF address.
type mediaCheck struct {
	a, b  *net.UDPConn
	offer chan []byte
	relay netip.Addr
}

func openMedia(a, b *ua.UA) (*mediaCheck, error) {
	bind := func(u *ua.UA) (*net.UDPConn, error) {
		ip := u.T.Local().Addr()
		if !ip.Is4() || ip.IsUnspecified() {
			return nil, fmt.Errorf("RTP check requires a specific local IPv4 address")
		}
		return net.ListenUDP("udp4", &net.UDPAddr{IP: ip.AsSlice()})
	}
	x, err := bind(a)
	if err != nil {
		return nil, err
	}
	y, err := bind(b)
	if err != nil {
		x.Close()
		return nil, err
	}
	m := &mediaCheck{x, y, make(chan []byte, 1), a.Cfg.PCSCF.Addr()}
	a.MediaSDP = func(_ int) []byte { return pcma(x) }
	b.SetOnInvite(func(_ *ua.Dialog, inv *sip.Message) (int, []byte) {
		select {
		case m.offer <- inv.Body:
		default:
		}
		return 200, pcma(y)
	})
	return m, nil
}

func pcma(c *net.UDPConn) []byte {
	addr := c.LocalAddr().(*net.UDPAddr)
	return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d RTP/AVP 8\r\nb=AS:80\r\na=rtpmap:8 PCMA/8000\r\na=ptime:20\r\na=sendrecv\r\n", addr.IP, addr.IP, addr.Port))
}

func (m *mediaCheck) destination(body []byte) (netip.AddrPort, error) {
	session, err := sdp.Parse(body)
	if err != nil {
		return netip.AddrPort{}, err
	}
	for _, stream := range session.Media {
		addr, ok := session.Addr(stream)
		if ok && addr == m.relay && stream.Type == "audio" && stream.Proto == "RTP/AVP" && stream.Port > 0 && slices.Contains(stream.Formats, "8") {
			return netip.AddrPortFrom(addr, uint16(stream.Port)), nil
		}
	}
	return netip.AddrPort{}, fmt.Errorf("expected PCMA via a relay at %s", m.relay)
}

func (m *mediaCheck) verify(answer []byte) error {
	var offer []byte
	select {
	case offer = <-m.offer:
	default:
		return fmt.Errorf("the simulated callee did not receive an INVITE")
	}
	toA, err := m.destination(offer)
	if err != nil {
		return err
	}
	toB, err := m.destination(answer)
	if err != nil {
		return err
	}
	for i := range 10 {
		for _, leg := range []struct {
			from, to *net.UDPConn
			dst      netip.AddrPort
			id       byte
		}{
			{m.a, m.b, toB, 1}, {m.b, m.a, toA, 2},
		} {
			var pkt [172]byte
			pkt[0], pkt[1], pkt[11] = 0x80, 8, leg.id
			binary.BigEndian.PutUint16(pkt[2:], uint16(i+1))
			binary.BigEndian.PutUint32(pkt[4:], uint32(160*i))
			for j := range pkt[12:] {
				pkt[12+j] = byte(j+i) + 17*leg.id
			}
			if _, err := leg.from.WriteToUDPAddrPort(pkt[:], leg.dst); err != nil {
				return err
			}
			if err := leg.to.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				return err
			}
			var got [2048]byte
			n, src, err := leg.to.ReadFromUDPAddrPort(got[:])
			if err != nil {
				return fmt.Errorf("RTP from leg %d: %w", leg.id, err)
			}
			if src.Addr() != m.relay || n != len(pkt) || got[1]&0x7f != 8 || !bytes.Equal(got[12:n], pkt[12:]) {
				return fmt.Errorf("unexpected RTP packet %d from leg %d via %s", i+1, leg.id, src)
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	fmt.Println("RTP: 10 PCMA packets verified in each direction")
	return nil
}
