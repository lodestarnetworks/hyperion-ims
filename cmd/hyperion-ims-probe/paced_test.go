package main

import (
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

func TestPacedAudioTarget(t *testing.T) {
	barred := []string{"<sip:999700000000003@ims.mnc070.mcc999.3gppnetwork.org>", "<tel:+447700900004>"}
	if _, err := audioTarget(barred); err == nil {
		t.Fatal("dialled a non-lab target")
	}
	if target, err := audioTarget(append(barred, "<tel:+447700900003>")); err != nil || target != "tel:+447700900003" {
		t.Fatalf("lab alias %s: %v", target, err)
	}
}

func TestPacedAudioAccounting(t *testing.T) {
	start := time.Now()
	f := audioFlow{sent: make([]time.Time, 5), received: make([]time.Time, 5)}
	for i := range f.sent {
		f.sent[i] = start.Add(time.Duration(i)*frameTime + time.Millisecond)
		f.received[i] = f.sent[i].Add(2 * time.Millisecond)
	}
	f.sent[1], f.received[1] = time.Time{}, time.Time{}
	f.received[2] = time.Time{}
	f.received[3] = f.sent[3].Add(20 * time.Millisecond)
	r := f.summarise(start)
	if r.Planned != 5 || r.Sent != 4 || r.Missed != 1 || r.Received != 3 || r.Lost != 1 || r.Late != 1 || r.WorstRun != 3 || r.SendDelay.Max != 1 || r.Delivery.Max != 20 || r.Arrival.Max != 21 {
		t.Fatalf("accounting %+v", r)
	}
}

func mediaSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func TestPacedAudioValidatesFrames(t *testing.T) {
	from, other, to := mediaSocket(t), mediaSocket(t), mediaSocket(t)
	f := audioFlow{id: 17, to: to, source: from.LocalAddr().(*net.UDPAddr).AddrPort(), received: make([]time.Time, 4)}
	send := func(conn *net.UDPConn, pkt [172]byte) {
		t.Helper()
		if _, err := conn.WriteToUDP(pkt[:], to.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
	}
	send(from, f.packet(1))
	send(from, f.packet(0))
	send(from, f.packet(0))
	send(other, f.packet(2))
	bad := f.packet(3)
	bad[150]++
	send(from, bad)
	if err := to.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if err := f.receive(); err != nil {
		t.Fatal(err)
	}
	if f.counts.Unexpected != 2 || f.counts.Reordered != 1 || f.counts.Duplicates != 1 || f.received[0].IsZero() || f.received[1].IsZero() || !f.received[2].IsZero() || !f.received[3].IsZero() {
		t.Fatalf("validation %+v", f)
	}
}

// Deliberately opt in. A shared CI scheduler can legitimately miss a 20ms
// deadline. Keep the deterministic accounting and validation in every run.
func TestPacedAudioRelay(t *testing.T) {
	if os.Getenv("HYPERION_LAB_AUDIO_TEST") != "1" {
		t.Skip("isolated media timing only")
	}
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkLab(netip.MustParseAddrPort("127.0.0.1:5060"), ifs); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	m := mediaCheck{a: mediaSocket(t), b: mediaSocket(t), offer: make(chan []byte, 1), relay: netip.MustParseAddr("127.0.0.41")}
	r, err := media.NewRelay([]media.Interface{{Bind: m.relay}}, 24000, 24100, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Delete(ctx, "audio")
	offer, err := r.Offer(ctx, media.SDP{Key: "audio", CallID: "lab", FromCaller: true, Body: pcma(m.a)})
	if err != nil {
		t.Fatal(err)
	}
	m.offer <- offer
	answer, err := r.Answer(ctx, media.SDP{Key: "audio", CallID: "lab", Body: pcma(m.b)})
	if err != nil {
		t.Fatal(err)
	}
	flows, err := m.paced(answer, time.Second, nil)
	data, _ := json.Marshal(flows)
	t.Logf("%s", data)
	if err != nil {
		t.Fatal(err)
	}
	for i, f := range flows {
		if f.Sent != 50 || f.Received != 50 {
			t.Fatalf("direction %d: %+v", i, f)
		}
	}
}
