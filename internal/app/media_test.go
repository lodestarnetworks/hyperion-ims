package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

func rtpSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func sdpTarget(t *testing.T, body []byte) netip.AddrPort {
	t.Helper()
	s, err := sdp.Parse(body)
	if err != nil || len(s.Media) == 0 {
		t.Fatalf("bad SDP %v:\n%s", err, body)
	}
	a, _ := s.Addr(s.Media[0])
	return netip.AddrPortFrom(a, uint16(s.Media[0].Port))
}

// rtpBetween checks that both anchorings pass every negotiated PCMA packet
// byte-for-byte in each direction, including the RTP sequence and timestamp.
func rtpBetween(t *testing.T, a, b *net.UDPConn, toB, toA netip.AddrPort, n int, seq *uint16) {
	t.Helper()
	buf := make([]byte, 2048)
	pkt := func(ssrc uint32) []byte {
		p := make([]byte, 12+160)
		p[0] = 0x80
		p[1] = 8 // PCMA, offered and answered by ua.SDP
		*seq++
		binary.BigEndian.PutUint16(p[2:], *seq)
		binary.BigEndian.PutUint32(p[4:], uint32(*seq)*160)
		binary.BigEndian.PutUint32(p[8:], ssrc)
		// Vary the audio by sender, packet and sample so stale, swapped
		// or zero-filled payloads cannot pass the forwarding check.
		for i := range p[12:] {
			p[12+i] = 1 + byte((ssrc+17*uint32(*seq)+uint32(i))%254)
		}
		return p
	}
	for i := 0; i < n; i++ {
		for _, dir := range []struct {
			from, to *net.UDPConn
			dst      netip.AddrPort
			ssrc     uint32
		}{{a, b, toB, 0xA11CE}, {b, a, toA, 0xB0B}} {
			want := pkt(dir.ssrc)
			if _, err := dir.from.WriteToUDPAddrPort(want, dir.dst); err != nil {
				t.Fatal(err)
			}
			_ = dir.to.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _, err := dir.to.ReadFromUDPAddrPort(buf)
			if err != nil {
				t.Fatalf("RTP packet %d (ssrc %x) did not cross the IMS: %v", i, dir.ssrc, err)
			}
			if !bytes.Equal(buf[:n], want) {
				t.Fatalf("RTP changed in transit (ssrc %x, seq %d): got %x, want %x", dir.ssrc, *seq, buf[:n], want)
			}
		}
	}
}

// TestMediaThroughIMS: two handsets on one P-CSCF with the built-in relay.
// The call's two legs share a Call-ID and are anchored separately; RTP must
// cross both anchorings each way, the call records must carry the media
// statistics, and a call whose media stops must be ended with BYE.
func TestMediaThroughIMS(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, newUE := startIMSWith(t, hss, func(cfg *config.Config) {
		cfg.PCSCF.Media = "builtin"
		cfg.Media.Builtin.Address = "127.0.0.1"
		cfg.Media.Builtin.PortMin, cfg.Media.Builtin.PortMax = 33000, 33999
	}, func(a *App) { a.mediaEvery = 100 * time.Millisecond })
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatalf("register %s: %v", u.IMPU, err)
		}
	}
	aliceRTP, bobRTP := rtpSocket(t), rtpSocket(t)
	alice.MediaPort = aliceRTP.LocalAddr().(*net.UDPAddr).Port
	offers := make(chan []byte, 4)
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		offers <- inv.Body
		return 200, bob.SDP(bobRTP.LocalAddr().(*net.UDPAddr).Port)
	})
	call := func() (*ua.Dialog, netip.AddrPort, netip.AddrPort) {
		t.Helper()
		dlg, res, err := alice.Call(ctx, "tel:+447700900102")
		if err != nil {
			t.Fatalf("call: %v %+v", err, res)
		}
		var offer []byte
		select {
		case offer = <-offers:
		case <-time.After(2 * time.Second):
			t.Fatal("the callee saw no offer")
		}
		toBob, toAlice := sdpTarget(t, res.Body), sdpTarget(t, offer)
		for _, ap := range []netip.AddrPort{toBob, toAlice} {
			if ap.Port() < 33000 || ap.Port() > 33999 {
				t.Fatalf("media is not anchored: handsets send to %v and %v", toBob, toAlice)
			}
		}
		if s := a.relay.Load().Sessions(); len(s) != 2 {
			t.Fatalf("both legs must be anchored: %d anchorings", len(s))
		}
		return dlg, toBob, toAlice
	}
	// Ending a leg removes it from the live table before cleanup adds its
	// media statistics to the record. Wait for all four completed records.
	waitRecords := func(id string) {
		t.Helper()
		want := map[string]bool{"pcscf/orig": true, "pcscf/term": true, "scscf/orig": true, "scscf/term": true}
		eventuallyApp(t, "all four call records for "+id, func() bool {
			for _, c := range a.Calls.Recent(20, "") {
				if c.CallID == id {
					delete(want, c.Function+"/"+c.Leg)
				}
			}
			return len(want) == 0
		})
		if n := len(a.relay.Load().Sessions()); n != 0 {
			t.Fatalf("%d anchorings left after the call", n)
		}
	}
	var seq uint16
	dlg, toBob, toAlice := call()
	rtpBetween(t, aliceRTP, bobRTP, toBob, toAlice, 10, &seq)
	if bye, err := alice.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE: %v %+v", err, bye)
	}
	waitRecords(dlg.CallID)
	for _, c := range a.Calls.Recent(20, "") {
		if c.CallID != dlg.CallID || c.Function != "pcscf" {
			continue
		}
		if c.MediaStats == nil || c.MediaStats.FromCaller.Packets != 10 || c.MediaStats.FromCallee.Packets != 10 {
			t.Errorf("P-CSCF %s leg record lacks the media statistics: %+v", c.Leg, c.MediaStats)
		}
	}

	// A call whose media stops is ended with BYE to both handsets.
	dlg2, toBob, toAlice := call()
	bobDlg := bob.Dialog(dlg2.CallID)
	if bobDlg == nil {
		t.Fatal("the callee has no dialog")
	}
	rtpBetween(t, aliceRTP, bobRTP, toBob, toAlice, 3, &seq)
	a.relay.Load().SetTimeouts(400*time.Millisecond, time.Hour)
	for who, ch := range map[string]chan struct{}{"caller": dlg2.Ended, "callee": bobDlg.Ended} {
		select {
		case <-ch:
		case <-time.After(4 * time.Second):
			t.Fatalf("the %s got no BYE after the media stopped", who)
		}
	}
	waitRecords(dlg2.CallID)
	byMedia, viaBye := 0, 0
	for _, c := range a.Calls.Recent(20, "") {
		if c.CallID != dlg2.CallID {
			continue
		}
		switch {
		case c.EndedBy == "media":
			byMedia++
		case strings.Contains(c.Reason, "RTP/RTCP time-out"):
			viaBye++
		default:
			t.Errorf("leg %s ended %q by %q", c.Key, c.Reason, c.EndedBy)
		}
	}
	if byMedia != 1 || viaBye != 3 {
		t.Fatalf("one leg must be ended by the media watchdog and the rest by its BYE (got %d and %d)", byMedia, viaBye)
	}
	if live, _ := a.Calls.Count(); live != 0 {
		t.Fatalf("%d call legs still live", live)
	}

	// The console's getting-started list reflects all of this.
	status := map[string]string{}
	for _, c := range a.Checks() {
		status[c.ID] = c.Status
	}
	for id, want := range map[string]string{"network": "ok", "hss": "ok", "pcscf": "warn", "media": "ok", "register": "ok", "call": "ok"} {
		if status[id] != want {
			t.Errorf("check %s: %q, want %q (all: %v)", id, status[id], want, status)
		}
	}
}

// TestCallRecording: with recording on, a call through the relay leaves
// one stereo WAV: the caller on the left, the callee on the right.
func TestCallRecording(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	dir := t.TempDir()
	a, newUE := startIMS(t, hss, func(cfg *config.Config) {
		cfg.PCSCF.Media = "builtin"
		cfg.Media.Builtin.Address = "127.0.0.1"
		cfg.Media.Builtin.PortMin, cfg.Media.Builtin.PortMax = 33100, 33199
		cfg.Media.Recording = config.Recording{Enabled: true, All: true, Dir: dir, Rate: 8000}
	})
	alice, bob := newUE("001010000000001"), newUE("001010000000002")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, u := range []*ua.UA{alice, bob} {
		if err := u.Register(ctx, 600); err != nil {
			t.Fatal(err)
		}
	}
	aliceRTP, bobRTP := rtpSocket(t), rtpSocket(t)
	alice.MediaPort = aliceRTP.LocalAddr().(*net.UDPAddr).Port
	offers := make(chan []byte, 2)
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) {
		offers <- inv.Body
		return 200, bob.SDP(bobRTP.LocalAddr().(*net.UDPAddr).Port)
	})
	dlg, res, err := alice.Call(ctx, "tel:+447700900102")
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	offer := <-offers
	var seq uint16
	rtpBetween(t, aliceRTP, bobRTP, sdpTarget(t, res.Body), sdpTarget(t, offer), 50, &seq)
	if _, err := alice.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}
	var wav string
	deadline := time.Now().Add(5 * time.Second)
	for wav == "" && time.Now().Before(deadline) {
		matches, _ := filepath.Glob(filepath.Join(dir, "*", "*.wav"))
		if len(matches) > 1 {
			t.Fatalf("a call anchored on two legs was recorded twice: %v", matches)
		}
		if len(matches) == 1 {
			wav = matches[0]
		}
		time.Sleep(50 * time.Millisecond)
	}
	if wav == "" {
		t.Fatal("no recording")
	}
	time.Sleep(200 * time.Millisecond)
	b, err := os.ReadFile(wav)
	if err != nil || len(b) < 44 || string(b[0:4]) != "RIFF" || binary.LittleEndian.Uint16(b[22:]) != 2 || binary.LittleEndian.Uint32(b[24:]) != 8000 {
		t.Fatalf("not a stereo 8 kHz WAV: %v %d bytes", err, len(b))
	}
	// The test's packets share one sequence counter, so each party's RTP
	// timestamps step 320 samples per 160 sent: two seconds of timeline,
	// half of it audio. The recording follows the timestamps.
	frames := (len(b) - 44) / 4
	if frames < 15000 || frames > 17000 {
		t.Fatalf("recording has %d frames for two seconds of timeline", frames)
	}
	var left, right int
	for i := 44; i+4 <= len(b); i += 4 {
		if int16(binary.LittleEndian.Uint16(b[i:])) != 0 {
			left++
		}
		if int16(binary.LittleEndian.Uint16(b[i+2:])) != 0 {
			right++
		}
	}
	if left < 7500 || right < 7500 {
		t.Fatalf("both parties should be heard: left %d right %d of %d", left, right, frames)
	}
	found := false
	for _, c := range a.Calls.Recent(20, "") {
		found = found || c.CallID == dlg.CallID && c.MediaStats != nil && c.MediaStats.Recording == wav
	}
	if !found {
		t.Fatal("the call record does not name its recording")
	}
}
