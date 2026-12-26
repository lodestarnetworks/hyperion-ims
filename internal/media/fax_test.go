package media

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/failover"
)

// faxSDP is a party's T.38 offer or answer.
func faxSDP(port int) []byte {
	return []byte(fmt.Sprintf("v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=image %d udptl t38\r\na=T38FaxVersion:0\r\n", port))
}

// reoffer runs an in-dialog offer from the caller and, when answer is
// not nil, its answer, and finishes it (accepted when answered).
func reoffer(t *testing.T, r *Relay, key string, offer, answer []byte) {
	t.Helper()
	re := new(Reoffer)
	ctx := context.Background()
	if _, err := r.Offer(ctx, SDP{Key: key, FromCaller: true, Reoffer: re, Body: offer}); err != nil {
		t.Fatal(err)
	}
	if answer == nil {
		re.Finish(false)
		return
	}
	if _, err := r.Answer(ctx, SDP{Key: key, Reoffer: re, Body: answer}); err != nil {
		t.Fatal(err)
	}
	re.Finish(true)
}

func nonMediaDrops(r *Relay) uint64 {
	var n uint64
	for _, p := range r.Traffic() {
		n += p.NonMediaDrops
	}
	return n
}

// A fax stream relays UDPTL, which has no header to check: only
// datagrams framed as UDPTL (ITU-T T.38 §9.1) pass, so a party cannot
// have the relay send anything it likes (a SIP request) from this node's
// address to whatever the other party's SDP names.
func TestRelayFaxStreamTakesOnlyUDPTL(t *testing.T) {
	r := relay(t)
	caller, callee := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
	toCallee, _ := setUp(t, r, "k", caller.sdp("sendrecv"), callee.sdp("sendrecv"))
	caller.send(toCallee, false)
	if _, _, ok := callee.recv(); !ok {
		t.Fatal("no RTP")
	}
	reoffer(t, r, "k", faxSDP(caller.port()), faxSDP(callee.port()))
	for _, p := range [][]byte{udptlPlain, udptlRedundant, udptlFEC, udptlBare, udptlLong()} {
		caller.write(t, toCallee, p)
		if got := callee.recvRaw(time.Second); !bytes.Equal(got, p) {
			t.Fatalf("UDPTL %x not relayed on a fax stream: got %x", p, got)
		}
	}
	sip := []byte("OPTIONS sip:victim@example.com SIP/2.0\r\nVia: SIP/2.0/UDP x\r\n\r\n")
	for _, p := range [][]byte{sip, {0x00, 0x05, 0x06, 0xc0, 0x01, 0x80, 0x00, 0x00}, append(append([]byte(nil), udptlPlain...), sip...)} {
		caller.write(t, toCallee, p)
	}
	if !quiet(callee, 300*time.Millisecond) {
		t.Fatal("a datagram not framed as UDPTL was relayed on a fax stream")
	}
	if n := nonMediaDrops(r); n != 3 {
		t.Fatalf("%d datagrams counted as not media, want 3", n)
	}
}

// A re-offer to fax makes the stream carry UDPTL only once its answer is
// accepted, and one back to audio makes it RTP again: an offer that is
// refused, or never answered, leaves the stream as it was.
func TestRelayFaxOnlyOnceAccepted(t *testing.T) {
	r := relay(t)
	caller, callee := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
	toCallee, toCaller := setUp(t, r, "k", caller.sdp("sendrecv"), callee.sdp("sendrecv"))
	exchange(t, caller, callee, toCallee, toCaller, 1)
	relayed := func() bool {
		caller.write(t, toCallee, udptlPlain)
		return bytes.Equal(callee.recvRaw(300*time.Millisecond), udptlPlain)
	}
	// Offered, not answered yet.
	re := new(Reoffer)
	if _, err := r.Offer(context.Background(), SDP{Key: "k", FromCaller: true, Reoffer: re, Body: faxSDP(caller.port())}); err != nil {
		t.Fatal(err)
	}
	if relayed() {
		t.Fatal("UDPTL relayed on an audio stream while a re-offer to fax was pending")
	}
	re.Finish(false)
	if relayed() {
		t.Fatal("UDPTL relayed on an audio stream after a refused re-offer to fax")
	}
	reoffer(t, r, "k", faxSDP(caller.port()), faxSDP(callee.port()))
	if !relayed() {
		t.Fatal("UDPTL not relayed after the re-offer to fax was accepted")
	}
	reoffer(t, r, "k", caller.sdp("sendrecv"), callee.sdp("sendrecv"))
	if relayed() {
		t.Fatal("UDPTL relayed after the stream went back to audio")
	}
	exchange(t, caller, callee, toCallee, toCaller, 1)
}

// rawFrom waits for one datagram on a socket.
func rawFrom(c *net.UDPConn, wait time.Duration) []byte {
	buf := make([]byte, 2048)
	_ = c.SetReadDeadline(time.Now().Add(wait))
	n, _, err := c.ReadFromUDPAddrPort(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

// A transcoded call that moves to fax relays the fax: the translation of
// its audio ends with the audio (it used to drop every UDPTL datagram).
func TestRelayFaxAfterTranscoding(t *testing.T) {
	r := relay(t)
	phone := newEndpoint(t, "PCMU", 0, 8000, "", 0, 0)
	trunk := newEndpoint(t, "PCMA", 8, 8000, "", 0, 0)
	fromPhone, fromTrunk, _, _ := call(t, r, phone, trunk, SDP{CalleeCodecs: []string{"PCMA"}})
	r.mu.Lock()
	st := r.sessions["t"].streams[0]
	r.mu.Unlock()
	if st.xc[0].Load() == nil {
		t.Fatal("the call is not transcoded")
	}
	port := func(e *endpoint) int { return e.conn.LocalAddr().(*net.UDPAddr).Port }
	reoffer(t, r, "t", faxSDP(port(phone)), faxSDP(port(trunk)))
	if st.xc[0].Load() != nil || st.xc[1].Load() != nil {
		t.Fatal("the audio's translation outlived it")
	}
	if _, err := phone.conn.WriteToUDPAddrPort(udptlRedundant, fromPhone); err != nil {
		t.Fatal(err)
	}
	if got := rawFrom(trunk.conn, time.Second); !bytes.Equal(got, udptlRedundant) {
		t.Fatalf("the trunk got %x, want the phone's UDPTL", got)
	}
	if _, err := trunk.conn.WriteToUDPAddrPort(udptlFEC, fromTrunk); err != nil {
		t.Fatal(err)
	}
	if got := rawFrom(phone.conn, time.Second); !bytes.Equal(got, udptlFEC) {
		t.Fatalf("the phone got %x, want the trunk's UDPTL", got)
	}
}

// A fax stream stays in user space, where its UDPTL is checked: the
// kernel forwards whatever comes.
func TestFaxStreamIsNotPassive(t *testing.T) {
	var st stream
	if !st.passive() {
		t.Fatal("a plain stream is not passive")
	}
	st.udptl.Store(true)
	if st.passive() {
		t.Fatal("a fax stream would be forwarded in the kernel")
	}
}

// A copy on a standby node follows its stream to fax and back.
func TestStandbyCopyFollowsFax(t *testing.T) {
	r := relay(t)
	caller, callee := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
	setUp(t, r, "k", caller.sdp("sendrecv"), callee.sdp("sendrecv"))
	r.mu.Lock()
	st := r.sessions["k"].streams[0]
	r.mu.Unlock()
	if err := st.apply(StreamSnapshot{UDPTL: true}); err != nil || !st.udptl.Load() {
		t.Fatalf("a fax snapshot: %v, fax %v", err, st.udptl.Load())
	}
	if err := st.apply(StreamSnapshot{}); err != nil || st.udptl.Load() {
		t.Fatalf("an audio snapshot: %v, fax %v", err, st.udptl.Load())
	}
}

// A fax line whose UDPTL is carried in DTLS (UDP/TLS/UDPTL, RFC 7345) is
// relayed: every datagram on it is a DTLS record, which the relay cannot
// look into. A line back to plain UDPTL checks the framing again, and a
// standby copy follows the line.
func TestRelayFaxOverDTLS(t *testing.T) {
	failover.SetFloating([]netip.Addr{netip.MustParseAddr("127.0.0.1")})
	defer failover.SetFloating(nil)
	r := relay(t)
	caller, callee := newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
	toCallee, _ := setUp(t, r, "k", caller.sdp("sendrecv"), callee.sdp("sendrecv"))
	caller.send(toCallee, false)
	if _, _, ok := callee.recv(); !ok {
		t.Fatal("no RTP")
	}
	tlsFax := func(port int) []byte {
		return bytes.Replace(faxSDP(port), []byte("udptl t38"), []byte("UDP/TLS/UDPTL t38"), 1)
	}
	reoffer(t, r, "k", tlsFax(caller.port()), tlsFax(callee.port()))
	hello := append([]byte{22, 0xfe, 0xfd}, make([]byte, 40)...)
	data := append([]byte{23, 0xfe, 0xfd}, make([]byte, 60)...)
	for _, p := range [][]byte{hello, data} {
		caller.write(t, toCallee, p)
		if got := callee.recvRaw(time.Second); !bytes.Equal(got, p) {
			t.Fatalf("DTLS record %x not relayed on a fax line over DTLS: got %x", p[:3], got)
		}
	}
	sip := []byte("OPTIONS sip:victim@example.com SIP/2.0\r\nVia: SIP/2.0/UDP x\r\n\r\n")
	caller.write(t, toCallee, sip)
	if !quiet(callee, 300*time.Millisecond) {
		t.Fatal("a datagram that is not a DTLS record was relayed on a fax line over DTLS")
	}
	r.mu.Lock()
	st := r.sessions["k"].streams[0]
	r.mu.Unlock()
	if snap, ok := r.Snapshot("k"); !ok || len(snap.Streams) != 1 || !snap.Streams[0].UDPTL || !snap.Streams[0].FaxTLS {
		t.Fatalf("snapshot of a fax line over DTLS (%v): %+v", ok, snap.Streams)
	}
	reoffer(t, r, "k", faxSDP(caller.port()), faxSDP(callee.port()))
	if st.faxTLS.Load() || !st.udptl.Load() {
		t.Fatalf("back to plain UDPTL: fax %v, over DTLS %v", st.udptl.Load(), st.faxTLS.Load())
	}
	caller.write(t, toCallee, data)
	if !quiet(callee, 300*time.Millisecond) {
		t.Fatal("a DTLS record was relayed on a plain fax line")
	}
	if err := st.apply(StreamSnapshot{UDPTL: true, FaxTLS: true}); err != nil || !st.faxTLS.Load() {
		t.Fatalf("a standby copy of a fax line over DTLS: %v, over DTLS %v", err, st.faxTLS.Load())
	}
	if err := st.apply(StreamSnapshot{FaxTLS: true}); err != nil || st.faxTLS.Load() {
		t.Fatalf("an audio snapshot left the stream marked as fax over DTLS (%v)", err)
	}
}
