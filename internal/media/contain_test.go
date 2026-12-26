package media

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media/dtls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// One datagram whose handshake fragments disagree on a message's length
// used to panic the relay's goroutine and with it the whole process.
func TestWebRTCMalformedHandshakeFragments(t *testing.T) {
	r := relay(t)
	cert, _ := dtls.NewCertificate()
	_, browser, relayAddr, ufrag, pwd := webrtcCallee(t, r, "k", cert, "active")
	if !checked(t, browser, relayAddr, ufrag, pwd) {
		t.Fatal("no ICE answer")
	}
	frag := func(length, off int, payload []byte) []byte {
		f := make([]byte, 12+len(payload))
		f[0] = 1 // ClientHello
		f[1], f[2], f[3] = byte(length>>16), byte(length>>8), byte(length)
		binary.BigEndian.PutUint16(f[4:], 3)
		f[6], f[7], f[8] = byte(off>>16), byte(off>>8), byte(off)
		f[9], f[10], f[11] = 0, 0, byte(len(payload))
		return append(f[:12], payload...)
	}
	body := append(frag(4, 0, nil), frag(1000, 500, []byte{1})...)
	rec := make([]byte, 13, 13+len(body))
	rec[0] = 22
	binary.BigEndian.PutUint16(rec[1:], 0xfefd)
	binary.BigEndian.PutUint16(rec[11:], uint16(len(body)))
	if _, err := browser.WriteToUDPAddrPort(append(rec, body...), relayAddr); err != nil {
		t.Fatal(err)
	}
	// The leg goes on answering: its goroutine survived.
	time.Sleep(100 * time.Millisecond)
	if !checked(t, browser, relayAddr, ufrag, pwd) {
		t.Fatal("the leg stopped after a malformed DTLS datagram")
	}
}

// A panic while relaying one stream's packets (here audio the relay plays
// that cannot be decoded) ends that stream only: the relay's other calls
// go on, and the anchoring is still deleted cleanly.
func TestRelayPanicEndsOnlyItsStream(t *testing.T) {
	r := relay(t)
	free := r.FreePorts()
	ctx := context.Background()
	call := func(key string) (caller, callee *party, toCallee, toCaller netip.AddrPort) {
		caller, callee = newParty(t, "127.0.0.1", 0xA), newParty(t, "127.0.0.1", 0xB)
		offer, err := r.Offer(ctx, SDP{Key: key, FromCaller: true, Body: caller.sdp("sendrecv")})
		if err != nil {
			t.Fatal(err)
		}
		answer, err := r.Answer(ctx, SDP{Key: key, FromCaller: false, Body: callee.sdp("sendrecv")})
		if err != nil {
			t.Fatal(err)
		}
		return caller, callee, target(t, answer), target(t, offer)
	}
	c1, e1, toE1, toC1 := call("broken")
	c2, e2, toE2, toC2 := call("fine")
	exchange(t, c1, e1, toE1, toC1, 2)
	exchange(t, c2, e2, toE2, toC2, 2)
	r.mu.Lock()
	st := r.sessions["broken"].streams[0]
	r.mu.Unlock()
	st.gen[1].Store(&generator{kind: genRingback, stop: make(chan struct{})})
	before := safe.Panics()
	c1.send(toE1, false)
	deadline := time.Now().Add(2 * time.Second)
	for safe.Panics() == before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if safe.Panics() == before {
		t.Fatal("the panic was not contained and counted")
	}
	c1.send(toE1, false)
	if _, _, ok := e1.recv(); ok {
		t.Fatal("the failed stream still relays")
	}
	exchange(t, c2, e2, toE2, toC2, 3)
	for _, k := range []string{"broken", "fine"} {
		if _, err := r.Delete(ctx, k); err != nil {
			t.Fatal(err)
		}
	}
	if r.FreePorts() != free {
		t.Fatalf("%d free port pairs after both calls, want %d", r.FreePorts(), free)
	}
}
