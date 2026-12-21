package transport

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

const sipFrameAfterKeepalive = "OPTIONS sip:example.org SIP/2.0\r\nContent-Length: 4\r\n\r\nbody"

func TestStreamKeepalive(t *testing.T) {
	cases := []struct {
		name      string
		chunks    []string
		wantPongs string
	}{
		{"plain SIP", nil, ""},
		{"single CRLF is not a ping", []string{"\r\n"}, ""},
		{"both CRLFs in one read", []string{"\r\n\r\n"}, "\r\n"},
		{"ping split across reads", []string{"\r\n", "\r\n"}, "\r\n"},
		{"two consecutive pings", []string{"\r\n\r\n\r\n\r\n"}, "\r\n\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			socket, peer := net.Pipe()
			defer socket.Close()
			defer peer.Close()
			// Reproduce the expired deadline left by the previous SIP write
			// without making the test wait for the five-second timeout.
			if err := socket.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := peer.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			type result struct {
				data []byte
				err  error
			}
			pongs := make(chan result, 1)
			go func() {
				data, err := io.ReadAll(peer)
				pongs <- result{data, err}
			}()

			var chunks []io.Reader
			for _, chunk := range tc.chunks {
				chunks = append(chunks, strings.NewReader(chunk))
			}
			chunks = append(chunks, strings.NewReader(sipFrameAfterKeepalive))
			conn := &Conn{nc: socket, mgr: &Manager{maxSize: 65535}}
			frame, err := conn.readStreamMessage(bufio.NewReader(io.MultiReader(chunks...)))
			socket.Close()
			if err != nil {
				t.Fatal(err)
			}
			if string(frame) != sipFrameAfterKeepalive {
				t.Fatalf("unexpected SIP frame %q", frame)
			}
			got := <-pongs
			if got.err != nil {
				t.Fatal(got.err)
			}
			if string(got.data) != tc.wantPongs {
				t.Fatalf("pongs %q, want %q", got.data, tc.wantPongs)
			}
		})
	}
}

func TestStreamKeepaliveWriteError(t *testing.T) {
	socket, peer := net.Pipe()
	defer socket.Close()
	peer.Close()
	conn := &Conn{nc: socket, mgr: &Manager{maxSize: 65535}}
	frame, err := conn.readStreamMessage(bufio.NewReader(strings.NewReader("\r\n\r\n" + sipFrameAfterKeepalive)))
	if err == nil || frame != nil {
		t.Fatalf("broken keepalive write returned frame %q and error %v", frame, err)
	}
}
