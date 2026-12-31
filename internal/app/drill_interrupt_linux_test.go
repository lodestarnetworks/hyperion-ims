//go:build linux

package app

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// A shared UDP queue outlives its reader. A packet already in that
// reader's memory does not. Force the interruption between read and write
// without guessing at its timing or changing the relay's forwarding loop.
func TestDrillInterrupt(t *testing.T) {
	requireLossNamespace(t)
	frame := func(seq uint16) []byte {
		return rtpPCMA(17, seq, bytes.Repeat([]byte{byte(seq)}, 160))
	}
	if os.Getenv("HYPERION_DRILL_INTERRUPT_CHILD") == "1" {
		f := os.NewFile(3, "shared-queue")
		c, err := net.FilePacketConn(f)
		lossCheck(t, f.Close())
		lossCheck(t, err)
		defer c.Close()
		ack := os.NewFile(4, "dequeued")
		defer ack.Close()
		lossCheck(t, c.SetReadDeadline(time.Now().Add(5*time.Second)))
		var b [256]byte
		n, from, err := c.ReadFrom(b[:])
		if err != nil || !bytes.Equal(b[:n], frame(1)) {
			t.Fatal("worker did not receive the first frame")
		}
		_, err = ack.Write([]byte{1})
		lossCheck(t, err)
		// The parent keeps this pipe open but never authorises the send.
		var permit [1]byte
		if _, err := io.ReadFull(os.Stdin, permit[:]); err == nil {
			_, _ = c.WriteTo(b[:n], from)
		}
		t.Fatal("worker passed the interruption point")
	}

	bind := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal("could not bind private UDP socket")
		}
		t.Cleanup(func() { c.Close() })
		lossCheck(t, c.SetDeadline(time.Now().Add(10*time.Second)))
		return c
	}
	phone, queue := bind(), bind()
	fd, err := dupDrillSocket(queue)
	lossCheck(t, err)
	ref := os.NewFile(uintptr(fd), "shared-queue")
	defer ref.Close()
	receipt, ack, err := os.Pipe()
	lossCheck(t, err)
	defer receipt.Close()
	defer ack.Close()
	exe, err := os.Executable()
	lossCheck(t, err)
	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestDrillInterrupt$", "-test.timeout=10s")
	cmd.Env = append(os.Environ(), "HYPERION_DRILL_INTERRUPT_CHILD=1")
	cmd.ExtraFiles = []*os.File{ref, ack}
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	permit, err := cmd.StdinPipe()
	lossCheck(t, err)
	defer permit.Close()
	lossCheck(t, cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	lossCheck(t, ref.Close())
	lossCheck(t, ack.Close())
	send := func(seq uint16) {
		if _, err := phone.WriteTo(frame(seq), queue.LocalAddr()); err != nil {
			t.Fatal("could not send synthetic frame")
		}
	}
	send(1)
	lossCheck(t, receipt.SetReadDeadline(time.Now().Add(5*time.Second)))
	var read [1]byte
	if _, err := io.ReadFull(receipt, read[:]); err != nil || read[0] != 1 {
		t.Fatal("worker did not confirm dequeue")
	}
	send(2)
	lossCheck(t, cmd.Process.Kill())
	var exited *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &exited) || exited.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("worker was not killed at the read/write boundary")
	}

	// The survivor's first read is after confirmed death. The held frame
	// must be gone, the queued frame first, and every later frame unique.
	var b [256]byte
	for seq := uint16(2); seq <= 5; seq++ {
		if seq > 2 {
			send(seq)
		}
		n, from, err := queue.ReadFromUDPAddrPort(b[:])
		if err != nil || from != phone.LocalAddr().(*net.UDPAddr).AddrPort() || !bytes.Equal(b[:n], frame(seq)) {
			t.Fatalf("expected queued frame %d", seq)
		}
		if _, err := queue.WriteToUDPAddrPort(b[:n], from); err != nil {
			t.Fatal("survivor could not forward a frame")
		}
		n, src, err := phone.ReadFromUDPAddrPort(b[:])
		if err != nil || src != queue.LocalAddr().(*net.UDPAddr).AddrPort() || !bytes.Equal(b[:n], frame(seq)) {
			t.Fatalf("expected forwarded frame %d", seq)
		}
	}
	for _, c := range []*net.UDPConn{queue, phone} {
		lossCheck(t, c.SetReadDeadline(time.Now().Add(30*time.Millisecond)))
		if _, _, err := c.ReadFromUDPAddrPort(b[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("unexpected extra frame or read failure")
		}
	}
}
